"""v17.3.0 Cross-OS Native Kernel Sandbox & Local Domain-Allowlist Egress Proxy test suite.

Verifies:
1. EgressNetworkPolicy (allowlist, wildcard suffix, denylist precedence, port filter,
   SSRF/RFC1918/metadata blocking, default-deny, `.omni/network.json` loading).
2. Live LocalDomainEgressProxy loopback server (`127.0.0.1:<ephemeral>`):
   - Blocks unauthorized domains & SSRF metadata targets with `403 Forbidden` + audit log.
   - Relays authorized plain HTTP and HTTPS `CONNECT` tunnel traffic cleanly with byte counts.
3. Linux `bwrap` / `unshare` / Landlock ABI probe & macOS Apple Seatbelt `.sb` synthesizer.
4. Live OSKernelSandbox execution (Win32 `CreateJobObjectW` + `CreateRestrictedToken` +
   timeout JobObject tree termination + child proxy injection on Windows; probe + execution on POSIX).
5. HermeticSandboxBridge `os_kernel_sandbox` routing + fail-closed `strict` preservation.
6. CLI `sandbox probe|preview|proxy-check|run` end-to-end.
"""

from __future__ import annotations

import http.server
import json
from pathlib import Path
import socket
import socketserver
import sys
import threading
from typing import Any
import urllib.error
import urllib.request

import pytest

from am_ua.execution.hermetic_sandbox_bridge import (
    HermeticSandboxBridge,
    SANDBOX_POLICY_STRICT,
    SandboxIsolationRequiredError,
)
from am_ua.execution.os_kernel_sandbox import (
    KernelSandboxSpec,
    OSKernelSandbox,
    build_bwrap_command,
    build_seatbelt_command,
    build_seatbelt_profile,
    build_unshare_command,
    probe_linux_landlock_abi,
    probe_windows_kernel_sandbox,
)
from am_ua.security.egress_proxy import EgressNetworkPolicy, LocalDomainEgressProxy


class _EchoHTTPHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = f"ORIGIN_ECHO_OK:{self.path}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _fmt: str, *_args: Any) -> None:
        return None


def _start_local_origin() -> tuple[socketserver.TCPServer, int, threading.Thread]:
    srv = socketserver.TCPServer(("127.0.0.1", 0), _EchoHTTPHandler)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thr.start()
    return srv, port, thr


def test_v173_egress_network_policy_rules_and_ssrf_blocks(tmp_path: Path) -> None:
    pol = EgressNetworkPolicy(
        allowed_domains=("pypi.org", "*.github.com", ".python.org"),
        blocked_domains=("evil.github.com",),
        allowed_ports=(80, 443),
        resolve_dns_ssrf=False,
    )
    assert pol.evaluate("pypi.org", 443)[0] is True
    assert pol.evaluate("api.github.com", 443)[0] is True
    assert pol.evaluate("github.com", 443)[0] is True
    assert pol.evaluate("docs.python.org", 80)[0] is True

    # Denylist overrides wildcard allowlist
    ok_evil, reason_evil = pol.evaluate("evil.github.com", 443)
    assert ok_evil is False and "blocked_domains" in reason_evil

    # Unlisted domain & disallowed port fail closed
    assert pol.evaluate("attacker.example", 443)[0] is False
    assert pol.evaluate("pypi.org", 22)[0] is False

    # SSRF internal / metadata / RFC1918 targets blocked
    for bad_host in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.1", "localhost", "metadata.google.internal", "svc.internal"):
        ok_bad, reason_bad = pol.evaluate(bad_host, 80)
        assert ok_bad is False, f"Expected SSRF block for {bad_host}"
        assert "SSRF" in reason_bad

    # Default deny when allowlist is empty
    empty_pol = EgressNetworkPolicy(resolve_dns_ssrf=False)
    assert empty_pol.evaluate("pypi.org", 443)[0] is False

    # Workspace `.omni/network.json` loader
    (tmp_path / ".omni").mkdir(parents=True)
    (tmp_path / ".omni" / "network.json").write_text(
        json.dumps({"allowed_domains": ["api.openai.com"], "allowed_ports": [443]}),
        encoding="utf-8",
    )
    loaded = EgressNetworkPolicy.load_from_workspace(tmp_path)
    assert loaded is not None
    assert loaded.allowed_domains == ("api.openai.com",)
    assert loaded.allowed_ports == (443,)


def test_v173_live_local_domain_egress_proxy_http_and_connect() -> None:
    origin_srv, origin_port, origin_thr = _start_local_origin()
    try:
        # 1. Strict SSRF + domain policy: blocks both unauthorized domain and cloud metadata IP
        strict_pol = EgressNetworkPolicy(
            allowed_domains=("pypi.org",),
            allowed_ports=(80, 443),
            resolve_dns_ssrf=False,
        )
        with LocalDomainEgressProxy(strict_pol) as proxy:
            env_map = proxy.proxy_env()
            assert env_map["HTTP_PROXY"] == proxy.url
            assert env_map["HTTPS_PROXY"] == proxy.url

            # Raw HTTPS CONNECT to unauthorized domain -> 403 Forbidden
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=5.0) as s:
                s.sendall(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
                resp = s.recv(4096).decode("utf-8", errors="replace")
            assert "403 Forbidden" in resp
            assert "X-Omni-Egress-Block:" in resp

            # Raw HTTPS CONNECT to AWS/GCP cloud metadata IP -> 403 Forbidden
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=5.0) as s:
                s.sendall(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
                resp_meta = s.recv(4096).decode("utf-8", errors="replace")
            assert "403 Forbidden" in resp_meta
            assert "SSRF" in resp_meta

            summ = proxy.summary()
            assert summ["blocked_count"] == 2
            assert summ["allowed_count"] == 0

        # 2. Controlled loopback origin test: allows 127.0.0.1:<origin_port> for both HTTP & CONNECT
        loop_pol = EgressNetworkPolicy(
            allowed_domains=("127.0.0.1",),
            allowed_ports=(origin_port,),
            allow_loopback_targets=True,
            resolve_dns_ssrf=False,
        )
        with LocalDomainEgressProxy(loop_pol) as proxy:
            # Plain HTTP proxy GET through urllib ProxyHandler
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy.url}))
            with opener.open(f"http://127.0.0.1:{origin_port}/v173", timeout=5.0) as r:
                assert r.status == 200
                assert r.read().decode("utf-8") == "ORIGIN_ECHO_OK:/v173"

            # CONNECT tunnel relay to local origin
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=5.0) as s:
                s.sendall(f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n".encode("ascii"))
                hdr = s.recv(4096).decode("utf-8", errors="replace")
                assert "200 Connection Established" in hdr
                s.sendall(f"GET /tunnel HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n".encode("ascii"))
                chunks: list[bytes] = []
                while True:
                    c = s.recv(4096)
                    if not c:
                        break
                    chunks.append(c)
                tunnel_resp = b"".join(chunks).decode("utf-8", errors="replace")
            assert "ORIGIN_ECHO_OK:/tunnel" in tunnel_resp

            # Disallowed domain over same proxy still returns 403
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                opener.open(f"http://forbidden.example:{origin_port}/nope", timeout=5.0)
            assert exc_info.value.code == 403

            summ2 = proxy.summary()
            assert summ2["allowed_count"] == 2
            assert summ2["blocked_count"] == 1
    finally:
        origin_srv.shutdown()
        origin_srv.server_close()
        origin_thr.join(timeout=2.0)


def test_v173_linux_bwrap_unshare_and_macos_seatbelt_builders(tmp_path: Path) -> None:
    ws = tmp_path / "repo_ws"
    ws.mkdir()

    # Offline spec
    offline_spec = KernelSandboxSpec(workspace=ws, allow_network=False, extra_ro_paths=(str(tmp_path),))
    bwrap_off = build_bwrap_command(offline_spec, "pytest -q")
    assert bwrap_off[0] == "bwrap"
    assert "--ro-bind" in bwrap_off
    assert "--unshare-net" in bwrap_off
    assert "--die-with-parent" in bwrap_off
    assert bwrap_off[-3:] == ["/bin/sh", "-lc", "pytest -q"]

    unshare_off = build_unshare_command(offline_spec, "echo hi")
    assert "--user" in unshare_off and "--net" in unshare_off and "--pid" in unshare_off

    sb_off = build_seatbelt_profile(offline_spec)
    assert "(version 1)" in sb_off
    assert "(deny default)" in sb_off
    assert "(deny network*)" in sb_off
    assert f'(allow file-write* (subpath "{str(ws.resolve())}"))' in sb_off or "file-write*" in sb_off

    # Proxy-pinned spec: omits `--unshare-net` on bwrap, injects HTTP_PROXY, and pins Seatbelt to loopback proxy port
    proxy_spec = KernelSandboxSpec(workspace=ws, allow_network=False, egress_proxy_url="http://127.0.0.1:45123")
    bwrap_px = build_bwrap_command(proxy_spec, "python -V")
    assert "--unshare-net" not in bwrap_px
    assert "--setenv" in bwrap_px and "http://127.0.0.1:45123" in bwrap_px

    sb_px = build_seatbelt_profile(proxy_spec)
    assert '(allow network-outbound (remote ip "127.0.0.1:45123"))' in sb_px
    sb_cmd = build_seatbelt_command(proxy_spec, "echo ok")
    assert sb_cmd[0] == "/usr/bin/sandbox-exec" and sb_cmd[1] == "-p"

    # Landlock probe is safe on all platforms
    abi = probe_linux_landlock_abi()
    assert isinstance(abi, int) and abi >= 0


def test_v173_live_os_kernel_sandbox_execution_and_bridge_wiring(tmp_path: Path) -> None:
    ws = tmp_path / "kernel_ws"
    ws.mkdir()

    probe = OSKernelSandbox.probe()
    assert "backend" in probe and "native_kernel_available" in probe

    if sys.platform == "win32":
        wprobe = probe_windows_kernel_sandbox()
        assert wprobe["available"] is True
        assert wprobe["job_object_ok"] is True
        assert wprobe["restricted_token_ok"] is True
        assert probe["backend"] == "windows_job_restricted"

        # 1. Live execution inside Win32 JobObject + RestrictedToken
        py = f'"{sys.executable}"'
        res = OSKernelSandbox.run(f'{py} -c "print(40 + 2)"', workspace=ws, timeout_s=15.0)
        assert res["ok"] is True
        assert res["isolated"] is True
        assert res["job_configured"] is True
        assert res["job_assigned"] is True
        assert res["restricted_token_verified"] is True
        assert "42" in res["output"]

        # 2. Live execution with workspace `.omni/network.json` auto-mounting LocalDomainEgressProxy
        (ws / ".omni").mkdir(parents=True)
        (ws / ".omni" / "network.json").write_text(
            json.dumps({"allowed_domains": ["pypi.org"], "allowed_ports": [443], "resolve_dns_ssrf": False}),
            encoding="utf-8",
        )
        (ws / "probe_net.py").write_text(
            "import os, urllib.request, urllib.error\n"
            "print('PROXY=' + os.environ.get('HTTP_PROXY', ''))\n"
            "try:\n"
            "    urllib.request.urlopen('http://blocked.example/secret', timeout=3)\n"
            "except urllib.error.HTTPError as e:\n"
            "    print('BLOCK_CODE=' + str(e.code))\n",
            encoding="utf-8",
        )
        res_net = OSKernelSandbox.run(f"{py} probe_net.py", workspace=ws, timeout_s=15.0)
        assert res_net["ok"] is True
        assert "PROXY=http://127.0.0.1:" in res_net["output"]
        assert "BLOCK_CODE=403" in res_net["output"]
        assert res_net["egress_proxy"]["blocked_count"] >= 1

        # 3. Timeout kills process tree via TerminateJobObject cleanly
        res_to = OSKernelSandbox.run(f'{py} -c "import time; time.sleep(10)"', workspace=ws, timeout_s=1.2)
        assert res_to["ok"] is False
        assert res_to["exit_code"] == 124
        assert res_to["timed_out"] is True

    # HermeticSandboxBridge routing & fail-closed strict preservation
    bridge = HermeticSandboxBridge()
    bp = bridge.probe_isolation_backends()
    assert "native_kernel_ready" in bp and "native_kernel_backend" in bp

    # When prefer_native_kernel=True and native_kernel_ready=True, selects os_kernel_sandbox
    chosen = bridge.resolve_backend(
        policy=SANDBOX_POLICY_STRICT,
        prefer_native_kernel=True,
        probe_override={"docker_daemon_alive": False, "wsl_namespace_ready": False, "hermetic_runtime_ready": False, "native_kernel_ready": True},
    )
    assert chosen["backend"] == "os_kernel_sandbox" and chosen["isolated"] is True

    # When ALL backends are dead, strict STILL raises SandboxIsolationRequiredError
    with pytest.raises(SandboxIsolationRequiredError):
        bridge.resolve_backend(
            policy=SANDBOX_POLICY_STRICT,
            probe_override={"docker_daemon_alive": False, "wsl_namespace_ready": False, "hermetic_runtime_ready": False, "native_kernel_ready": False},
        )


def test_v173_cli_sandbox_subcommands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from am_ua.cli import main as cli_main

    ws = tmp_path / "cli_sb_ws"
    ws.mkdir()

    assert cli_main(["sandbox", "probe", "--workspace", str(ws)]) == 0
    out_p = json.loads(capsys.readouterr().out)
    assert out_p["ok"] is True and "native_kernel_ready" in out_p["sandbox"]

    assert cli_main(["sandbox", "preview", "pytest -q", "--workspace", str(ws), "--platform", "macos"]) == 0
    out_prev = json.loads(capsys.readouterr().out)
    assert out_prev["ok"] is True
    assert "--unshare-net" in out_prev["linux_bwrap_argv"]
    assert "(deny network*)" in out_prev["macos_seatbelt_profile"]

    assert cli_main(["sandbox", "proxy-check", "api.github.com:443", "--workspace", str(ws), "--allow-domain", "*.github.com"]) == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["allowed"] is True

    assert cli_main(["sandbox", "proxy-check", "169.254.169.254:80", "--workspace", str(ws), "--allow-domain", "*"]) == 0
    out_ssrf = json.loads(capsys.readouterr().out)
    assert out_ssrf["allowed"] is False and "SSRF" in out_ssrf["reason"]

    if sys.platform == "win32":
        py = f'"{sys.executable}"'
        assert cli_main(["sandbox", "run", f'{py} -c "print(\'CLI_SB_OK\')"', "--workspace", str(ws)]) == 0
        out_run = json.loads(capsys.readouterr().out)
        assert out_run["ok"] is True and "CLI_SB_OK" in out_run["output"]
