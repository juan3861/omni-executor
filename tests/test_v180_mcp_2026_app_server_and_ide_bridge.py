"""v18.0.0 MCP 2025/2026 Bidirectional Protocol, OAuth 2.1 PKCE, RFC 6455 App-Server & VS Code Thin-Client suite."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
import threading
import time
from typing import Any, Dict, List
import urllib.parse
import urllib.request

import pytest

from am_ua.cognition.llm_pricing_and_specs import LLMResponse
from am_ua.execution.mcp_federation import AetherMindMCPServer, MCPFederationHub
from am_ua.execution.mcp_protocol_2026 import (
    MCP_PROTOCOL_VERSION_2025,
    MCPElicitationHandler,
    MCPSamplingHandler,
    OAuth21PKCEClient,
    OAuthTokenBundle,
    generate_pkce_pair,
    validate_elicitation_schema,
)
from am_ua.runtime.app_server import (
    OmniAppServer,
    WS_OP_CLOSE,
    WS_OP_PING,
    WS_OP_PONG,
    WS_OP_TEXT,
    compute_websocket_accept,
    encode_ws_frame,
    read_ws_frame,
)
from am_ua.security.blind_vault import BlindSecretVault


ROOT = Path(__file__).resolve().parents[1]


class _FakeSamplingLLM:
    def __init__(self, reply: str = "governed_completion_ok", cost: float = 0.05) -> None:
        self.reply = reply
        self.cost = cost
        self.seen_max_tokens: List[int] = []
        self.seen_messages: List[List[Dict[str, Any]]] = []

    def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> LLMResponse:
        self.seen_messages.append(messages)
        self.seen_max_tokens.append(int(kwargs.get("max_tokens") or 0))
        return LLMResponse(
            text=self.reply,
            provider="fake",
            model="fake-mcp-model",
            latency_ms=1.0,
            prompt_tokens=20,
            completion_tokens=10,
            cost_usd=self.cost,
        )


def test_v180_mcp_bidirectional_sampling_and_elicitation() -> None:
    # 1. Server advertises MCP 2025-06-18 with sampling + elicitation capabilities
    srv = AetherMindMCPServer()
    init_resp = srv.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION_2025
    assert "sampling" in init_resp["result"]["capabilities"]
    assert "elicitation" in init_resp["result"]["capabilities"]

    # 2. Governed sampling/createMessage (max_tokens clamp, approval gate, budget cap)
    fake_llm = _FakeSamplingLLM(reply="summary complete", cost=0.10)
    sampling = MCPSamplingHandler(
        llm_client=fake_llm,
        max_tokens_cap=256,
        max_cost_usd=0.15,
        approval_fn=lambda req: req["message_count"] <= 2,
    )
    elicitation = MCPElicitationHandler(
        responder_fn=lambda msg, schema: (
            {"action": "accept", "content": {"env": "staging", "retries": 3}}
            if "deploy" in msg.lower()
            else {"action": "decline"}
        )
    )
    hub = MCPFederationHub()
    hub.configure_bidirectional_handlers(sampling_handler=sampling, elicitation_handler=elicitation)
    assert hub.session_status()["bidirectional_sampling"] is True
    assert hub.session_status()["bidirectional_elicitation"] is True

    # Allowed sampling call clamps maxTokens 9999 -> 256
    s_ok = hub.handle_server_request(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "sampling/createMessage",
            "params": {
                "messages": [{"role": "user", "content": {"type": "text", "text": "Summarize diff"}}],
                "maxTokens": 9999,
            },
        }
    )
    assert "result" in s_ok
    assert s_ok["result"]["content"]["text"] == "summary complete"
    assert fake_llm.seen_max_tokens[-1] == 256

    # Approval declined (>2 messages) -> -32001 error
    s_deny = hub.handle_server_request(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "sampling/createMessage",
            "params": {
                "messages": [
                    {"role": "user", "content": "m1"},
                    {"role": "user", "content": "m2"},
                    {"role": "user", "content": "m3"},
                ],
                "maxTokens": 64,
            },
        }
    )
    assert s_deny["error"]["code"] == -32001

    # Budget exhaustion: second allowed call pushes spent to 0.20 > 0.15, third call blocked
    hub.handle_server_request(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "sampling/createMessage",
            "params": {"messages": [{"role": "user", "content": "call2"}], "maxTokens": 64},
        }
    )
    s_over = hub.handle_server_request(
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "sampling/createMessage",
            "params": {"messages": [{"role": "user", "content": "call3"}], "maxTokens": 64},
        }
    )
    assert s_over["error"]["code"] == -32001 and "budget" in s_over["error"]["message"].lower()

    # 3. Governed elicitation/create with strict JSON Schema validation
    el_schema = {
        "type": "object",
        "required": ["env", "retries"],
        "additionalProperties": False,
        "properties": {
            "env": {"type": "string", "enum": ["dev", "staging", "prod"]},
            "retries": {"type": "integer", "minimum": 1, "maximum": 5},
        },
    }
    el_ok = hub.handle_server_request(
        {
            "jsonrpc": "2.0",
            "id": 20,
            "method": "elicitation/create",
            "params": {"message": "Confirm deploy parameters", "requestedSchema": el_schema},
        }
    )
    assert el_ok["result"]["action"] == "accept"
    assert el_ok["result"]["content"] == {"env": "staging", "retries": 3}

    # Invalid elicitation payload fails schema validation cleanly
    ok_bad, errs_bad = validate_elicitation_schema({"env": "invalid", "retries": 99, "extra": 1}, el_schema)
    assert ok_bad is False and len(errs_bad) == 3

    el_decline = hub.handle_server_request(
        {
            "jsonrpc": "2.0",
            "id": 21,
            "method": "elicitation/create",
            "params": {"message": "Unrelated prompt", "requestedSchema": el_schema},
        }
    )
    assert el_decline["result"]["action"] == "decline"


def test_v180_oauth21_pkce_vault_and_auto_refresh(tmp_path: Path) -> None:
    pair = generate_pkce_pair(64)
    assert 43 <= len(pair.code_verifier) <= 128
    expected_chal = base64.urlsafe_b64encode(hashlib.sha256(pair.code_verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    assert pair.code_challenge == expected_chal
    assert pair.code_challenge_method == "S256"

    # Spin up local mock OAuth 2.1 + RFC 9728 Protected Resource Metadata server
    state_box: Dict[str, Any] = {"expected_challenge": pair.code_challenge, "refreshes": 0}

    class _OAuthHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/.well-known/oauth-protected-resource":
                body = json.dumps(
                    {
                        "resource": f"http://127.0.0.1:{self.server.server_address[1]}",  # type: ignore[attr-defined]
                        "authorization_servers": [f"http://127.0.0.1:{self.server.server_address[1]}"],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8")
            form = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
            grant = form.get("grant_type")
            if grant == "authorization_code":
                ver = form.get("code_verifier", "")
                chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
                if chal != state_box["expected_challenge"]:
                    self.send_response(400)
                    self.end_headers()
                    return
                resp_obj = {
                    "access_token": "tok_initial_pkce_ok",
                    "token_type": "Bearer",
                    "refresh_token": "ref_initial_01",
                    "expires_in": 3600,
                    "scope": "mcp:tools",
                }
            elif grant == "refresh_token":
                state_box["refreshes"] += 1
                resp_obj = {
                    "access_token": f"tok_refreshed_{state_box['refreshes']}",
                    "token_type": "Bearer",
                    "refresh_token": "ref_rotated_02",
                    "expires_in": 3600,
                }
            else:
                self.send_response(400)
                self.end_headers()
                return
            body = json.dumps(resp_obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return None

    srv = socketserver.TCPServer(("127.0.0.1", 0), _OAuthHandler)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thr.start()
    try:
        meta = OAuth21PKCEClient.discover_protected_resource_metadata(
            f"http://127.0.0.1:{port}",
            allow_insecure_loopback=True,
        )
        assert "authorization_servers" in meta

        # Non-loopback HTTP endpoint must fail closed
        bad_client = OAuth21PKCEClient(
            client_id="c1",
            authorization_endpoint="http://insecure.example/authorize",
            token_endpoint="http://insecure.example/token",
        )
        with pytest.raises(ValueError, match="HTTPS"):
            bad_client.build_authorization_url()

        vault = BlindSecretVault(tmp_path / "vault.json")
        oauth = OAuth21PKCEClient(
            client_id="omni-cli",
            authorization_endpoint=f"http://127.0.0.1:{port}/authorize",
            token_endpoint=f"http://127.0.0.1:{port}/token",
            scopes=("mcp:tools",),
            vault=vault,
            allow_insecure_loopback=True,
        )
        auth_req = oauth.build_authorization_url(pkce=pair, resource="https://mcp.example")
        assert "code_challenge_method=S256" in auth_req["authorization_url"]
        assert f"code_challenge={pair.code_challenge}" in auth_req["authorization_url"]

        bundle = oauth.exchange_code("auth-code-123", code_verifier=pair.code_verifier)
        assert bundle.access_token == "tok_initial_pkce_ok"
        oauth.save_to_vault("remote_mcp", bundle)
        loaded = oauth.load_from_vault("remote_mcp")
        assert loaded is not None and loaded.access_token == "tok_initial_pkce_ok"

        # Test auto-refresh via MCPFederationHub when token is expired
        expired = OAuthTokenBundle(
            access_token="tok_old",
            refresh_token="ref_initial_01",
            expires_at=time.time() - 10.0,
        )
        oauth.save_to_vault("remote_mcp", expired)
        hub = MCPFederationHub()
        hub.register_oauth_client("remote_mcp", oauth)
        hdr = hub.get_oauth_authorization_header("remote_mcp")
        assert hdr == "Bearer tok_refreshed_1"
        assert state_box["refreshes"] == 1
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=2.0)


def _ws_connect(host: str, port: int, path: str, *, headers: Dict[str, str] | None = None) -> tuple[socket.socket, bytes]:
    sock = socket.create_connection((host, port), timeout=5.0)
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    hdrs = {
        "Host": f"{host}:{port}",
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Key": key,
        "Sec-WebSocket-Version": "13",
    }
    if headers:
        hdrs.update(headers)
    req = f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    sock.sendall(req.encode("ascii"))
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    return sock, bytes(buf)


def test_v180_live_rfc6455_websocket_app_server_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # RFC 6455 Section 4.2.2 canonical test vector
    assert compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

    ws = tmp_path / "app_ws"
    ws.mkdir()
    token = "omni-test-token-v180"

    with OmniAppServer(ws, host="127.0.0.1", port=0, auth_token=token) as srv:
        # 1. HTTP /health endpoint
        with urllib.request.urlopen(srv.health_url, timeout=5.0) as r:
            health = json.loads(r.read().decode("utf-8"))
        assert health["ok"] is True and health["version"] == "18.0.0"

        # 2. Unauthorized WebSocket rejected with 401
        bad_sock, bad_head = _ws_connect("127.0.0.1", srv.port, "/ws", headers={"Authorization": "Bearer wrong"})
        bad_sock.close()
        assert b"401 Unauthorized" in bad_head

        # 3. Authenticated WebSocket client #1 + client #2 (for live broadcast verification)
        c1, h1 = _ws_connect("127.0.0.1", srv.port, "/ws", headers={"Authorization": f"Bearer {token}"})
        c2, h2 = _ws_connect("127.0.0.1", srv.port, f"/ws?token={token}")
        try:
            assert b"101 Switching Protocols" in h1
            assert b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in h1
            assert b"101 Switching Protocols" in h2

            def _rpc(sock: socket.socket, req_id: int, method: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
                wire = encode_ws_frame(
                    json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}).encode("utf-8"),
                    opcode=WS_OP_TEXT,
                    mask=True,
                )
                sock.sendall(wire)
                # Skip any broadcast notifications until matching response id arrives
                for _ in range(10):
                    op, payload = read_ws_frame(sock)
                    assert op == WS_OP_TEXT
                    obj = json.loads(payload.decode("utf-8"))
                    if obj.get("id") == req_id:
                        return obj
                raise AssertionError(f"Did not receive response for id={req_id}")

            init = _rpc(c1, 1, "initialize")
            assert init["result"]["protocolVersion"] == "2026-01"
            assert init["result"]["capabilities"]["diffApproval"] is True

            # Session lifecycle over WebSocket
            s_created = _rpc(c1, 2, "session/create", {"session_id": "ws-s1", "objective": "Ship v18"})
            assert s_created["result"]["session_id"] == "ws-s1"
            s_list = _rpc(c1, 3, "session/list")
            assert any(s["session_id"] == "ws-s1" for s in s_list["result"]["sessions"])
            s_fork = _rpc(c1, 4, "session/fork", {"session_id": "ws-s1", "new_session_id": "ws-s2"})
            assert s_fork["result"]["forked_session_id"] == "ws-s2"

            # Diff approval lifecycle over WebSocket
            apr = _rpc(c1, 5, "approval/request", {"approval_id": "apr-1", "title": "Patch app.py", "diff": "+x=1"})
            assert apr["result"]["status"] == "PENDING"
            apr_done = _rpc(c1, 6, "approval/respond", {"approval_id": "apr-1", "decision": "approve"})
            assert apr_done["result"]["status"] == "APPROVED"

            # Elicitation lifecycle + schema enforcement
            el = _rpc(
                c1,
                7,
                "elicitation/request",
                {
                    "elicitation_id": "el-1",
                    "message": "Pick target branch",
                    "requestedSchema": {"type": "object", "required": ["branch"], "properties": {"branch": {"type": "string"}}},
                },
            )
            assert el["result"]["status"] == "PENDING"
            el_bad = _rpc(c1, 8, "elicitation/respond", {"elicitation_id": "el-1", "action": "accept", "content": {}})
            assert el_bad["error"]["code"] == -32602
            el_ok = _rpc(c1, 9, "elicitation/respond", {"elicitation_id": "el-1", "action": "accept", "content": {"branch": "main"}})
            assert el_ok["result"]["status"] == "ACCEPT"

            # Spec / Agents / Sandbox inspection over WebSocket
            assert "specs" in _rpc(c1, 10, "spec/list")["result"]
            assert "agents" in _rpc(c1, 11, "agents/list")["result"]
            assert "backend" in _rpc(c1, 12, "sandbox/probe")["result"]

            # WebSocket PING -> PONG frame
            c1.sendall(encode_ws_frame(b"hb", opcode=WS_OP_PING, mask=True))
            op_pong, pl_pong = read_ws_frame(c1)
            while op_pong == WS_OP_TEXT:
                op_pong, pl_pong = read_ws_frame(c1)
            assert op_pong == WS_OP_PONG and pl_pong == b"hb"

            # Live broadcast received by client #2
            delivered = srv.broadcast_event("token.delta", {"delta": "hello-ide"})
            assert delivered >= 2
            seen_delta = False
            c2.settimeout(3.0)
            for _ in range(15):
                op2, pl2 = read_ws_frame(c2)
                if op2 == WS_OP_TEXT:
                    msg2 = json.loads(pl2.decode("utf-8"))
                    if msg2.get("method") == "omni/event" and (msg2.get("params") or {}).get("delta") == "hello-ide":
                        seen_delta = True
                        break
            assert seen_delta is True

            # Clean close frame
            c1.sendall(encode_ws_frame(b"", opcode=WS_OP_CLOSE, mask=True))
        finally:
            c1.close()
            c2.close()

    # CLI `app-server --no-block` smoke
    from am_ua.cli import main as cli_main

    assert cli_main(["app-server", "--workspace", str(ws), "--port", "0", "--no-block"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["ok"] is True and cli_out["service"] == "omni-app-server" and cli_out["port"] > 0


def test_v180_vscode_thin_client_extension_manifest_and_protocol() -> None:
    ext_dir = ROOT / "editors" / "vscode"
    pkg_path = ext_dir / "package.json"
    js_path = ext_dir / "src" / "extension.js"
    readme_path = ext_dir / "README.md"
    assert pkg_path.is_file() and js_path.is_file() and readme_path.is_file()

    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    assert pkg["name"] == "omni-executor-vscode"
    assert pkg["version"] == "18.0.0"
    assert (ext_dir / pkg["main"]).is_file()

    # Icon referenced by activitybar exists
    containers = pkg["contributes"]["viewsContainers"]["activitybar"]
    assert containers and (ext_dir / containers[0]["icon"]).is_file()

    cmds = {c["command"] for c in pkg["contributes"]["commands"]}
    assert {"omni.connect", "omni.spec", "omni.worktree", "omni.eval", "omni.approveDiff", "omni.rejectDiff"} <= cmds

    js_txt = js_path.read_text(encoding="utf-8")
    assert "OmniAppServerClient" in js_txt
    assert "aethermind" not in js_txt.lower()

    # If node is installed, run live JS protocol smoke test on extension.js
    node_bin = shutil.which("node")
    if node_bin:
        smoke = (
            f"const ext = require({json.dumps(str(js_path))});"
            "const c = new ext.OmniAppServerClient('ws://127.0.0.1:8777/ws', 'tok123');"
            "if (!c.buildConnectUrl().includes('token=tok123')) process.exit(2);"
            "const req = c.buildJsonRpcRequest('initialize', {});"
            "if (req.jsonrpc !== '2.0' || req.method !== 'initialize') process.exit(3);"
            "let got = null; c.onEvent((e) => { got = e; });"
            "c.handleIncomingMessage(JSON.stringify({jsonrpc:'2.0', method:'omni/event', params:{event:'ping'}}));"
            "if (!got || got.event !== 'ping') process.exit(4);"
            "if (!ext.renderSidebarHtml().includes('Approve Diff')) process.exit(5);"
            "console.log('VSCODE_EXT_NODE_SMOKE_OK');"
        )
        proc = subprocess.run([node_bin, "-e", smoke], capture_output=True, text=True, timeout=15, check=False)
        assert proc.returncode == 0 and "VSCODE_EXT_NODE_SMOKE_OK" in proc.stdout, proc.stderr
