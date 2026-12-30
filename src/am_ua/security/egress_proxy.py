"""Local Domain-Allowlist HTTP/HTTPS Egress Proxy (`am_ua.security.egress_proxy`, v17.3.0).

Zero-dependency stdlib loopback (`127.0.0.1:<ephemeral>`) proxy enforcing:
  1. Per-mission domain allowlist / denylist loaded from `<workspace>/.omni/network.json`
     or constructed programmatically (`EgressNetworkPolicy`).
  2. Strict SSRF / RFC1918 / loopback / link-local / cloud metadata IP blocking via
     `SSRFValidator` (including DNS resolution anti-rebinding checks prior to connecting).
  3. Full support for HTTPS `CONNECT host:port` tunneling and plain HTTP proxy forwarding
     with fail-closed `403 Forbidden` responses and structured per-request audit logs.
  4. `proxy_env()` helper exporting `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` for child
     sandboxed processes.

OMNI_TOPOLOGY_V2 compliant (`security` organ): stdlib + `am_ua.security.runtime_taint`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import select
import socket
import socketserver
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from am_ua.security.runtime_taint import SSRFValidator


def _match_domain(host: str, pattern: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    p = (pattern or "").strip().lower().rstrip(".")
    if not h or not p:
        return False
    if p == "*":
        return True
    if p.startswith("*."):
        suffix = p[2:]
        return h == suffix or h.endswith("." + suffix)
    if p.startswith("."):
        suffix = p[1:]
        return h == suffix or h.endswith("." + suffix)
    return h == p


@dataclass(frozen=True)
class EgressNetworkPolicy:
    """Declarative domain/port egress allowlist policy (fail-closed by default)."""

    allowed_domains: Tuple[str, ...] = ()
    blocked_domains: Tuple[str, ...] = ()
    allowed_ports: Tuple[int, ...] = (80, 443)
    default_deny: bool = True
    allow_loopback_targets: bool = False
    resolve_dns_ssrf: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EgressNetworkPolicy":
        raw_allow = data.get("allowed_domains") or ()
        raw_block = data.get("blocked_domains") or ()
        raw_ports = data.get("allowed_ports") or (80, 443)
        return cls(
            allowed_domains=tuple(str(x).strip().lower() for x in raw_allow if str(x).strip()),
            blocked_domains=tuple(str(x).strip().lower() for x in raw_block if str(x).strip()),
            allowed_ports=tuple(int(p) for p in raw_ports),
            default_deny=bool(data.get("default_deny", True)),
            allow_loopback_targets=bool(data.get("allow_loopback_targets", False)),
            resolve_dns_ssrf=bool(data.get("resolve_dns_ssrf", True)),
        )

    @classmethod
    def load_from_workspace(cls, workspace: Path | str) -> Optional["EgressNetworkPolicy"]:
        """Load `<workspace>/.omni/network.json` if present."""
        cfg = Path(workspace).resolve() / ".omni" / "network.json"
        if not cfg.is_file():
            return None
        try:
            raw = json.loads(cfg.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(raw, dict):
            return None
        return cls.from_dict(raw)

    def evaluate(
        self,
        host: str,
        port: int,
        *,
        resolve_dns: Optional[bool] = None,
    ) -> Tuple[bool, str]:
        """Evaluate whether outbound egress to `host:port` is permitted."""
        h = (host or "").strip().lower().strip("[]").rstrip(".")
        if not h:
            return False, "missing target host"
        if self.allowed_ports and int(port) not in self.allowed_ports:
            return False, f"port {port} not in allowed_ports {list(self.allowed_ports)}"

        # Explicit denylist always wins
        for pat in self.blocked_domains:
            if _match_domain(h, pat):
                return False, f"host '{h}' matched blocked_domains rule '{pat}'"

        # Anti-SSRF check (blocks loopback/RFC1918/metadata/internal unless loopback explicitly permitted)
        if not self.allow_loopback_targets:
            if h in SSRFValidator.BLOCKED_HOSTNAMES or h.endswith(".local") or h.endswith(".internal"):
                return False, f"SSRF blocked internal hostname '{h}'"
            ip_err = SSRFValidator._is_forbidden_ip(h)
            if ip_err:
                return False, f"SSRF {ip_err}"

        # Allowlist check
        if self.allowed_domains:
            if not any(_match_domain(h, pat) for pat in self.allowed_domains):
                return False, f"host '{h}' not in allowed_domains {list(self.allowed_domains)}"
        elif self.default_deny:
            return False, f"default_deny active and allowed_domains is empty (rejected '{h}')"

        # Optional DNS anti-rebinding check
        do_dns = self.resolve_dns_ssrf if resolve_dns is None else bool(resolve_dns)
        if do_dns and not self.allow_loopback_targets:
            try:
                infos = socket.getaddrinfo(h, int(port), type=socket.SOCK_STREAM)
                for info in infos:
                    addr = str(info[4][0])
                    err = SSRFValidator._is_forbidden_ip(addr)
                    if err:
                        return False, f"DNS rebinding blocked for '{h}' ({err})"
            except OSError:
                return False, f"DNS resolution failed for '{h}'"

        return True, "allowed"


def _parse_connect_authority(target: str) -> Tuple[str, int]:
    t = (target or "").strip()
    if t.startswith("["):
        end = t.find("]")
        if end != -1:
            host = t[1:end]
            rest = t[end + 1 :]
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 443
            return host, port
    if ":" in t:
        host_p, port_s = t.rsplit(":", 1)
        if port_s.isdigit():
            return host_p, int(port_s)
    return t, 443


def _relay_bidirectional(
    client_sock: socket.socket,
    upstream_sock: socket.socket,
    *,
    idle_timeout_s: float = 15.0,
) -> Tuple[int, int]:
    sent_up = 0
    recv_down = 0
    sockets = [client_sock, upstream_sock]
    while True:
        try:
            readable, _, exceptional = select.select(sockets, [], sockets, idle_timeout_s)
        except OSError:
            break
        if exceptional or not readable:
            break
        closed = False
        for sock in readable:
            try:
                chunk = sock.recv(16384)
            except OSError:
                closed = True
                break
            if not chunk:
                closed = True
                break
            if sock is client_sock:
                upstream_sock.sendall(chunk)
                sent_up += len(chunk)
            else:
                client_sock.sendall(chunk)
                recv_down += len(chunk)
        if closed:
            break
    return sent_up, recv_down


class _ProxyTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: Any,
        *,
        proxy_owner: "LocalDomainEgressProxy",
    ) -> None:
        self.proxy_owner = proxy_owner
        super().__init__(server_address, handler_cls)


class _EgressProxyHandler(socketserver.StreamRequestHandler):
    """Handles HTTP/1.1 proxy requests and HTTPS `CONNECT` tunnels under EgressNetworkPolicy."""

    def _send_error_response(self, status: int, title: str, reason: str) -> None:
        body = json.dumps({"ok": False, "blocked": True, "reason": reason}).encode("utf-8")
        safe_hdr = reason.replace("\r", " ").replace("\n", " ")[:240]
        raw = (
            f"HTTP/1.1 {status} {title}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"X-Omni-Egress-Block: {safe_hdr}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8") + body
        try:
            self.connection.sendall(raw)
        except OSError:
            pass

    def handle(self) -> None:
        owner: LocalDomainEgressProxy = getattr(self.server, "proxy_owner")
        self.connection.settimeout(owner.request_timeout_s)
        try:
            req_line_b = self.rfile.readline(8192)
        except OSError:
            return
        if not req_line_b:
            return
        req_line = req_line_b.decode("iso-8859-1", errors="replace").strip()
        parts = req_line.split()
        if len(parts) < 3:
            self._send_error_response(400, "Bad Request", "Malformed proxy request line")
            return
        method, target, version = parts[0].upper(), parts[1], parts[2]

        # Read headers
        headers: List[Tuple[str, str]] = []
        content_length = 0
        for _ in range(128):
            try:
                hline_b = self.rfile.readline(8192)
            except OSError:
                return
            if not hline_b or hline_b in (b"\r\n", b"\n"):
                break
            hline = hline_b.decode("iso-8859-1", errors="replace").strip()
            if ":" in hline:
                hk, hv = hline.split(":", 1)
                hk_s = hk.strip()
                hv_s = hv.strip()
                headers.append((hk_s, hv_s))
                if hk_s.lower() == "content-length" and hv_s.isdigit():
                    content_length = min(10_000_000, int(hv_s))

        if method == "CONNECT":
            host, port = _parse_connect_authority(target)
            allowed, reason = owner.policy.evaluate(host, port)
            if not allowed:
                owner._record_event(method=method, host=host, port=port, allowed=False, reason=reason)
                self._send_error_response(403, "Forbidden", reason)
                return
            try:
                upstream = socket.create_connection((host, port), timeout=owner.connect_timeout_s)
            except OSError as exc:
                err_msg = f"Upstream connect failed for {host}:{port}: {exc}"
                owner._record_event(method=method, host=host, port=port, allowed=False, reason=err_msg)
                self._send_error_response(502, "Bad Gateway", err_msg)
                return
            try:
                self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: OmniExecutor-EgressProxy\r\n\r\n")
                sent_up, recv_down = _relay_bidirectional(
                    self.connection,
                    upstream,
                    idle_timeout_s=owner.idle_timeout_s,
                )
                owner._record_event(
                    method=method,
                    host=host,
                    port=port,
                    allowed=True,
                    reason="allowed",
                    bytes_sent=sent_up,
                    bytes_received=recv_down,
                )
            finally:
                try:
                    upstream.close()
                except OSError:
                    pass
            return

        # Standard HTTP proxy request (e.g., GET http://example.com/path HTTP/1.1)
        parsed = urlsplit(target)
        host = (parsed.hostname or "").strip()
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        if not host:
            for hk, hv in headers:
                if hk.lower() == "host":
                    host, port = _parse_connect_authority(hv)
                    if ":" not in hv:
                        port = 80
                    break
        allowed, reason = owner.policy.evaluate(host, port)
        if not allowed:
            owner._record_event(method=method, host=host, port=port, allowed=False, reason=reason)
            self._send_error_response(403, "Forbidden", reason)
            return

        body = self.rfile.read(content_length) if content_length > 0 else b""
        path_q = parsed.path or "/"
        if parsed.query:
            path_q = f"{path_q}?{parsed.query}"
        fwd_headers = [
            (k, v)
            for k, v in headers
            if k.lower() not in ("proxy-connection", "proxy-authorization", "connection")
        ]
        fwd_headers.append(("Connection", "close"))
        if not any(k.lower() == "host" for k, _ in fwd_headers):
            host_val = host if port == 80 else f"{host}:{port}"
            fwd_headers.insert(0, ("Host", host_val))
        req_wire = (
            f"{method} {path_q} {version}\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in fwd_headers)
            + "\r\n"
        ).encode("iso-8859-1", errors="replace") + body

        try:
            upstream = socket.create_connection((host, port), timeout=owner.connect_timeout_s)
        except OSError as exc:
            err_msg = f"Upstream connect failed for {host}:{port}: {exc}"
            owner._record_event(method=method, host=host, port=port, allowed=False, reason=err_msg)
            self._send_error_response(502, "Bad Gateway", err_msg)
            return
        recv_down = 0
        try:
            upstream.settimeout(owner.request_timeout_s)
            upstream.sendall(req_wire)
            while True:
                chunk = upstream.recv(16384)
                if not chunk:
                    break
                self.connection.sendall(chunk)
                recv_down += len(chunk)
            owner._record_event(
                method=method,
                host=host,
                port=port,
                allowed=True,
                reason="allowed",
                bytes_sent=len(req_wire),
                bytes_received=recv_down,
            )
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass


class LocalDomainEgressProxy:
    """Loopback (`127.0.0.1`) domain-allowlist HTTP/HTTPS egress proxy with structured audit log."""

    def __init__(
        self,
        policy: Optional[EgressNetworkPolicy] = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        connect_timeout_s: float = 8.0,
        request_timeout_s: float = 15.0,
        idle_timeout_s: float = 15.0,
    ) -> None:
        self.policy = policy or EgressNetworkPolicy()
        self._bind_host = host
        self._bind_port = int(port)
        self.connect_timeout_s = float(connect_timeout_s)
        self.request_timeout_s = float(request_timeout_s)
        self.idle_timeout_s = float(idle_timeout_s)
        self._lock = threading.RLock()
        self._audit_log: List[Dict[str, Any]] = []
        self._server: Optional[_ProxyTCPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._server is None:
            return self._bind_port
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self._bind_host}:{self.port}"

    def _record_event(
        self,
        *,
        method: str,
        host: str,
        port: int,
        allowed: bool,
        reason: str,
        bytes_sent: int = 0,
        bytes_received: int = 0,
    ) -> None:
        with self._lock:
            self._audit_log.append(
                {
                    "ts": round(time.time(), 3),
                    "method": method,
                    "host": host,
                    "port": int(port),
                    "allowed": bool(allowed),
                    "reason": reason,
                    "bytes_sent": int(bytes_sent),
                    "bytes_received": int(bytes_received),
                }
            )

    def get_audit_log(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(e) for e in self._audit_log]

    def summary(self) -> Dict[str, Any]:
        log = self.get_audit_log()
        return {
            "url": self.url if self._server is not None else "",
            "running": self._server is not None,
            "total_requests": len(log),
            "allowed_count": sum(1 for e in log if e["allowed"]),
            "blocked_count": sum(1 for e in log if not e["allowed"]),
            "policy": self.policy.to_dict(),
            "events": log,
        }

    def proxy_env(self) -> Dict[str, str]:
        if self._server is None:
            raise RuntimeError("LocalDomainEgressProxy must be started before calling proxy_env()")
        u = self.url
        return {
            "HTTP_PROXY": u,
            "HTTPS_PROXY": u,
            "ALL_PROXY": u,
            "http_proxy": u,
            "https_proxy": u,
            "all_proxy": u,
            "NO_PROXY": "",
            "no_proxy": "",
        }

    def start(self) -> str:
        if self._server is not None:
            return self.url
        self._server = _ProxyTCPServer((self._bind_host, self._bind_port), _EgressProxyHandler, proxy_owner=self)
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        return self.url

    def stop(self) -> None:
        srv = self._server
        self._server = None
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        thr = self._thread
        self._thread = None
        if thr is not None:
            thr.join(timeout=2.0)

    def __enter__(self) -> "LocalDomainEgressProxy":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop()


__all__ = [
    "EgressNetworkPolicy",
    "LocalDomainEgressProxy",
]
