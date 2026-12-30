"""Omni App-Server: Pure-Stdlib RFC 6455 WebSocket + JSON-RPC 2.0 Multi-Surface Control Plane (`am_ua.runtime.app_server`, v18.0.0).

Inspired by OpenAI Codex `app-server` and ACP:
  - Pure-stdlib RFC 6455 WebSocket server bound strictly to loopback (`127.0.0.1:<port>`)
    with SHA-1/Base64 `Sec-WebSocket-Accept` handshake, full frame encode/decode (small,
    16-bit, 64-bit lengths, client masking, text/ping/pong/close opcodes), and HTTP `/health`.
  - Mandatory constant-time Bearer token authentication (`Authorization: Bearer <token>`,
    `X-Omni-Token`, or `?token=<token>` query string).
  - Unified JSON-RPC 2.0 control plane for CLI, Web Mission Control, and VS Code / Cursor /
    Windsurf thin-client extensions:
      * `initialize`
      * `session/create`, `session/list`, `session/get`, `session/fork`
      * `approval/request`, `approval/respond`, `approval/list`
      * `elicitation/request`, `elicitation/respond`
      * `events/broadcast` (real-time streaming push to all connected WebSocket subscribers)
      * `spec/list`, `agents/list`, `sandbox/probe`

OMNI_TOPOLOGY_V2 compliant (`runtime` organ): stdlib + `am_ua.runtime.session_store` + `am_ua.execution`.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import secrets
import socket
import socketserver
import struct
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit
import uuid

from am_ua.runtime.session_store import SessionConversationStore


_WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_OP_CONT = 0x0
WS_OP_TEXT = 0x1
WS_OP_BINARY = 0x2
WS_OP_CLOSE = 0x8
WS_OP_PING = 0x9
WS_OP_PONG = 0xA


def compute_websocket_accept(sec_websocket_key: str) -> str:
    """Compute RFC 6455 `Sec-WebSocket-Accept` digest from client `Sec-WebSocket-Key`."""
    digest = hashlib.sha1((sec_websocket_key.strip() + _WS_MAGIC_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def encode_ws_frame(payload: bytes, *, opcode: int = WS_OP_TEXT, mask: bool = False) -> bytes:
    """Encode a single RFC 6455 WebSocket frame (unmasked server->client or masked client->server)."""
    first_byte = 0x80 | (opcode & 0x0F)
    length = len(payload)
    mask_bit = 0x80 if mask else 0x00
    header = bytearray([first_byte])
    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))
    if mask:
        mask_key = secrets.token_bytes(4)
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        return bytes(header) + masked
    return bytes(header) + payload


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("WebSocket peer closed connection")
        buf.extend(chunk)
    return bytes(buf)


def read_ws_frame(sock: socket.socket, *, max_payload_bytes: int = 2_000_000) -> Tuple[int, bytes]:
    """Read and unmask a single RFC 6455 WebSocket frame from `sock`."""
    hdr = _recv_exact(sock, 2)
    b0, b1 = hdr[0], hdr[1]
    opcode = b0 & 0x0F
    is_masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(sock, 8))[0]
    if length > max_payload_bytes:
        raise ValueError(f"WebSocket payload {length} exceeds cap {max_payload_bytes}")
    mask_key = _recv_exact(sock, 4) if is_masked else b""
    payload = _recv_exact(sock, length) if length > 0 else b""
    if is_masked:
        payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return opcode, payload


class _AppServerTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: Tuple[str, int], handler_cls: Any, *, owner: "OmniAppServer") -> None:
        self.owner = owner
        super().__init__(server_address, handler_cls)


class _AppServerHandler(socketserver.BaseRequestHandler):
    """Handles HTTP `/health` probes and authenticated RFC 6455 WebSocket JSON-RPC sessions."""

    def _send_http(self, status: int, title: str, body_obj: Dict[str, Any]) -> None:
        raw = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
        resp = (
            f"HTTP/1.1 {status} {title}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(raw)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8") + raw
        try:
            self.request.sendall(resp)
        except OSError:
            pass

    def handle(self) -> None:
        owner: OmniAppServer = getattr(self.server, "owner")
        conn: socket.socket = self.request
        conn.settimeout(30.0)
        try:
            raw_head = bytearray()
            while b"\r\n\r\n" not in raw_head and len(raw_head) < 16384:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                raw_head.extend(chunk)
        except OSError:
            return
        if b"\r\n\r\n" not in raw_head:
            self._send_http(400, "Bad Request", {"ok": False, "error": "Incomplete HTTP headers"})
            return

        head_txt = bytes(raw_head).split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
        lines = head_txt.splitlines()
        if not lines:
            return
        parts = lines[0].split()
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]
        headers: Dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        parsed = urlsplit(target)
        if parsed.path == "/health" and method == "GET":
            self._send_http(
                200,
                "OK",
                {
                    "ok": True,
                    "service": "omni-app-server",
                    "version": "18.0.0",
                    "clients": owner.connected_client_count(),
                },
            )
            return

        # Authenticate Bearer token (header or query parameter)
        provided_tok = ""
        auth_hdr = headers.get("authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            provided_tok = auth_hdr[7:].strip()
        elif "x-omni-token" in headers:
            provided_tok = headers["x-omni-token"].strip()
        else:
            qs = parse_qs(parsed.query)
            if "token" in qs and qs["token"]:
                provided_tok = qs["token"][0].strip()

        if not secrets.compare_digest(provided_tok, owner.auth_token):
            self._send_http(401, "Unauthorized", {"ok": False, "error": "Invalid or missing Bearer token"})
            return

        ws_key = headers.get("sec-websocket-key", "")
        if headers.get("upgrade", "").lower() != "websocket" or not ws_key:
            self._send_http(426, "Upgrade Required", {"ok": False, "error": "WebSocket Upgrade required"})
            return

        accept = compute_websocket_accept(ws_key)
        handshake = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
        conn.sendall(handshake)

        client_id = f"ws-{uuid.uuid4().hex[:8]}"
        conn_lock = threading.Lock()
        owner._register_client(client_id, conn, conn_lock)
        try:
            conn.settimeout(60.0)
            while owner.is_running:
                try:
                    opcode, payload = read_ws_frame(conn)
                except socket.timeout:
                    continue
                except (ConnectionError, OSError, ValueError):
                    break
                if opcode == WS_OP_CLOSE:
                    with conn_lock:
                        try:
                            conn.sendall(encode_ws_frame(b"", opcode=WS_OP_CLOSE))
                        except OSError:
                            pass
                    break
                if opcode == WS_OP_PING:
                    with conn_lock:
                        conn.sendall(encode_ws_frame(payload, opcode=WS_OP_PONG))
                    continue
                if opcode == WS_OP_PONG:
                    continue
                if opcode == WS_OP_TEXT:
                    raw_text = payload.decode("utf-8", errors="replace")
                    resp_obj = owner.handle_jsonrpc_text(raw_text, client_id=client_id)
                    if resp_obj is not None:
                        wire = encode_ws_frame(json.dumps(resp_obj, ensure_ascii=False, default=str).encode("utf-8"))
                        with conn_lock:
                            conn.sendall(wire)
        finally:
            owner._unregister_client(client_id)


class OmniAppServer:
    """Loopback WebSocket RFC 6455 JSON-RPC 2.0 multi-surface control plane (CLI, Web UI, IDE)."""

    def __init__(
        self,
        workspace: Path | str,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        auth_token: Optional[str] = None,
        session_db: Optional[Path | str] = None,
    ) -> None:
        self.workspace = Path(workspace).resolve()
        self._bind_host = host
        self._bind_port = int(port)
        self.auth_token = auth_token or secrets.token_urlsafe(24)
        self.session_store = SessionConversationStore(
            Path(session_db).resolve() if session_db else (self.workspace / ".omni" / "sessions.db")
        )
        self._lock = threading.RLock()
        self._clients: Dict[str, Tuple[socket.socket, threading.Lock]] = {}
        self._approvals: Dict[str, Dict[str, Any]] = {}
        self._elicitations: Dict[str, Dict[str, Any]] = {}
        self._server: Optional[_AppServerTCPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._custom_handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {}

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def port(self) -> int:
        if self._server is None:
            return self._bind_port
        return int(self._server.server_address[1])

    @property
    def ws_url(self) -> str:
        return f"ws://{self._bind_host}:{self.port}/ws"

    @property
    def health_url(self) -> str:
        return f"http://{self._bind_host}:{self.port}/health"

    def register_method(self, method: str, handler: Callable[[Dict[str, Any]], Any]) -> None:
        with self._lock:
            self._custom_handlers[method] = handler

    def _register_client(self, client_id: str, conn: socket.socket, lock: threading.Lock) -> None:
        with self._lock:
            self._clients[client_id] = (conn, lock)

    def _unregister_client(self, client_id: str) -> None:
        with self._lock:
            self._clients.pop(client_id, None)

    def connected_client_count(self) -> int:
        with self._lock:
            return len(self._clients)

    def broadcast_event(self, event_name: str, payload: Dict[str, Any]) -> int:
        """Push a JSON-RPC 2.0 notification (`omni/event`) to every connected WebSocket client."""
        msg = {
            "jsonrpc": "2.0",
            "method": "omni/event",
            "params": {"event": event_name, "ts": round(time.time(), 3), **payload},
        }
        wire = encode_ws_frame(json.dumps(msg, ensure_ascii=False, default=str).encode("utf-8"))
        with self._lock:
            snapshot = list(self._clients.items())
        delivered = 0
        dead: List[str] = []
        for cid, (conn, clk) in snapshot:
            try:
                with clk:
                    conn.sendall(wire)
                delivered += 1
            except OSError:
                dead.append(cid)
        for cid in dead:
            self._unregister_client(cid)
        return delivered

    def handle_jsonrpc_text(self, raw_text: str, *, client_id: str = "") -> Optional[Dict[str, Any]]:
        try:
            msg = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
        if not isinstance(msg, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC request"}}
        return self.handle_jsonrpc(msg, client_id=client_id)

    def handle_jsonrpc(self, msg: Dict[str, Any], *, client_id: str = "") -> Optional[Dict[str, Any]]:
        req_id = msg.get("id")
        method = str(msg.get("method") or "")
        params = dict(msg.get("params") or {})

        if req_id is None and method.startswith("notifications/"):
            return None

        try:
            result = self._dispatch_method(method, params, client_id=client_id)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": str(exc)}}
        except ValueError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}

    def _dispatch_method(self, method: str, params: Dict[str, Any], *, client_id: str = "") -> Any:
        if method in self._custom_handlers:
            return self._custom_handlers[method](params)

        if method == "initialize":
            return {
                "protocolVersion": "2026-01",
                "serverInfo": {"name": "omni-app-server", "version": "18.0.0"},
                "workspace": str(self.workspace),
                "clientId": client_id,
                "capabilities": {
                    "sessions": True,
                    "streaming": True,
                    "diffApproval": True,
                    "elicitation": True,
                    "specDriven": True,
                    "worktrees": True,
                    "sandbox": True,
                },
            }

        if method == "ping":
            return {"pong": True, "ts": round(time.time(), 3)}

        if method == "session/create":
            sid = str(params.get("session_id") or f"sess-{uuid.uuid4().hex[:10]}")
            objective = str(params.get("objective") or "Interactive IDE session")
            role = str(params.get("role") or "general_engineer")
            workflow = str(params.get("workflow") or "react")
            rec = self.session_store.save_session(
                session_id=sid,
                objective=objective,
                workspace=str(self.workspace),
                role=role,
                workflow=workflow,
                status="ACTIVE",
                turns=0,
                messages=[{"role": "user", "content": objective}],
            )
            self.broadcast_event("session.created", {"session_id": sid, "objective": objective})
            return rec

        if method == "session/list":
            limit = int(params.get("limit") or 20)
            return {"sessions": self.session_store.list_sessions(limit=limit)}

        if method == "session/get":
            sid = str(params.get("session_id") or "")
            loaded_rec = self.session_store.load_session(sid)
            if loaded_rec is None:
                raise ValueError(f"Unknown session_id: {sid!r}")
            return loaded_rec

        if method == "session/fork":
            sid = str(params.get("session_id") or "")
            new_id = params.get("new_session_id")
            return self.session_store.fork_session(sid, new_session_id=str(new_id) if new_id else None)

        if method == "approval/request":
            aid = str(params.get("approval_id") or f"apr-{uuid.uuid4().hex[:8]}")
            card = {
                "approval_id": aid,
                "title": str(params.get("title") or "Action Approval"),
                "diff": str(params.get("diff") or ""),
                "status": "PENDING",
                "created_at": round(time.time(), 3),
            }
            with self._lock:
                self._approvals[aid] = card
            self.broadcast_event("approval.requested", card)
            return card

        if method == "approval/respond":
            aid = str(params.get("approval_id") or "")
            decision = str(params.get("decision") or "").strip().lower()
            if decision not in ("approve", "reject"):
                raise ValueError("decision must be 'approve' or 'reject'")
            with self._lock:
                if aid not in self._approvals:
                    raise ValueError(f"Unknown approval_id: {aid!r}")
                self._approvals[aid]["status"] = "APPROVED" if decision == "approve" else "REJECTED"
                self._approvals[aid]["note"] = str(params.get("note") or "")
                updated = dict(self._approvals[aid])
            self.broadcast_event("approval.resolved", updated)
            return updated

        if method == "approval/list":
            with self._lock:
                return {"approvals": [dict(v) for v in self._approvals.values()]}

        if method == "elicitation/request":
            eid = str(params.get("elicitation_id") or f"el-{uuid.uuid4().hex[:8]}")
            rec = {
                "elicitation_id": eid,
                "message": str(params.get("message") or ""),
                "requestedSchema": dict(params.get("requestedSchema") or {"type": "object", "properties": {}}),
                "status": "PENDING",
            }
            with self._lock:
                self._elicitations[eid] = rec
            self.broadcast_event("elicitation.requested", rec)
            return rec

        if method == "elicitation/respond":
            from am_ua.execution.mcp_protocol_2026 import validate_elicitation_schema

            eid = str(params.get("elicitation_id") or "")
            action = str(params.get("action") or "decline").strip().lower()
            if action not in ("accept", "decline", "cancel"):
                raise ValueError("action must be 'accept', 'decline', or 'cancel'")
            with self._lock:
                if eid not in self._elicitations:
                    raise ValueError(f"Unknown elicitation_id: {eid!r}")
                schema = self._elicitations[eid]["requestedSchema"]
                content = params.get("content")
                if action == "accept":
                    ok, errs = validate_elicitation_schema(content, schema)
                    if not ok:
                        raise ValueError("Schema validation failed: " + "; ".join(errs))
                self._elicitations[eid]["status"] = action.upper()
                self._elicitations[eid]["content"] = content if action == "accept" else None
                updated = dict(self._elicitations[eid])
            self.broadcast_event("elicitation.resolved", updated)
            return updated

        if method == "events/broadcast":
            ev_name = str(params.get("event") or "custom")
            data = dict(params.get("payload") or {})
            cnt = self.broadcast_event(ev_name, data)
            return {"delivered": cnt, "event": ev_name}

        if method == "spec/list":
            from am_ua.execution.project_instructions import SpecDrivenWorkflow

            return {"specs": SpecDrivenWorkflow.list_specs(self.workspace)}

        if method == "agents/list":
            from am_ua.execution.declarative_agents import DeclarativeAgentRegistry

            return {"agents": DeclarativeAgentRegistry(self.workspace).list_agents()}

        if method == "sandbox/probe":
            from am_ua.execution.os_kernel_sandbox import OSKernelSandbox

            return OSKernelSandbox.probe()

        raise KeyError(f"Unknown JSON-RPC method: {method!r}")

    def start(self) -> Dict[str, Any]:
        if self._server is not None:
            return {"ws_url": self.ws_url, "health_url": self.health_url, "port": self.port}
        self._running = True
        self._server = _AppServerTCPServer((self._bind_host, self._bind_port), _AppServerHandler, owner=self)
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        return {"ws_url": self.ws_url, "health_url": self.health_url, "port": self.port}

    def stop(self) -> None:
        self._running = False
        with self._lock:
            clients = list(self._clients.values())
            self._clients.clear()
        for conn, _ in clients:
            try:
                conn.close()
            except OSError:
                pass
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

    def __enter__(self) -> "OmniAppServer":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop()


__all__ = [
    "OmniAppServer",
    "WS_OP_BINARY",
    "WS_OP_CLOSE",
    "WS_OP_PING",
    "WS_OP_PONG",
    "WS_OP_TEXT",
    "compute_websocket_accept",
    "encode_ws_frame",
    "read_ws_frame",
]
