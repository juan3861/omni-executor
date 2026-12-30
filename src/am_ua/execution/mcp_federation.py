"""MCP Federation Client Hub & Sovereign Stdio Server (F8 — Goose / OpenHands / Claude Code MCP).

Unites:
1. `MCPFederationHub`: Connects to external Model Context Protocol (MCP) JSON-RPC 2.0 stdio servers
   via `MCPStdioClient` (`am_ua.perception.polyglot_repomap`), discovers their tools (`tools/list`),
   and dispatches governed `tools/call` invocations.
2. `AetherMindMCPServer`: Exposes AetherMind Universal Agent's sovereign organs (`am_pc_probe`,
   `am_pc_windows`, `am_pc_observe`, `am_skill_list`, `am_skill_forge`, `am_skill_run`) as a
   standards-compliant MCP JSON-RPC 2.0 stdio server (`aether-ua.cmd mcp-serve`).
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from am_ua.execution.adaptive_skills import AdaptiveSkillForge
from am_ua.execution.mcp_protocol_2026 import (
    MCP_PROTOCOL_VERSION_2025,
    MCPElicitationHandler,
    MCPSamplingHandler,
    OAuth21PKCEClient,
    dispatch_mcp_server_initiated_request,
)
from am_ua.execution.pc_automation import PCAutomationEngine
from am_ua.perception.polyglot_repomap import MCPStdioClient
from am_ua.security.secret_redactor import DEFAULT_SECRET_REDACTOR


class MCPFederationHub:
    """Persistent session-pooled MCP client hub with auto-reconnect, circuit breaker & full spec support."""

    def __init__(
        self,
        config_path: Optional[Path | str] = None,
        *,
        persistent: bool = True,
        failure_threshold: int = 3,
        cooldown_s: float = 30.0,
    ) -> None:
        self.config_path = Path(config_path).resolve() if config_path else None
        self.persistent = persistent
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_s = max(1.0, float(cooldown_s))
        self._servers: Dict[str, Dict[str, Any]] = {}
        self._sessions: Dict[str, MCPStdioClient] = {}
        self._failures: Dict[str, int] = {}
        self._circuit_until: Dict[str, float] = {}
        self._oauth_clients: Dict[str, OAuth21PKCEClient] = {}
        self.sampling_handler: Optional[MCPSamplingHandler] = None
        self.elicitation_handler: Optional[MCPElicitationHandler] = None
        self._lock = threading.RLock()
        if self.config_path and self.config_path.is_file():
            self._load_config(self.config_path)

    def _load_config(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            for name, spec in data.get("mcpServers", {}).items():
                cmd = [spec["command"]] + list(spec.get("args", []))
                self.register_server(name, cmd, env=spec.get("env"))
        except Exception:
            pass

    def register_server(
        self,
        name: str,
        command: List[str],
        *,
        cwd: Optional[Path | str] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> None:
        with self._lock:
            self._servers[name] = {
                "command": list(command),
                "cwd": str(cwd) if cwd else None,
                "env": dict(env) if env else None,
            }

    def list_servers(self) -> List[str]:
        return sorted(self._servers.keys())

    def _is_circuit_open(self, server_name: str) -> bool:
        until = self._circuit_until.get(server_name, 0.0)
        if until <= 0.0:
            return False
        if time.monotonic() >= until:
            self._circuit_until.pop(server_name, None)
            self._failures[server_name] = max(0, self.failure_threshold - 1)
            return False
        return True

    def _record_success(self, server_name: str) -> None:
        self._failures[server_name] = 0
        self._circuit_until.pop(server_name, None)

    def _record_failure(self, server_name: str) -> None:
        cnt = self._failures.get(server_name, 0) + 1
        self._failures[server_name] = cnt
        if cnt >= self.failure_threshold:
            self._circuit_until[server_name] = time.monotonic() + self.cooldown_s

    def _get_or_start_client(self, server_name: str, *, timeout_s: float) -> MCPStdioClient:
        spec = self._servers[server_name]
        if self.persistent:
            existing = self._sessions.get(server_name)
            if existing is not None and existing.is_alive():
                return existing
            if existing is not None:
                try:
                    existing.close()
                except Exception:
                    pass
                self._sessions.pop(server_name, None)

        client = MCPStdioClient(
            spec["command"],
            cwd=spec["cwd"],
            env=spec["env"],
            startup_timeout_s=timeout_s,
        )
        client.start()
        if self.persistent:
            self._sessions[server_name] = client
        return client

    def close_server(self, server_name: str) -> bool:
        with self._lock:
            client = self._sessions.pop(server_name, None)
        if client is None:
            return False
        client.close()
        return True

    def close_all(self) -> int:
        with self._lock:
            names = list(self._sessions.keys())
        closed = 0
        for name in names:
            if self.close_server(name):
                closed += 1
        return closed

    def _run_with_session(
        self,
        server_name: str,
        op_fn: Callable[[MCPStdioClient], Dict[str, Any]],
        *,
        timeout_s: float,
    ) -> Dict[str, Any]:
        if server_name not in self._servers:
            return {"ok": False, "error": f"Unknown MCP server: {server_name!r}"}
        with self._lock:
            if self._is_circuit_open(server_name):
                return {"ok": False, "server": server_name, "error": "circuit_open", "circuit_open": True}
            for attempt in range(2):
                client: Optional[MCPStdioClient] = None
                try:
                    client = self._get_or_start_client(server_name, timeout_s=timeout_s)
                    out = op_fn(client)
                    self._record_success(server_name)
                    return out
                except Exception as exc:
                    self._close_or_evict(server_name, client)
                    if attempt == 0 and self.persistent:
                        continue
                    self._record_failure(server_name)
                    return {"ok": False, "server": server_name, "error": str(exc)}
                finally:
                    if not self.persistent and client is not None:
                        client.close()
        return {"ok": False, "server": server_name, "error": "unreachable"}

    def _close_or_evict(self, server_name: str, client: Optional[MCPStdioClient]) -> None:
        self._sessions.pop(server_name, None)
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    def list_server_tools(self, server_name: str, *, timeout_s: float = 15.0) -> Dict[str, Any]:
        return self._run_with_session(
            server_name,
            lambda c: {"ok": True, "server": server_name, "tools": c.list_tools(timeout_s=timeout_s)},
            timeout_s=timeout_s,
        )

    def call_server_tool(
        self,
        server_name: str,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        timeout_s: float = 30.0,
    ) -> Dict[str, Any]:
        def _run_call(c: MCPStdioClient) -> Dict[str, Any]:
            raw = c.call_tool(tool_name, arguments or {}, timeout_s=timeout_s)
            scrubbed, hits = DEFAULT_SECRET_REDACTOR.redact_structure(raw)
            out_d: Dict[str, Any] = {"ok": True, "server": server_name, "tool": tool_name, "result": scrubbed}
            if hits:
                out_d["redacted_secrets"] = hits
            return out_d

        res = self._run_with_session(server_name, _run_call, timeout_s=timeout_s)
        if not res.get("ok") and "tool" not in res:
            res["tool"] = tool_name
        return res

    def list_server_resources(self, server_name: str, *, timeout_s: float = 15.0) -> Dict[str, Any]:
        return self._run_with_session(
            server_name,
            lambda c: {"ok": True, "server": server_name, "resources": c.list_resources(timeout_s=timeout_s)},
            timeout_s=timeout_s,
        )

    def read_server_resource(self, server_name: str, uri: str, *, timeout_s: float = 15.0) -> Dict[str, Any]:
        def _read_res(c: MCPStdioClient) -> Dict[str, Any]:
            raw = c.read_resource(uri, timeout_s=timeout_s)
            scrubbed, hits = DEFAULT_SECRET_REDACTOR.redact_structure(raw)
            out_d: Dict[str, Any] = {"ok": True, "server": server_name, "uri": uri, "result": scrubbed}
            if hits:
                out_d["redacted_secrets"] = hits
            return out_d

        return self._run_with_session(server_name, _read_res, timeout_s=timeout_s)

    def list_server_prompts(self, server_name: str, *, timeout_s: float = 15.0) -> Dict[str, Any]:
        return self._run_with_session(
            server_name,
            lambda c: {"ok": True, "server": server_name, "prompts": c.list_prompts(timeout_s=timeout_s)},
            timeout_s=timeout_s,
        )

    def get_server_prompt(
        self,
        server_name: str,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        timeout_s: float = 15.0,
    ) -> Dict[str, Any]:
        return self._run_with_session(
            server_name,
            lambda c: {
                "ok": True,
                "server": server_name,
                "prompt": name,
                "result": c.get_prompt(name, arguments or {}, timeout_s=timeout_s),
            },
            timeout_s=timeout_s,
        )

    def configure_bidirectional_handlers(
        self,
        *,
        sampling_handler: Optional[MCPSamplingHandler] = None,
        elicitation_handler: Optional[MCPElicitationHandler] = None,
    ) -> None:
        """Attach governed MCP 2025/2026 `sampling/createMessage` and `elicitation/create` handlers."""
        with self._lock:
            if sampling_handler is not None:
                self.sampling_handler = sampling_handler
            if elicitation_handler is not None:
                self.elicitation_handler = elicitation_handler

    def register_oauth_client(self, server_name: str, client: OAuth21PKCEClient) -> None:
        """Attach an OAuth 2.1 + PKCE client to a remote MCP server entry."""
        with self._lock:
            self._oauth_clients[server_name] = client

    def get_oauth_authorization_header(self, server_name: str) -> Optional[str]:
        """Return a valid `Bearer <token>` header from BlindSecretVault (refreshing if expired)."""
        with self._lock:
            oauth = self._oauth_clients.get(server_name)
        if oauth is None:
            return None
        bundle = oauth.load_from_vault(server_name)
        if bundle is None:
            return None
        if bundle.is_expired() and bundle.refresh_token:
            bundle = oauth.refresh_access_token(bundle.refresh_token)
            oauth.save_to_vault(server_name, bundle)
        if not bundle.access_token:
            return None
        return f"{bundle.token_type or 'Bearer'} {bundle.access_token}"

    def handle_server_request(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        """Handle server-initiated `sampling/createMessage` or `elicitation/create` JSON-RPC requests."""
        return dispatch_mcp_server_initiated_request(
            msg,
            sampling_handler=self.sampling_handler,
            elicitation_handler=self.elicitation_handler,
        )

    def session_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "persistent": self.persistent,
                "active_sessions": {n: c.is_alive() for n, c in self._sessions.items()},
                "open_circuits": {n: True for n in list(self._servers) if self._is_circuit_open(n)},
                "bidirectional_sampling": self.sampling_handler is not None,
                "bidirectional_elicitation": self.elicitation_handler is not None,
                "oauth_servers": sorted(self._oauth_clients.keys()),
            }


class AetherMindMCPServer:
    """Standards-compliant JSON-RPC 2.0 MCP Server exposing AetherMind organs over stdio."""

    def __init__(
        self,
        *,
        pc_engine: Optional[PCAutomationEngine] = None,
        skill_forge: Optional[AdaptiveSkillForge] = None,
        security_auditor: Any = None,
    ) -> None:
        self.pc_engine = pc_engine or PCAutomationEngine()
        self.skill_forge = skill_forge or AdaptiveSkillForge()
        self.security_auditor = security_auditor
        self._tools: Dict[str, Tuple[Dict[str, Any], Callable[[Dict[str, Any]], Any]]] = {}
        self._register_default_tools()

    def _register_default_tools(self) -> None:
        self.register_tool(
            name="am_pc_probe",
            description="Probe desktop resolution, active window, OCR readiness, and protected safety zones.",
            input_schema={"type": "object", "properties": {}},
            handler=lambda _: self.pc_engine.probe_capabilities(),
        )
        if self.security_auditor is not None:
            self.register_tool(
                name="am_security_shield",
                description="Run AgentShield static security audit over a directory for secrets, MCP risks, and hook injection.",
                input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
                handler=lambda a: self.security_auditor.scan_directory(a.get("path", ".")).to_dict(),
            )
        self.register_tool(
            name="am_pc_windows",
            description="List visible Windows top-level windows with HWND, PID, and executable.",
            input_schema={
                "type": "object",
                "properties": {"title_filter": {"type": "string"}},
            },
            handler=lambda args: {
                "windows": self.pc_engine.window_organ.list_windows(
                    title_filter=str(args.get("title_filter", "")), limit=40
                )
            },
        )
        self.register_tool(
            name="am_pc_observe",
            description="Capture Set-of-Mark desktop observation (UIA + OCR + 2048-bit visual dHash).",
            input_schema={
                "type": "object",
                "properties": {
                    "window_title": {"type": "string"},
                    "include_ocr": {"type": "boolean"},
                },
            },
            handler=lambda args: self.pc_engine.observe_desktop(
                window_title=args.get("window_title"),
                include_ocr=bool(args.get("include_ocr", True)),
            ),
        )
        self.register_tool(
            name="am_skill_list",
            description="List all forged and SHA-256 verified adaptive Python skills.",
            input_schema={"type": "object", "properties": {}},
            handler=lambda _: {"skills": self.skill_forge.list_skills()},
        )
        self.register_tool(
            name="am_skill_forge",
            description="Forge, AST-verify, test, and seal a new reusable Python skill.",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "description": {"type": "string"},
                    "code": {"type": "string"},
                },
                "required": ["name", "code"],
            },
            handler=lambda args: self.skill_forge.forge_skill(
                name=str(args["name"]),
                description=str(args.get("description", "")),
                code=str(args["code"]),
                tags=args.get("tags"),
                test_kwargs=args.get("test_kwargs"),
            ),
        )
        self.register_tool(
            name="am_skill_run",
            description="Verify SHA-256 integrity and run a registered adaptive skill.",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "kwargs": {"type": "object"},
                },
                "required": ["name"],
            },
            handler=lambda args: self.skill_forge.run_skill(
                name=str(args["name"]),
                kwargs=dict(args.get("kwargs") or {}),
            ),
        )

    def register_tool(
        self,
        *,
        name: str,
        description: str,
        input_schema: Dict[str, Any],
        handler: Callable[[Dict[str, Any]], Any],
    ) -> None:
        schema = {
            "name": name,
            "description": description,
            "inputSchema": input_schema,
        }
        self._tools[name] = (schema, handler)

    def handle_jsonrpc_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process a single JSON-RPC 2.0 request/notification and return response dict (or None for notifications)."""
        method = str(msg.get("method", ""))
        req_id = msg.get("id")

        if req_id is None:
            # JSON-RPC Notification (e.g. notifications/initialized) -> no response required
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION_2025,
                    "capabilities": {
                        "tools": {},
                        "resources": {},
                        "prompts": {},
                        "sampling": {},
                        "elicitation": {},
                    },
                    "serverInfo": {
                        "name": "omni-executor-mcp",
                        "version": "18.0.0",
                    },
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            tools_list = [spec for spec, _ in self._tools.values()]
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": tools_list},
            }

        if method == "resources/list":
            resources = [
                {
                    "uri": "omni://skills/catalog",
                    "name": "Adaptive Skills Catalog",
                    "description": "JSON list of SHA-256 sealed Python skills registered on this server.",
                    "mimeType": "application/json",
                },
                {
                    "uri": "omni://system/capabilities",
                    "name": "MCP Server Capabilities",
                    "description": "Registered tool names and PC automation probe summary.",
                    "mimeType": "application/json",
                },
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": resources}}

        if method == "resources/read":
            params = msg.get("params") or {}
            uri = str(params.get("uri", ""))
            if uri == "omni://skills/catalog":
                content_obj: Any = {"skills": self.skill_forge.list_skills()}
            elif uri == "omni://system/capabilities":
                content_obj = {"tools": sorted(self._tools.keys()), "pc": self.pc_engine.probe_capabilities()}
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"}}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(content_obj, ensure_ascii=False, default=str),
                        }
                    ]
                },
            }

        if method == "prompts/list":
            prompts = [
                {
                    "name": "strict_tdd_fix",
                    "description": "Execute a test-driven repair loop gated by an acceptance verification command.",
                    "arguments": [{"name": "verify_cmd", "required": True}],
                },
                {
                    "name": "security_audit",
                    "description": "Run AgentShield and inspect workspace taint & seal integrity.",
                    "arguments": [{"name": "path", "required": False}],
                },
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": prompts}}

        if method == "prompts/get":
            params = msg.get("params") or {}
            pname = str(params.get("name", ""))
            pargs = dict(params.get("arguments") or {})
            if pname == "strict_tdd_fix":
                vcmd = str(pargs.get("verify_cmd") or "python -m pytest -q")
                text_msg = f"Read target files first, apply minimal surgical edits, then verify via `{vcmd}`."
            elif pname == "security_audit":
                tgt = str(pargs.get("path") or ".")
                text_msg = f"Run am_security_shield on `{tgt}`, verify seal integrity, and report findings with evidence."
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown prompt: {pname}"}}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "description": pname,
                    "messages": [{"role": "user", "content": {"type": "text", "text": text_msg}}],
                },
            }

        if method == "tools/call":
            params = msg.get("params") or {}
            tname = str(params.get("name", ""))
            targs = dict(params.get("arguments") or {})
            if tname not in self._tools:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tname}"},
                }
            _, fn = self._tools[tname]
            try:
                out = fn(targs)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(out, ensure_ascii=False, default=str),
                            }
                        ],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False),
                            }
                        ],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self) -> int:
        """Run the blocking JSON-RPC 2.0 stdio loop until EOF."""
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            resp = self.handle_jsonrpc_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        return 0
