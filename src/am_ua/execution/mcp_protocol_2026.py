"""MCP 2025/2026 Bidirectional Protocol (`sampling/createMessage`, `elicitation/create`) & OAuth 2.1 PKCE (`am_ua.execution.mcp_protocol_2026`, v18.0.0).

Implements the full modern Model Context Protocol client/server extensions with zero external dependencies:
  1. `MCPSamplingHandler`: Governed handler for server-initiated `sampling/createMessage` JSON-RPC 2.0
     requests enforcing per-request token & USD budget ceilings, optional human approval callback,
     and secret redaction before forwarding to `LLMClient`.
  2. `MCPElicitationHandler`: Governed handler for server-initiated `elicitation/create` requests
     validating structured user responses strictly against the requested JSON Schema (`type`,
     `required`, `properties`, `enum`, `minimum`/`maximum`, `minLength`/`maxLength`) and supporting
     MCP `accept` / `decline` / `cancel` outcomes.
  3. `OAuth21PKCEClient`: RFC 7636 PKCE (`S256`) + OAuth 2.1 authorization URL builder, token
     exchange, refresh-token rotation, RFC 9728 Protected Resource Metadata discovery (SSRF-guarded),
     and encrypted token persistence inside `BlindSecretVault`.

OMNI_TOPOLOGY_V2 compliant (`execution` organ): stdlib + `am_ua.security`.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import hashlib
import json
import secrets
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from am_ua.security.blind_vault import BlindSecretVault
from am_ua.security.runtime_taint import SSRFValidator
from am_ua.security.secret_redactor import DEFAULT_SECRET_REDACTOR


MCP_PROTOCOL_VERSION_2025 = "2025-06-18"


# ---------------------------------------------------------------------------
# Minimal Zero-Dep JSON Schema Validator (for MCP `elicitation/create`)
# ---------------------------------------------------------------------------


def validate_elicitation_schema(data: Any, schema: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Validate structured elicitation payload against an MCP JSON Schema object."""
    errors: List[str] = []
    if not isinstance(schema, dict):
        return True, []

    expected_type = str(schema.get("type") or "object").strip().lower()
    if expected_type == "object":
        if not isinstance(data, dict):
            return False, [f"Expected object, got {type(data).__name__}"]
        required = schema.get("required") or []
        for req_key in required:
            if req_key not in data or data[req_key] is None:
                errors.append(f"Missing required field '{req_key}'")
        props = schema.get("properties") or {}
        if isinstance(props, dict):
            for key, val in data.items():
                if key not in props:
                    if schema.get("additionalProperties") is False:
                        errors.append(f"Unexpected field '{key}'")
                    continue
                pspec = props[key]
                if not isinstance(pspec, dict):
                    continue
                errors.extend(_validate_primitive_field(key, val, pspec))
        return len(errors) == 0, errors

    errors.extend(_validate_primitive_field("$", data, schema))
    return len(errors) == 0, errors


def _validate_primitive_field(name: str, val: Any, spec: Dict[str, Any]) -> List[str]:
    errs: List[str] = []
    ftype = str(spec.get("type") or "").strip().lower()
    if ftype == "string":
        if not isinstance(val, str):
            return [f"Field '{name}' must be string"]
        if "minLength" in spec and len(val) < int(spec["minLength"]):
            errs.append(f"Field '{name}' length < minLength {spec['minLength']}")
        if "maxLength" in spec and len(val) > int(spec["maxLength"]):
            errs.append(f"Field '{name}' length > maxLength {spec['maxLength']}")
    elif ftype == "integer":
        if not isinstance(val, int) or isinstance(val, bool):
            return [f"Field '{name}' must be integer"]
        if "minimum" in spec and val < int(spec["minimum"]):
            errs.append(f"Field '{name}' < minimum {spec['minimum']}")
        if "maximum" in spec and val > int(spec["maximum"]):
            errs.append(f"Field '{name}' > maximum {spec['maximum']}")
    elif ftype == "number":
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            return [f"Field '{name}' must be number"]
        if "minimum" in spec and float(val) < float(spec["minimum"]):
            errs.append(f"Field '{name}' < minimum {spec['minimum']}")
        if "maximum" in spec and float(val) > float(spec["maximum"]):
            errs.append(f"Field '{name}' > maximum {spec['maximum']}")
    elif ftype == "boolean":
        if not isinstance(val, bool):
            return [f"Field '{name}' must be boolean"]
    if "enum" in spec and isinstance(spec["enum"], list) and val not in spec["enum"]:
        errs.append(f"Field '{name}' value {val!r} not in enum {spec['enum']}")
    return errs


# ---------------------------------------------------------------------------
# 1. MCP `sampling/createMessage` Governed Handler
# ---------------------------------------------------------------------------


class MCPSamplingHandler:
    """Handles server-initiated `sampling/createMessage` calls with budget & approval gates."""

    def __init__(
        self,
        llm_client: Any = None,
        *,
        max_tokens_cap: int = 2048,
        max_cost_usd: float = 0.25,
        approval_fn: Optional[Callable[[Dict[str, Any]], bool]] = None,
    ) -> None:
        self.llm_client = llm_client
        self.max_tokens_cap = max(64, int(max_tokens_cap))
        self.max_cost_usd = max(0.0, float(max_cost_usd))
        self.approval_fn = approval_fn
        self.spent_usd: float = 0.0
        self.history: List[Dict[str, Any]] = []

    def handle_create_message(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Process MCP `sampling/createMessage` params and return an MCP CreateMessageResult."""
        raw_msgs = params.get("messages") or []
        if not isinstance(raw_msgs, list) or not raw_msgs:
            raise ValueError("sampling/createMessage requires a non-empty 'messages' list")

        req_max_tokens = int(params.get("maxTokens") or 512)
        eff_max_tokens = max(16, min(req_max_tokens, self.max_tokens_cap))
        sys_prompt = str(params.get("systemPrompt") or "").strip()

        if self.spent_usd > self.max_cost_usd:
            raise PermissionError(f"MCP sampling budget exhausted (${self.spent_usd:.4f} > ${self.max_cost_usd:.4f})")

        if self.approval_fn is not None:
            approved = bool(
                self.approval_fn(
                    {
                        "method": "sampling/createMessage",
                        "message_count": len(raw_msgs),
                        "max_tokens": eff_max_tokens,
                        "system_prompt": sys_prompt[:200],
                    }
                )
            )
            if not approved:
                raise PermissionError("User/policy declined MCP sampling/createMessage request")

        if self.llm_client is None:
            raise RuntimeError("No LLMClient configured for MCP sampling/createMessage")

        chat_msgs: List[Dict[str, Any]] = []
        if sys_prompt:
            scrub_sys, _ = DEFAULT_SECRET_REDACTOR.redact_text(sys_prompt)
            chat_msgs.append({"role": "system", "content": scrub_sys})
        for m in raw_msgs:
            if not isinstance(m, dict):
                continue
            role = str(m.get("role") or "user")
            content_obj = m.get("content")
            if isinstance(content_obj, dict):
                txt = str(content_obj.get("text") or "")
            else:
                txt = str(content_obj or "")
            scrub_txt, _ = DEFAULT_SECRET_REDACTOR.redact_text(txt)
            chat_msgs.append({"role": role, "content": scrub_txt})

        resp = self.llm_client.chat(chat_msgs, max_tokens=eff_max_tokens)
        cost = float(getattr(resp, "cost_usd", 0.0) or 0.0)
        self.spent_usd += cost
        model_name = str(getattr(resp, "model", "") or "omni-default")
        text_out, _ = DEFAULT_SECRET_REDACTOR.redact_text(str(getattr(resp, "text", "") or ""))

        rec = {
            "ts": round(time.time(), 3),
            "model": model_name,
            "max_tokens": eff_max_tokens,
            "cost_usd": round(cost, 6),
            "chars_out": len(text_out),
        }
        self.history.append(rec)
        return {
            "role": "assistant",
            "content": {"type": "text", "text": text_out},
            "model": model_name,
            "stopReason": "endTurn",
        }


# ---------------------------------------------------------------------------
# 2. MCP `elicitation/create` Governed Handler
# ---------------------------------------------------------------------------


class MCPElicitationHandler:
    """Handles server-initiated `elicitation/create` requests with strict JSON Schema validation."""

    def __init__(
        self,
        responder_fn: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> None:
        self.responder_fn = responder_fn
        self.history: List[Dict[str, Any]] = []

    def handle_elicitation(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Process `elicitation/create` -> `{action: 'accept'|'decline'|'cancel', content?: {...}}`."""
        message = str(params.get("message") or "").strip()
        schema = params.get("requestedSchema") or {"type": "object", "properties": {}}
        if not message:
            raise ValueError("elicitation/create requires a non-empty 'message'")
        if not isinstance(schema, dict):
            raise ValueError("elicitation/create 'requestedSchema' must be a JSON object")

        if self.responder_fn is None:
            res: Dict[str, Any] = {"action": "decline"}
        else:
            raw_res = self.responder_fn(message, schema)
            action = str((raw_res or {}).get("action") or "decline").strip().lower()
            if action not in ("accept", "decline", "cancel"):
                action = "decline"
            if action == "accept":
                content = raw_res.get("content")
                ok, errs = validate_elicitation_schema(content, schema)
                if not ok:
                    raise ValueError("Elicitation response failed requestedSchema validation: " + "; ".join(errs))
                res = {"action": "accept", "content": content}
            else:
                res = {"action": action}

        self.history.append({"ts": round(time.time(), 3), "message": message[:160], "action": res["action"]})
        return res


# ---------------------------------------------------------------------------
# 3. OAuth 2.1 + PKCE (`S256`) + Protected Resource Discovery + BlindSecretVault
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PKCEPair:
    code_verifier: str
    code_challenge: str
    code_challenge_method: str = "S256"


@dataclass
class OAuthTokenBundle:
    access_token: str
    token_type: str = "Bearer"
    refresh_token: str = ""
    scope: str = ""
    expires_at: float = 0.0

    def is_expired(self, *, leeway_s: float = 30.0) -> bool:
        if self.expires_at <= 0.0:
            return False
        return time.time() >= (self.expires_at - leeway_s)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "OAuthTokenBundle":
        return cls(
            access_token=str(data.get("access_token") or ""),
            token_type=str(data.get("token_type") or "Bearer"),
            refresh_token=str(data.get("refresh_token") or ""),
            scope=str(data.get("scope") or ""),
            expires_at=float(data.get("expires_at") or 0.0),
        )


def generate_pkce_pair(length: int = 64) -> PKCEPair:
    """Generate RFC 7636 PKCE verifier (43-128 chars) and S256 base64url challenge."""
    n = max(43, min(128, int(length)))
    verifier = secrets.token_urlsafe(n)[:n]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return PKCEPair(code_verifier=verifier, code_challenge=challenge, code_challenge_method="S256")


class OAuth21PKCEClient:
    """Zero-dependency OAuth 2.1 + PKCE (`S256`) client for remote Streamable HTTP MCP servers."""

    def __init__(
        self,
        *,
        client_id: str,
        authorization_endpoint: str,
        token_endpoint: str,
        redirect_uri: str = "http://127.0.0.1:8778/oauth/callback",
        scopes: Tuple[str, ...] = (),
        vault: Optional[BlindSecretVault] = None,
        allow_insecure_loopback: bool = False,
    ) -> None:
        self.client_id = client_id
        self.authorization_endpoint = authorization_endpoint
        self.token_endpoint = token_endpoint
        self.redirect_uri = redirect_uri
        self.scopes = tuple(scopes)
        self.vault = vault
        self.allow_insecure_loopback = bool(allow_insecure_loopback)

    def _validate_endpoint(self, url: str) -> None:
        parsed = urllib.parse.urlsplit(url)
        if self.allow_insecure_loopback and parsed.hostname in ("127.0.0.1", "localhost"):
            return
        if parsed.scheme.lower() != "https":
            raise ValueError(f"OAuth 2.1 requires HTTPS endpoint (got '{parsed.scheme}')")
        ok, reason = SSRFValidator.validate_url(url, resolve_dns=False)
        if not ok:
            raise ValueError(f"OAuth endpoint blocked by SSRFValidator: {reason}")

    def build_authorization_url(
        self,
        *,
        pkce: Optional[PKCEPair] = None,
        state: Optional[str] = None,
        resource: Optional[str] = None,
    ) -> Dict[str, str]:
        """Build OAuth 2.1 + PKCE S256 authorization URL with CSRF state parameter."""
        self._validate_endpoint(self.authorization_endpoint)
        pair = pkce or generate_pkce_pair()
        eff_state = state or secrets.token_urlsafe(24)
        q: Dict[str, str] = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "code_challenge": pair.code_challenge,
            "code_challenge_method": pair.code_challenge_method,
            "state": eff_state,
        }
        if self.scopes:
            q["scope"] = " ".join(self.scopes)
        if resource:
            q["resource"] = resource
        sep = "&" if "?" in self.authorization_endpoint else "?"
        url = f"{self.authorization_endpoint}{sep}{urllib.parse.urlencode(q)}"
        return {
            "authorization_url": url,
            "state": eff_state,
            "code_verifier": pair.code_verifier,
            "code_challenge": pair.code_challenge,
        }

    def _post_token_form(self, form: Dict[str, str], *, timeout_s: float = 15.0) -> OAuthTokenBundle:
        self._validate_endpoint(self.token_endpoint)
        body = urllib.parse.urlencode(form).encode("utf-8")
        req = urllib.request.Request(
            self.token_endpoint,
            data=body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        expires_in = float(raw.get("expires_in") or 0.0)
        expires_at = (time.time() + expires_in) if expires_in > 0 else 0.0
        return OAuthTokenBundle(
            access_token=str(raw.get("access_token") or ""),
            token_type=str(raw.get("token_type") or "Bearer"),
            refresh_token=str(raw.get("refresh_token") or ""),
            scope=str(raw.get("scope") or ""),
            expires_at=expires_at,
        )

    def exchange_code(self, code: str, *, code_verifier: str, timeout_s: float = 15.0) -> OAuthTokenBundle:
        """Exchange authorization code + PKCE verifier for an access/refresh token bundle."""
        return self._post_token_form(
            {
                "grant_type": "authorization_code",
                "client_id": self.client_id,
                "code": code,
                "redirect_uri": self.redirect_uri,
                "code_verifier": code_verifier,
            },
            timeout_s=timeout_s,
        )

    def refresh_access_token(self, refresh_token: str, *, timeout_s: float = 15.0) -> OAuthTokenBundle:
        """Rotate OAuth 2.1 access token using refresh_token."""
        return self._post_token_form(
            {
                "grant_type": "refresh_token",
                "client_id": self.client_id,
                "refresh_token": refresh_token,
            },
            timeout_s=timeout_s,
        )

    def save_to_vault(self, server_alias: str, bundle: OAuthTokenBundle) -> Dict[str, Any]:
        """Persist OAuth token bundle encrypted inside `BlindSecretVault` pinned to the token domain."""
        if self.vault is None:
            raise RuntimeError("No BlindSecretVault configured on OAuth21PKCEClient")
        host = (urllib.parse.urlsplit(self.token_endpoint).hostname or "localhost").lower()
        alias = f"mcp_oauth_{server_alias}"
        meta = self.vault.store_secret(
            alias=alias,
            secret_value=json.dumps(bundle.to_dict(), ensure_ascii=False),
            allowed_domains=[host],
            kind="token",
            notes=f"OAuth 2.1 PKCE tokens for MCP server '{server_alias}'",
        )
        return asdict(meta)

    def load_from_vault(self, server_alias: str) -> Optional[OAuthTokenBundle]:
        """Decrypt and load OAuth token bundle from `BlindSecretVault` for the pinned token host."""
        if self.vault is None:
            return None
        host = (urllib.parse.urlsplit(self.token_endpoint).hostname or "localhost").lower()
        alias = f"mcp_oauth_{server_alias}"
        try:
            raw = self.vault.resolve_for_domain(alias, f"https://{host}/")
            return OAuthTokenBundle.from_dict(json.loads(raw))
        except Exception:
            return None

    @staticmethod
    def discover_protected_resource_metadata(
        resource_base_url: str,
        *,
        allow_insecure_loopback: bool = False,
        timeout_s: float = 10.0,
    ) -> Dict[str, Any]:
        """Fetch RFC 9728 `/.well-known/oauth-protected-resource` metadata (SSRF-guarded)."""
        parsed = urllib.parse.urlsplit(resource_base_url.rstrip("/"))
        well_known = f"{parsed.scheme}://{parsed.netloc}/.well-known/oauth-protected-resource"
        if not (allow_insecure_loopback and parsed.hostname in ("127.0.0.1", "localhost")):
            ok, reason = SSRFValidator.validate_url(well_known, resolve_dns=False)
            if not ok:
                raise ValueError(f"Protected resource metadata URL blocked: {reason}")
        req = urllib.request.Request(well_known, headers={"Accept": "application/json"}, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data if isinstance(data, dict) else {}


def dispatch_mcp_server_initiated_request(
    msg: Dict[str, Any],
    *,
    sampling_handler: Optional[MCPSamplingHandler] = None,
    elicitation_handler: Optional[MCPElicitationHandler] = None,
) -> Dict[str, Any]:
    """Dispatch a server-initiated MCP JSON-RPC 2.0 request (`sampling/createMessage` or `elicitation/create`)."""
    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = dict(msg.get("params") or {})
    try:
        if method == "sampling/createMessage":
            if sampling_handler is None:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "sampling/createMessage handler not configured"}}
            res = sampling_handler.handle_create_message(params)
            return {"jsonrpc": "2.0", "id": req_id, "result": res}
        if method == "elicitation/create":
            if elicitation_handler is None:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "elicitation/create handler not configured"}}
            res = elicitation_handler.handle_elicitation(params)
            return {"jsonrpc": "2.0", "id": req_id, "result": res}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported MCP client method: {method}"}}
    except PermissionError as exc:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": str(exc)}}
    except ValueError as exc:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}
    except Exception as exc:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}


__all__ = [
    "MCP_PROTOCOL_VERSION_2025",
    "MCPElicitationHandler",
    "MCPSamplingHandler",
    "OAuth21PKCEClient",
    "OAuthTokenBundle",
    "PKCEPair",
    "dispatch_mcp_server_initiated_request",
    "generate_pkce_pair",
    "validate_elicitation_schema",
]
