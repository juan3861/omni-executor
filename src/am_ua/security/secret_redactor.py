"""Unified Cross-Organ Secret Redaction Firewall (`am_ua.security.secret_redactor`).

Provides zero-dependency, recursive outbound secret scrubbing across CLI, Gateway DLQ/channels,
MCP tool responses, memory entries, and runtime telemetry traces.

OMNI_TOPOLOGY_V2 compliant (``security`` organ): imports stdlib only.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple


# Each rule maps (name, compiled_regex) without storing real credential values.
DEFAULT_SECRET_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{12,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b")),
    ("tripo_key", re.compile(r"\btsk_[A-Za-z0-9_-]{16,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_header", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")),
)


class GlobalSecretRedactor:
    """Thread-safe stateless redactor scrubbing credentials in strings and nested structures."""

    def __init__(
        self,
        *,
        rules: Sequence[Tuple[str, re.Pattern[str]]] = DEFAULT_SECRET_RULES,
        extra_literal_secrets: Optional[Sequence[str]] = None,
    ) -> None:
        self._rules = tuple(rules)
        self._literals = [s for s in (extra_literal_secrets or ()) if isinstance(s, str) and len(s) >= 6]

    def scan_findings(self, text: str) -> List[str]:
        """Return rule names matched in ``text``."""
        if not text:
            return []
        hits: List[str] = []
        for name, rx in self._rules:
            if rx.search(text):
                hits.append(name)
        for lit in self._literals:
            if lit in text:
                hits.append("vault_literal")
                break
        return hits

    def redact_text(self, text: str) -> Tuple[str, List[str]]:
        """Scrub secrets from ``text``, returning ``(redacted_text, matched_rule_names)``."""
        if not text:
            return text, []
        out = text
        matched: List[str] = []
        for name, rx in self._rules:
            new_out, count = rx.subn(f"[REDACTED:{name.upper()}]", out)
            if count > 0:
                out = new_out
                matched.append(name)
        for lit in self._literals:
            if lit in out:
                out = out.replace(lit, "[REDACTED:SECRET]")
                if "vault_literal" not in matched:
                    matched.append("vault_literal")
        return out, matched

    def redact_structure(self, value: Any, *, max_depth: int = 12) -> Tuple[Any, List[str]]:
        """Recursively redact secrets inside dicts/lists/tuples without mutating caller data."""
        findings: List[str] = []

        def _walk(node: Any, depth: int) -> Any:
            if depth > max_depth:
                return node
            if isinstance(node, str):
                clean, hits = self.redact_text(node)
                for h in hits:
                    if h not in findings:
                        findings.append(h)
                return clean
            if isinstance(node, dict):
                return {k: _walk(v, depth + 1) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(v, depth + 1) for v in node]
            if isinstance(node, tuple):
                return tuple(_walk(v, depth + 1) for v in node)
            return node

        return _walk(value, 0), findings


DEFAULT_SECRET_REDACTOR = GlobalSecretRedactor()


def redact_secrets(text: str) -> str:
    """Convenience one-liner returning redacted text."""
    return DEFAULT_SECRET_REDACTOR.redact_text(text)[0]


__all__ = [
    "DEFAULT_SECRET_REDACTOR",
    "DEFAULT_SECRET_RULES",
    "GlobalSecretRedactor",
    "redact_secrets",
]
