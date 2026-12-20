"""LLM Provider Specs, Pricing Tables, Cache Health & JSON Extraction (`am_ua.cognition.llm_pricing_and_specs`).

Extracted from ``llm_client.py`` to keep provider catalog, pricing estimation, and env discovery
isolated from HTTP protocol assembly and failover orchestration.
OMNI_TOPOLOGY_V2 compliant (``cognition`` organ): imports stdlib + ``am_ua.contracts`` only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import socket
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


class LLMUnavailableError(RuntimeError):
    """Raised when every provider in the chain failed."""


@dataclass(frozen=True)
class ToolCall:
    """Normalized structured tool invocation returned natively by an LLM provider."""

    id: str
    name: str
    arguments: Dict[str, Any]
    raw_arguments: str = ""


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    base_url: str
    key_env: Optional[str]
    model: str
    local: bool = False
    fallback_models: Tuple[str, ...] = ()
    protocol: str = "openai_compat"

    def api_keys(self) -> List[str]:
        """Return ordered deduplicated key pool from `<KEY_ENV>S`, `<KEY_ENV>`, or `GOOGLE_API_KEY`."""
        if not self.key_env:
            return []
        candidates: List[str] = []
        for env_name in (f"{self.key_env}S", self.key_env):
            raw = os.environ.get(env_name, "")
            if raw:
                for part in raw.split(","):
                    k = part.strip()
                    if k and k not in candidates:
                        candidates.append(k)
        if not candidates and self.name == "gemini":
            for env_name in ("GOOGLE_API_KEYS", "GOOGLE_API_KEY"):
                raw = os.environ.get(env_name, "")
                if raw:
                    for part in raw.split(","):
                        k = part.strip()
                        if k and k not in candidates:
                            candidates.append(k)
        return candidates

    def api_key(self) -> Optional[str]:
        keys = self.api_keys()
        return keys[0] if keys else None

    def is_configured(self) -> bool:
        return self.local or bool(self.api_keys())


MODEL_PRICING_PER_1M: Dict[str, Tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-5-mini": (0.25, 2.00),
    "gpt-5": (1.25, 10.00),
    "o3-mini": (1.10, 4.40),
    "o4-mini": (1.10, 4.40),
    "claude-3-5-sonnet": (3.00, 15.00),
    "claude-sonnet-4-5": (3.00, 15.00),
    "claude-sonnet-4": (3.00, 15.00),
    "claude-opus-4": (15.00, 75.00),
    "claude-haiku-4-5": (0.80, 4.00),
    "claude-haiku-4": (0.80, 4.00),
    "gemini-2.5-flash": (0.15, 0.60),
    "gemini-2.5-pro": (1.25, 10.00),
    "gemini-3-flash": (0.20, 0.80),
    "gemini-3-pro": (1.50, 12.00),
    "deepseek-chat": (0.27, 1.10),
    "deepseek-reasoner": (0.55, 2.19),
    "llama-3.3-70b": (0.59, 0.79),
    "gpt-oss-120b": (0.15, 0.60),
    "gpt-oss-20b": (0.075, 0.30),
    "qwen-2.5-72b": (0.40, 1.20),
}

_THINKING_BUDGETS: Dict[str, int] = {
    "low": 1024,
    "medium": 4096,
    "high": 8192,
}


def estimate_cost_usd(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    *,
    cache_read_tokens: int = 0,
    cache_write_tokens: int = 0,
) -> float:
    """Estimate USD inference cost from model name and token counts (incl. cache reads/writes)."""
    m = (model or "").lower().strip()
    in_rate, out_rate = (0.0, 0.0)
    for key in sorted(MODEL_PRICING_PER_1M.keys(), key=len, reverse=True):
        if key in m:
            in_rate, out_rate = MODEL_PRICING_PER_1M[key]
            break
    if in_rate == 0.0 and out_rate == 0.0:
        return 0.0
    pt = max(0, int(prompt_tokens or 0))
    cached_r = max(0, min(int(cache_read_tokens or 0), pt))
    cached_w = max(0, min(int(cache_write_tokens or 0), max(0, pt - cached_r)))
    uncached_prompt = max(0, pt - cached_r - cached_w)
    cache_read_mult = 0.10 if "claude" in m else 0.25
    cost = (
        (uncached_prompt * in_rate)
        + (cached_r * in_rate * cache_read_mult)
        + (cached_w * in_rate * 1.25)
        + (max(0, int(completion_tokens or 0)) * out_rate)
    ) / 1_000_000.0
    return round(cost, 8)


def check_cache_health(
    established_prefix_tokens: int,
    current_cached_tokens: Optional[int],
    *,
    compacted: bool = False,
) -> Dict[str, Any]:
    """Classify prompt-cache stability across turns."""
    if current_cached_tokens is None:
        return {
            "status": "unreported",
            "established_prefix_tokens": int(established_prefix_tokens),
            "current_cached_tokens": None,
            "retention_ratio": None,
        }
    est = max(0, int(established_prefix_tokens))
    cur = max(0, int(current_cached_tokens))
    ratio = round(cur / est, 4) if est > 0 else 1.0
    if compacted:
        status = "compacted"
    elif est >= 1024 and cur < int(est * 0.5):
        status = "unexpected_collapse"
    else:
        status = "healthy"
    return {
        "status": status,
        "established_prefix_tokens": est,
        "current_cached_tokens": cur,
        "retention_ratio": ratio,
    }


@dataclass
class LLMResponse:
    text: str
    provider: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float
    attempts: List[Dict[str, Any]] = field(default_factory=list)
    cache_read_tokens: int = 0
    cost_usd: float = 0.0
    cache_write_tokens: int = 0
    tool_calls: List[ToolCall] = field(default_factory=list)
    thinking_text: str = ""
    ttft_ms: float = 0.0
    itl_ms: List[float] = field(default_factory=list)

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


_DEFAULTS: Dict[str, Dict[str, Any]] = {
    "omniroute": {
        "base_url": "http://127.0.0.1:20128/v1",
        "key_env": None,
        "model": "auto",
        "local": True,
        "protocol": "openai_compat",
    },
    "groq": {
        "base_url": "https://api.groq.com/openai/v1",
        "key_env": "GROQ_API_KEY",
        "model": "openai/gpt-oss-120b",
        "fallback_models": ("qwen/qwen3.8-27b", "openai/gpt-oss-20b"),
        "protocol": "openai_compat",
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "key_env": "OPENROUTER_API_KEY",
        "model": "nvidia/nemotron-3-ultra-550b-a55b:free",
        "fallback_models": (
            "google/gemma-4-31b-it:free",
            "nvidia/nemotron-3.5-super-vl:free",
            "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
        ),
        "protocol": "openai_compat",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "key_env": "OPENAI_API_KEY",
        "model": "gpt-5-mini",
        "protocol": "openai_compat",
    },
    "anthropic": {
        "base_url": "https://api.anthropic.com/v1",
        "key_env": "ANTHROPIC_API_KEY",
        "model": "claude-sonnet-4-5-20250929",
        "fallback_models": ("claude-sonnet-4-20250514", "claude-haiku-4-5-20251001"),
        "protocol": "anthropic",
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        "key_env": "GEMINI_API_KEY",
        "model": "gemini-2.5-flash",
        "fallback_models": ("gemini-2.5-pro",),
        "protocol": "gemini_native",
    },
    "ollama": {
        "base_url": "http://127.0.0.1:11434/v1",
        "key_env": None,
        "model": "qwen2.5-coder:14b",
        "local": True,
        "protocol": "ollama",
    },
    "cerebras": {
        "base_url": "https://api.cerebras.ai/v1",
        "key_env": "CEREBRAS_API_KEY",
        "model": "gpt-oss-120b",
        "fallback_models": ("qwen-3.8-27b",),
        "protocol": "openai_compat",
    },
    "nvidia": {
        "base_url": "https://integrate.api.nvidia.com/v1",
        "key_env": "NVIDIA_API_KEY",
        "model": "nvidia/nemotron-3-ultra-550b-a55b",
        "fallback_models": (
            "nvidia/nemotron-3.5-super-vl-120b-a12b",
            "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
        ),
        "protocol": "openai_compat",
    },
    "sambanova": {
        "base_url": "https://api.sambanova.ai/v1",
        "key_env": "SAMBANOVA_API_KEY",
        "model": "Meta-Llama-3.3-70B-Instruct",
        "fallback_models": ("DeepSeek-V3-0324",),
        "protocol": "openai_compat",
    },
    "together": {
        "base_url": "https://api.together.xyz/v1",
        "key_env": "TOGETHER_API_KEY",
        "model": "Qwen/Qwen2.5-Coder-32B-Instruct",
        "fallback_models": ("meta-llama/Llama-3.3-70B-Instruct-Turbo-Free",),
        "protocol": "openai_compat",
    },
}

DEFAULT_ORDER = (
    "omniroute",
    "groq",
    "openrouter",
    "openai",
    "anthropic",
    "gemini",
    "cerebras",
    "sambanova",
    "nvidia",
    "together",
    "ollama",
)


def load_local_env(env_path: Optional[Path | str] = None, *, force: bool = False) -> int:
    """Safely load key pools from external vault file (`OMNI_ENV_FILE`, `~/.omni/omni_keys.env`, or safe temp vault)."""
    from am_ua.contracts.contracts import resolve_omni_temp_dir

    candidates: List[Path] = []
    if env_path is not None:
        candidates.append(Path(env_path))
    else:
        explicit = os.environ.get("OMNI_ENV_FILE", "").strip()
        if explicit:
            candidates.append(Path(explicit))
        candidates.append(Path.home() / ".omni" / "omni_keys.env")
        candidates.append(resolve_omni_temp_dir("secrets") / "omni_keys.env")

    loaded = 0
    for fp in candidates:
        if not fp.is_file():
            continue
        for raw in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and (force or k not in os.environ):
                os.environ[k] = v
                loaded += 1
        if loaded > 0:
            break
    return loaded


def _tcp_alive(url: str, timeout_s: float = 0.25) -> bool:
    p = urlparse(url)
    try:
        with socket.create_connection((p.hostname or "127.0.0.1", p.port or 80), timeout=timeout_s):
            return True
    except OSError:
        return False


def build_provider_chain(
    order: Optional[Sequence[str]] = None,
    *,
    autoload_env: Optional[bool] = None,
) -> List[ProviderSpec]:
    should_autoload = (
        autoload_env
        if autoload_env is not None
        else (bool(os.environ.get("OMNI_ENV_FILE")) or "PYTEST_CURRENT_TEST" not in os.environ)
    )
    if should_autoload:
        load_local_env()
    names = list(
        order
        or [
            n.strip()
            for n in os.environ.get("AM_UA_PROVIDERS", ",".join(DEFAULT_ORDER)).split(",")
            if n.strip()
        ]
    )
    chain: List[ProviderSpec] = []
    for n in names:
        d = _DEFAULTS.get(n)
        if d is None:
            continue
        model = os.environ.get(f"AM_UA_{n.upper()}_MODEL", d["model"])
        base_url = os.environ.get(f"AM_UA_{n.upper()}_BASE_URL", d["base_url"])
        fb = tuple(d.get("fallback_models", ()))
        spec = ProviderSpec(
            n,
            base_url,
            d["key_env"],
            model,
            bool(d.get("local", False)),
            fallback_models=fb,
            protocol=str(d.get("protocol", "openai_compat")),
        )
        if spec.local and not _tcp_alive(spec.base_url):
            continue
        if spec.is_configured():
            chain.append(spec)
    return chain


def extract_json_object(text: str) -> Dict[str, Any]:
    """Extract the first balanced top-level JSON object from model output (tolerates fences/prose)."""
    start = text.find("{")
    while start != -1:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[start : i + 1])
                        if isinstance(obj, dict):
                            return obj
                    except json.JSONDecodeError:
                        break
        start = text.find("{", start + 1)
    raise ValueError("no JSON object found in model output")


__all__ = [
    "DEFAULT_ORDER",
    "LLMResponse",
    "LLMUnavailableError",
    "MODEL_PRICING_PER_1M",
    "ProviderSpec",
    "ToolCall",
    "_DEFAULTS",
    "_THINKING_BUDGETS",
    "_tcp_alive",
    "build_provider_chain",
    "check_cache_health",
    "estimate_cost_usd",
    "extract_json_object",
    "load_local_env",
]
