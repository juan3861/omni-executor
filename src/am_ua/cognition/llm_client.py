"""Real multi-provider LLM client v8.0 (OpenAI-compat, Anthropic, Gemini Native, Ollama).

Supports:
  - Ordered provider chain with automatic failover (429/5xx/timeout/network) and per-session circuit breaker
  - Native Tool Calling (`tools`, `tool_choice`, structured `ToolCall` outputs) across OpenAI, Anthropic,
    Gemini Native, and Ollama/OpenRouter/Groq — with automatic fallback if a model rejects `tools`
  - Explicit Prompt Caching (`cache_control` breakpoints on Anthropic + cache hit/write telemetry across all providers)
  - Reasoning/Thinking budgets (`reasoning_effort`: low/medium/high -> OpenAI reasoning_effort, Anthropic thinking, Gemini thinkingConfig)
  - True SSE Streaming (`chat_stream`) assembling both text deltas and incremental streamed `tool_calls`
  - Multimodal vision inputs (`image_url` data URIs translated natively per provider)
  - Honest token and USD cost accounting from provider `usage` payloads; keys read only from env at call time.

Provider order / models are configurable via env:
  AM_UA_PROVIDERS="groq,openrouter,openai,anthropic,gemini,ollama"
  AM_UA_GROQ_MODEL=...  AM_UA_ANTHROPIC_MODEL=...  AM_UA_OPENAI_MODEL=... etc.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from am_ua.cognition.llm_pricing_and_specs import (
    DEFAULT_ORDER,
    LLMResponse,
    LLMUnavailableError,
    MODEL_PRICING_PER_1M,
    ProviderSpec,
    ToolCall,
    _DEFAULTS,
    _THINKING_BUDGETS,
    _tcp_alive,
    build_provider_chain,
    check_cache_health,
    estimate_cost_usd,
    extract_json_object,
    load_local_env,
)
from am_ua.cognition.llm_protocols import (
    _parse_data_uri,
    _repair_truncated_json_dict,
    _safe_parse_tool_args,
    _sanitize_gemini_schema,
    build_payload,
    build_payload_anthropic,
    build_payload_gemini,
    build_payload_openai,
    parse_response,
)


class LLMClient:
    RETRYABLE_HTTP = {408, 409, 425, 429, 500, 502, 503, 504, 529}

    def __init__(
        self,
        providers: Optional[List[ProviderSpec]] = None,
        *,
        provider: Optional[str] = None,
        model_map: Optional[Dict[str, str]] = None,
        timeout_s: float = 90.0,
        breaker_threshold: int = 3,
        breaker_cooldown_s: float = 25.0,
        fast_failover_retry_after_s: float = 15.0,
    ) -> None:
        chain = list(providers) if providers is not None else build_provider_chain()
        if model_map:
            chain = [
                ProviderSpec(
                    p.name,
                    p.base_url,
                    p.key_env,
                    model_map.get(p.name, p.model),
                    p.local,
                    p.fallback_models,
                    p.protocol,
                )
                for p in chain
            ]
        if provider:
            pref = provider.strip().lower()
            chain = [p for p in chain if p.name == pref] + [p for p in chain if p.name != pref]
        self.providers = chain
        self.timeout_s = timeout_s
        self.breaker_threshold = breaker_threshold
        self.breaker_cooldown_s = float(breaker_cooldown_s)
        self.fast_failover_retry_after_s = max(1.0, float(fast_failover_retry_after_s))
        self._failures: Dict[str, int] = {}
        self._cooldown_until: Dict[str, float] = {}
        self._dead: set[str] = set()
        self._key_cursor: Dict[str, int] = {}
        self._bad_keys: set[Tuple[str, str]] = set()
        self._lock = threading.Lock()
        self.total_prompt_tokens = 0
        self.total_completion_tokens = 0
        self.total_cache_read_tokens = 0
        self.total_cache_write_tokens = 0
        self.total_cost_usd = 0.0
        self.calls = 0

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _parse_retry_after_s(exc: urllib.error.HTTPError, *, max_cap_s: float = 60.0) -> Optional[float]:
        """Parse numeric Retry-After / X-RateLimit-Reset response header (capped safely)."""
        hdrs = getattr(exc, "headers", None)
        if not hdrs:
            return None
        for key in ("Retry-After", "retry-after", "x-ratelimit-reset-after", "X-RateLimit-Reset"):
            raw = hdrs.get(key)
            if not raw:
                continue
            try:
                val = float(str(raw).strip())
                if val > 1_000_000_000:  # epoch timestamp
                    val = max(0.0, val - time.time())
                if val > 0:
                    return min(val, max_cap_s)
            except (TypeError, ValueError):
                continue
        return None

    def _is_circuit_open(self, name: str) -> bool:
        if name in self._dead:
            return True
        if self._failures.get(name, 0) < self.breaker_threshold:
            return False
        until = self._cooldown_until.get(name, 0.0)
        if time.monotonic() >= until:
            # Half-open recovery after transient cooldown
            with self._lock:
                self._failures[name] = max(0, self.breaker_threshold - 1)
                self._cooldown_until.pop(name, None)
            return False
        return True

    def available(self) -> List[str]:
        return [p.name for p in self.providers if not self._is_circuit_open(p.name)]

    # -------------------------------------------------------- protocol builders (delegated)
    _payload = staticmethod(build_payload)
    _payload_openai = staticmethod(build_payload_openai)
    _payload_anthropic = staticmethod(build_payload_anthropic)
    _payload_gemini = staticmethod(build_payload_gemini)

    def _select_key(self, spec: ProviderSpec) -> Optional[str]:
        keys = spec.api_keys()
        if not keys:
            return None
        with self._lock:
            n = len(keys)
            start = self._key_cursor.get(spec.name, 0) % n
            for offset in range(n):
                idx = (start + offset) % n
                cand = keys[idx]
                if (spec.name, cand) not in self._bad_keys:
                    return cand
        return None

    def _rotate_key(self, spec: ProviderSpec, failed_key: Optional[str], *, mark_bad: bool = False) -> bool:
        keys = spec.api_keys()
        if len(keys) <= 1 and not mark_bad:
            return False
        with self._lock:
            if mark_bad and failed_key:
                self._bad_keys.add((spec.name, failed_key))
            if not keys:
                return False
            self._key_cursor[spec.name] = (self._key_cursor.get(spec.name, 0) + 1) % len(keys)
            return any((spec.name, k) not in self._bad_keys for k in keys)

    def _endpoint_and_headers(
        self,
        spec: ProviderSpec,
        *,
        stream: bool = False,
        enable_prompt_cache: bool = True,
        api_key_override: Optional[str] = None,
    ) -> Tuple[str, Dict[str, str]]:
        proto = (spec.protocol or "openai_compat").lower()
        key = api_key_override if api_key_override is not None else self._select_key(spec)
        if key is None:
            key = spec.api_key()
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "User-Agent": "omni-executor/8.0",
        }
        if stream:
            headers["Accept"] = "text/event-stream"
        if proto == "anthropic":
            url = spec.base_url.rstrip("/") + "/messages"
            headers["anthropic-version"] = "2023-06-01"
            if enable_prompt_cache:
                headers["anthropic-beta"] = "prompt-caching-2024-07-31"
            if key:
                headers["x-api-key"] = key
            return url, headers
        if proto == "gemini_native":
            action = "streamGenerateContent?alt=sse" if stream else "generateContent"
            url = f"{spec.base_url.rstrip('/')}/models/{spec.model}:{action}"
            if key:
                headers["x-goog-api-key"] = key
            return url, headers
        # OpenAI-compatible (OpenAI, Groq, OpenRouter, OmniRoute, Ollama)
        url = spec.base_url.rstrip("/") + "/chat/completions"
        if key:
            headers["Authorization"] = f"Bearer {key}"
        return url, headers

    def _post(
        self,
        spec: ProviderSpec,
        body: Dict[str, Any],
        *,
        enable_prompt_cache: bool = True,
        api_key_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        url, headers = self._endpoint_and_headers(
            spec,
            stream=False,
            enable_prompt_cache=enable_prompt_cache,
            api_key_override=api_key_override,
        )
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8"))

    _parse_response = staticmethod(parse_response)

    # --------------------------------------------------------------------- API
    def chat(
        self,
        messages: Sequence[Dict[str, Any]],
        *,
        max_tokens: int = 2048,
        temperature: Optional[float] = 0.2,
        json_mode: bool = False,
        prefer: Optional[str] = None,
        exclude: Optional[Sequence[str]] = None,
        tools: Optional[Sequence[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        enable_prompt_cache: bool = True,
        reasoning_effort: Optional[str] = None,
    ) -> LLMResponse:
        chain = [p for p in self.providers if p.name not in set(exclude or ())]
        if prefer:
            chain.sort(key=lambda p: 0 if p.name == prefer else 1)
        attempts: List[Dict[str, Any]] = []
        # If every non-dead provider is momentarily in short cooldown, wait briefly instead of failing fast
        live = [p for p in chain if p.name not in self._dead]
        if live and all(self._is_circuit_open(p.name) for p in live):
            soonest = min(self._cooldown_until.get(p.name, 0.0) for p in live)
            wait_s = max(0.0, soonest - time.monotonic())
            if 0.0 < wait_s <= self.breaker_cooldown_s + 1.0:
                time.sleep(min(wait_s + 0.2, 26.0))
        for spec in chain:
            if self._is_circuit_open(spec.name):
                attempts.append({"provider": spec.name, "skipped": "circuit_open"})
                continue
            models_to_try = [spec.model] + [m for m in spec.fallback_models if m != spec.model]
            for cand_model in models_to_try:
                cand_spec = ProviderSpec(
                    spec.name,
                    spec.base_url,
                    spec.key_env,
                    cand_model,
                    spec.local,
                    spec.fallback_models,
                    spec.protocol,
                )
                # Try native tools first when requested; on 400 fallback gracefully to json_mode / plain
                if tools:
                    modes: List[Tuple[bool, bool]] = [(True, False)]
                    if json_mode:
                        modes.append((False, True))
                    modes.append((False, False))
                elif json_mode:
                    modes = [(False, True), (False, False)]
                else:
                    modes = [(False, False)]

                for use_tools, use_json in modes:
                    key_attempts = max(1, len(spec.api_keys()))
                    model_aborted = False
                    provider_exhausted = False
                    for _k_idx in range(key_attempts):
                        cur_key = self._select_key(spec)
                        if cur_key is None and not spec.local:
                            provider_exhausted = True
                            break
                        t0 = time.perf_counter()
                        try:
                            payload = self._payload(
                                cand_spec,
                                messages,
                                max_tokens,
                                temperature,
                                use_json,
                                tools=tools if use_tools else None,
                                tool_choice=tool_choice if use_tools else None,
                                enable_prompt_cache=enable_prompt_cache,
                                reasoning_effort=reasoning_effort,
                            )
                            data = self._post(
                                cand_spec,
                                payload,
                                enable_prompt_cache=enable_prompt_cache,
                                api_key_override=cur_key,
                            )
                            text, actual_model, pt, ct, cache_r, cache_w, tcalls, thinking = self._parse_response(
                                cand_spec, data, cand_model
                            )
                            call_cost = estimate_cost_usd(
                                actual_model,
                                pt,
                                ct,
                                cache_read_tokens=cache_r,
                                cache_write_tokens=cache_w,
                            )
                            with self._lock:
                                self._failures[spec.name] = 0
                                self._cooldown_until.pop(spec.name, None)
                                self.total_prompt_tokens += pt
                                self.total_completion_tokens += ct
                                self.total_cache_read_tokens += cache_r
                                self.total_cache_write_tokens += cache_w
                                self.total_cost_usd = round(self.total_cost_usd + call_cost, 8)
                                self.calls += 1
                            if not text.strip() and not tcalls:
                                raise ValueError("empty completion")
                            lat_ms = round((time.perf_counter() - t0) * 1000, 1)
                            return LLMResponse(
                                text,
                                spec.name,
                                actual_model,
                                pt,
                                ct,
                                lat_ms,
                                attempts,
                                cache_read_tokens=cache_r,
                                cost_usd=call_cost,
                                cache_write_tokens=cache_w,
                                tool_calls=tcalls,
                                thinking_text=thinking,
                                ttft_ms=lat_ms,
                            )
                        except urllib.error.HTTPError as exc:
                            detail = exc.read()[:300].decode("utf-8", "replace")
                            attempts.append(
                                {
                                    "provider": spec.name,
                                    "model": cand_model,
                                    "http": exc.code,
                                    "detail": detail,
                                    "use_tools": use_tools,
                                    "json_mode": use_json,
                                }
                            )
                            if exc.code == 400 and (use_tools or use_json):
                                break  # retry next mode
                            quota_dead = "insufficient_quota" in detail or "credit_balance" in detail
                            if exc.code in (401, 402, 403, 429) or quota_dead:
                                rotated = self._rotate_key(
                                    spec,
                                    cur_key,
                                    mark_bad=(exc.code in (401, 402, 403) or quota_dead),
                                )
                                if rotated and (_k_idx + 1) < key_attempts:
                                    continue
                            if exc.code in (402, 404) or "not found" in detail.lower():
                                model_aborted = True
                                break
                            if exc.code not in self.RETRYABLE_HTTP or quota_dead:
                                with self._lock:
                                    self._dead.add(spec.name)
                                    self._failures[spec.name] = self.breaker_threshold
                                provider_exhausted = True
                            else:
                                retry_hint = self._parse_retry_after_s(exc)
                                long_throttle = (
                                    exc.code == 429
                                    and retry_hint is not None
                                    and retry_hint > self.fast_failover_retry_after_s
                                )
                                with self._lock:
                                    fails = self._failures.get(spec.name, 0) + 1
                                    self._failures[spec.name] = fails
                                    if retry_hint is not None or fails >= self.breaker_threshold:
                                        cooldown = max(float(retry_hint or 0.0), self.breaker_cooldown_s if fails >= self.breaker_threshold else 0.0)
                                        if cooldown > 0:
                                            self._cooldown_until[spec.name] = time.monotonic() + cooldown
                                if long_throttle:
                                    attempts[-1]["fast_failover"] = True
                                    attempts[-1]["retry_after_s"] = retry_hint
                                    provider_exhausted = True
                            model_aborted = True
                            break
                        except (
                            urllib.error.URLError,
                            TimeoutError,
                            socket.timeout,
                            OSError,
                            ValueError,
                            json.JSONDecodeError,
                        ) as exc:
                            attempts.append(
                                {
                                    "provider": spec.name,
                                    "model": cand_model,
                                    "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                                }
                            )
                            with self._lock:
                                fails = self._failures.get(spec.name, 0) + 1
                                self._failures[spec.name] = fails
                                if fails >= self.breaker_threshold:
                                    self._cooldown_until[spec.name] = time.monotonic() + self.breaker_cooldown_s
                            model_aborted = True
                            break
                    if provider_exhausted or model_aborted:
                        break
                if provider_exhausted:
                    break
        raise LLMUnavailableError(f"All LLM providers failed: {attempts}")

    def chat_multimodal(
        self,
        prompt: str,
        image_path: Path | str,
        *,
        system_prompt: Optional[str] = None,
        fallback_text_context: str = "",
        max_tokens: int = 800,
        temperature: float = 0.1,
        json_mode: bool = True,
    ) -> LLMResponse:
        """Send a Set-of-Mark screenshot + text prompt to vision-capable models, with text fallback."""
        img_file = Path(image_path).resolve()
        if not img_file.is_file():
            raise FileNotFoundError(f"Multimodal image not found: {img_file}")
        b64_data = base64.b64encode(img_file.read_bytes()).decode("ascii")
        mime = "image/png" if img_file.suffix.lower() == ".png" else "image/jpeg"

        mm_messages: List[Dict[str, Any]] = []
        if system_prompt:
            mm_messages.append({"role": "system", "content": system_prompt})
        mm_messages.append(
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": prompt},
                    {
                        "type": "image_url",
                        "image_url": {"url": f"data:{mime};base64,{b64_data}"},
                    },
                ],
            }
        )
        try:
            return self.chat(
                mm_messages,
                max_tokens=max_tokens,
                temperature=temperature,
                json_mode=json_mode,
            )
        except Exception:
            # Automatic fallback when current provider/model is text-only: inject structured SoM table
            txt_messages: List[Dict[str, Any]] = []
            if system_prompt:
                txt_messages.append({"role": "system", "content": system_prompt})
            combined = f"{prompt}\n\n[STRUCTURED SET-OF-MARK & OCR TABLE FALLBACK]:\n{fallback_text_context}"
            txt_messages.append({"role": "user", "content": combined})
            return self.chat(
                txt_messages,
                max_tokens=max_tokens,
                temperature=temperature,
                json_mode=json_mode,
            )

    def chat_stream(
        self,
        messages: Sequence[Dict[str, Any]],
        *,
        max_tokens: int = 2048,
        temperature: float = 0.2,
        json_mode: bool = False,
        prefer: Optional[str] = None,
        on_delta: Optional[Callable[[str], None]] = None,
        on_thinking_delta: Optional[Callable[[str], None]] = None,
        tools: Optional[Sequence[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        enable_prompt_cache: bool = True,
        reasoning_effort: Optional[str] = None,
    ) -> LLMResponse:
        """Stream OpenAI-compat or Anthropic SSE deltas (`on_delta`), assembling streamed `tool_calls` cleanly."""
        ordered = (
            [p for p in self.providers if p.name == prefer] + [p for p in self.providers if p.name != prefer]
            if prefer
            else list(self.providers)
        )
        if not ordered:
            raise LLMUnavailableError("No LLM providers configured/available")

        spec = ordered[0]
        proto = (spec.protocol or "openai_compat").lower()
        if proto == "gemini_native":
            return self.chat(
                messages,
                max_tokens=max_tokens,
                temperature=temperature,
                json_mode=json_mode,
                prefer=prefer,
                tools=tools,
                tool_choice=tool_choice,
                enable_prompt_cache=enable_prompt_cache,
                reasoning_effort=reasoning_effort,
            )

        payload = self._payload(
            spec,
            list(messages),
            max_tokens,
            temperature,
            json_mode,
            tools=tools,
            tool_choice=tool_choice,
            enable_prompt_cache=enable_prompt_cache,
            reasoning_effort=reasoning_effort,
        )
        payload["stream"] = True
        url, headers = self._endpoint_and_headers(
            spec, stream=True, enable_prompt_cache=enable_prompt_cache
        )
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        t0 = time.perf_counter()
        first_tok_t: Optional[float] = None
        prev_tok_t: Optional[float] = None
        itl_samples: List[float] = []

        def _mark_stream_tick() -> None:
            nonlocal first_tok_t, prev_tok_t
            now = time.perf_counter()
            if first_tok_t is None:
                first_tok_t = now
            elif prev_tok_t is not None and len(itl_samples) < 250:
                itl_samples.append(round((now - prev_tok_t) * 1000, 3))
            prev_tok_t = now

        chunks: List[str] = []
        think_chunks: List[str] = []
        streamed_tc_acc: Dict[int, Dict[str, str]] = {}
        pt, ct, cache_r, cache_w = 0, 0, 0, 0
        actual_model = spec.model
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                ctype = (resp.headers.get("Content-Type") or "").lower()
                if "text/event-stream" not in ctype:
                    raw = resp.read().decode("utf-8", errors="replace")
                    data = json.loads(raw)
                    text, actual_model, pt, ct, cache_r, cache_w, tcalls, thinking = self._parse_response(
                        spec, data, spec.model
                    )
                    if text and on_delta is not None:
                        on_delta(text)
                    if thinking and on_thinking_delta is not None:
                        on_thinking_delta(thinking)
                    cost = estimate_cost_usd(
                        actual_model, pt, ct, cache_read_tokens=cache_r, cache_write_tokens=cache_w
                    )
                    with self._lock:
                        self.total_prompt_tokens += pt
                        self.total_completion_tokens += ct
                        self.total_cache_read_tokens += cache_r
                        self.total_cache_write_tokens += cache_w
                        self.total_cost_usd = round(self.total_cost_usd + cost, 8)
                        self.calls += 1
                    lat_ms = round((time.perf_counter() - t0) * 1000, 1)
                    return LLMResponse(
                        text,
                        spec.name,
                        actual_model,
                        pt,
                        ct,
                        lat_ms,
                        cache_read_tokens=cache_r,
                        cost_usd=cost,
                        cache_write_tokens=cache_w,
                        tool_calls=tcalls,
                        thinking_text=thinking,
                        ttft_ms=lat_ms,
                    )

                for raw_line in resp:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if not data_str or data_str == "[DONE]":
                        if data_str == "[DONE]":
                            break
                        continue
                    ev = json.loads(data_str)

                    if proto == "anthropic":
                        etype = ev.get("type")
                        if etype == "message_start":
                            m_obj = ev.get("message") or {}
                            actual_model = str(m_obj.get("model") or actual_model)
                            u = m_obj.get("usage") or {}
                            cache_r = int(u.get("cache_read_input_tokens") or cache_r)
                            cache_w = int(u.get("cache_creation_input_tokens") or cache_w)
                            pt = int(u.get("input_tokens") or 0) + cache_r + cache_w
                        elif etype == "content_block_start":
                            idx = int(ev.get("index", 0))
                            cb = ev.get("content_block") or {}
                            if cb.get("type") == "tool_use":
                                streamed_tc_acc[idx] = {
                                    "id": str(cb.get("id") or f"toolu_{idx}"),
                                    "name": str(cb.get("name") or ""),
                                    "arguments": "",
                                }
                        elif etype == "content_block_delta":
                            idx = int(ev.get("index", 0))
                            delta_obj = ev.get("delta") or {}
                            dtype = delta_obj.get("type")
                            if dtype == "text_delta" and delta_obj.get("text"):
                                _mark_stream_tick()
                                txt = str(delta_obj["text"])
                                chunks.append(txt)
                                if on_delta is not None:
                                    on_delta(txt)
                            elif dtype == "thinking_delta" and delta_obj.get("thinking"):
                                _mark_stream_tick()
                                tk = str(delta_obj["thinking"])
                                think_chunks.append(tk)
                                if on_thinking_delta is not None:
                                    on_thinking_delta(tk)
                            elif dtype == "input_json_delta" and delta_obj.get("partial_json"):
                                _mark_stream_tick()
                                acc = streamed_tc_acc.setdefault(idx, {"id": f"toolu_{idx}", "name": "", "arguments": ""})
                                acc["arguments"] += str(delta_obj["partial_json"])
                        elif etype == "message_delta":
                            u = ev.get("usage") or {}
                            ct = int(u.get("output_tokens") or ct)
                        continue

                    # OpenAI-compatible SSE stream
                    if ev.get("model"):
                        actual_model = str(ev["model"])
                    delta_obj = ((ev.get("choices") or [{}])[0]).get("delta") or {}
                    delta_txt = delta_obj.get("content")
                    if delta_txt:
                        _mark_stream_tick()
                        chunks.append(delta_txt)
                        if on_delta is not None:
                            on_delta(delta_txt)
                    delta_think = delta_obj.get("reasoning_content") or delta_obj.get("reasoning")
                    if delta_think:
                        _mark_stream_tick()
                        think_chunks.append(str(delta_think))
                        if on_thinking_delta is not None:
                            on_thinking_delta(str(delta_think))
                    for tc_delta in delta_obj.get("tool_calls") or []:
                        if not isinstance(tc_delta, dict):
                            continue
                        _mark_stream_tick()
                        idx = int(tc_delta.get("index", 0))
                        acc = streamed_tc_acc.setdefault(idx, {"id": "", "name": "", "arguments": ""})
                        if tc_delta.get("id"):
                            acc["id"] = str(tc_delta["id"])
                        fn_d = tc_delta.get("function") or {}
                        if fn_d.get("name"):
                            acc["name"] += str(fn_d["name"])
                        if fn_d.get("arguments"):
                            acc["arguments"] += str(fn_d["arguments"])
                    if ev.get("usage"):
                        u = ev["usage"]
                        pt = int(u.get("prompt_tokens") or pt)
                        ct = int(u.get("completion_tokens") or ct)
                        ptd = u.get("prompt_tokens_details") or {}
                        cache_r = int(ptd.get("cached_tokens") or u.get("cache_read_input_tokens") or cache_r)

            tcalls_out: List[ToolCall] = []
            for idx in sorted(streamed_tc_acc.keys()):
                acc = streamed_tc_acc[idx]
                if not acc["name"]:
                    continue
                args_dict, raw_args = _safe_parse_tool_args(acc["arguments"])
                tcalls_out.append(
                    ToolCall(
                        id=acc["id"] or f"call_{idx}_{uuid.uuid4().hex[:6]}",
                        name=acc["name"],
                        arguments=args_dict,
                        raw_arguments=raw_args,
                    )
                )

            full_text = "".join(chunks)
            full_thinking = "".join(think_chunks)
            if not full_text.strip() and not tcalls_out:
                raise ValueError("empty streamed completion")
            cost = estimate_cost_usd(
                actual_model, pt, ct, cache_read_tokens=cache_r, cache_write_tokens=cache_w
            )
            with self._lock:
                self.total_prompt_tokens += pt
                self.total_completion_tokens += ct
                self.total_cache_read_tokens += cache_r
                self.total_cache_write_tokens += cache_w
                self.total_cost_usd = round(self.total_cost_usd + cost, 8)
                self.calls += 1
            lat_ms = round((time.perf_counter() - t0) * 1000, 1)
            ttft_val = round((first_tok_t - t0) * 1000, 2) if first_tok_t is not None else lat_ms
            return LLMResponse(
                full_text,
                spec.name,
                actual_model,
                pt,
                ct,
                lat_ms,
                cache_read_tokens=cache_r,
                cost_usd=cost,
                cache_write_tokens=cache_w,
                tool_calls=tcalls_out,
                thinking_text=full_thinking,
                ttft_ms=ttft_val,
                itl_ms=itl_samples,
            )
        except Exception:
            return self.chat(
                messages,
                max_tokens=max_tokens,
                temperature=temperature,
                json_mode=json_mode,
                prefer=prefer,
                tools=tools,
                tool_choice=tool_choice,
                enable_prompt_cache=enable_prompt_cache,
                reasoning_effort=reasoning_effort,
            )
