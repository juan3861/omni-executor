"""Typed Agent Runtime Event Stream, Cost/Mistake Watchdog & OTLP Live Exporter (`am_ua.execution.agent_events`).

Extracted & generalized from ``cline/cline`` production SDK event & watchdog architecture:
1. ``AgentRuntimeEventBus``: typed pub/sub stream (``run-started``, ``turn-started``,
   ``assistant-text-delta``, ``tool-started``, ``tool-finished``, ``usage-updated``,
   ``budget-abort``, ``mistake-limit-abort``, ``run-finished``).
2. ``ExecutionBudgetWatchdog``: hard real-time USD cost ceiling, token limit, and
   consecutive-mistake circuit breaker returning explicit ``finish_reason``.
3. ``OTLPLiveExporter``: optional non-blocking stdlib HTTP push to ``OTEL_EXPORTER_OTLP_ENDPOINT``.

OMNI_TOPOLOGY_V2 compliant (``execution`` organ): imports stdlib + ``am_ua.contracts`` + ``am_ua.security`` only.
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional
import urllib.request

from am_ua.security.runtime_taint import SSRFValidator


class AgentRuntimeEventBus:
    """Thread-safe typed runtime event stream supporting external subscribers."""

    def __init__(self, *, max_history: int = 500) -> None:
        self._subscribers: List[Callable[[Dict[str, Any]], None]] = []
        self._history: List[Dict[str, Any]] = []
        self._max_history = max(20, int(max_history))
        self._lock = threading.Lock()

    def subscribe(self, listener: Callable[[Dict[str, Any]], None]) -> Callable[[], None]:
        """Register an event listener; returns an unsubscribe callable."""
        with self._lock:
            self._subscribers.append(listener)

        def _unsub() -> None:
            with self._lock:
                if listener in self._subscribers:
                    self._subscribers.remove(listener)

        return _unsub

    def emit(self, event_type: str, *, snapshot: Optional[Mapping[str, Any]] = None, **payload: Any) -> Dict[str, Any]:
        ev: Dict[str, Any] = {
            "type": event_type,
            "ts": time.time(),
            "snapshot": dict(snapshot or {}),
            **payload,
        }
        with self._lock:
            self._history.append(ev)
            if len(self._history) > self._max_history:
                self._history = self._history[-self._max_history:]
            listeners = list(self._subscribers)
        for fn in listeners:
            try:
                fn(ev)
            except Exception:
                # Telemetry subscribers must never abort the core agent loop.
                pass
        return ev

    def history(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._history)


class ExecutionBudgetWatchdog:
    """Real-time cost, token, and consecutive-mistake breaker returning structured finishReason."""

    def __init__(
        self,
        *,
        max_cost_usd: Optional[float] = None,
        max_tokens: int = 400_000,
        max_consecutive_mistakes: int = 8,
    ) -> None:
        self.max_cost_usd = float(max_cost_usd) if max_cost_usd is not None else None
        self.max_tokens = max(1, int(max_tokens))
        self.max_consecutive_mistakes = max(1, int(max_consecutive_mistakes))
        self.total_cost_usd: float = 0.0
        self.total_prompt_tokens: int = 0
        self.total_completion_tokens: int = 0
        self.consecutive_mistakes: int = 0
        self.total_tool_errors: int = 0
        self.abort_reason: Optional[str] = None
        self.finish_reason: str = "completed"

    def record_usage(self, *, prompt_tokens: int, completion_tokens: int, cost_usd: float = 0.0) -> Optional[str]:
        """Update cumulative usage counters; returns abort reason if a budget limit was breached."""
        self.total_prompt_tokens += max(0, int(prompt_tokens))
        self.total_completion_tokens += max(0, int(completion_tokens))
        self.total_cost_usd = round(self.total_cost_usd + max(0.0, float(cost_usd)), 8)

        total_tok = self.total_prompt_tokens + self.total_completion_tokens
        if self.max_cost_usd is not None and self.total_cost_usd > self.max_cost_usd:
            self.finish_reason = "budget_exceeded"
            self.abort_reason = f"cost_usd ${self.total_cost_usd:.4f} exceeded max_cost_usd ${self.max_cost_usd:.4f}"
            return self.abort_reason
        if total_tok > self.max_tokens:
            self.finish_reason = "budget_exceeded"
            self.abort_reason = f"tokens {total_tok} exceeded max_tokens {self.max_tokens}"
            return self.abort_reason
        return None

    def record_tool_outcome(self, *, ok: bool) -> Optional[str]:
        """Track consecutive tool failures; returns abort reason on mistake_limit breach."""
        if ok:
            self.consecutive_mistakes = 0
            return None
        self.consecutive_mistakes += 1
        self.total_tool_errors += 1
        if self.consecutive_mistakes >= self.max_consecutive_mistakes:
            self.finish_reason = "mistake_limit"
            self.abort_reason = f"{self.consecutive_mistakes} consecutive tool failures reached mistake_limit"
            return self.abort_reason
        return None

    def snapshot(self) -> Dict[str, Any]:
        return {
            "total_cost_usd": self.total_cost_usd,
            "max_cost_usd": self.max_cost_usd,
            "prompt_tokens": self.total_prompt_tokens,
            "completion_tokens": self.total_completion_tokens,
            "consecutive_mistakes": self.consecutive_mistakes,
            "max_consecutive_mistakes": self.max_consecutive_mistakes,
            "total_tool_errors": self.total_tool_errors,
            "finish_reason": self.finish_reason,
            "abort_reason": self.abort_reason,
        }


class OTLPLiveExporter:
    """Best-effort OpenTelemetry OTLP/HTTP JSON exporter honoring SSRFValidator."""

    def __init__(self, endpoint: Optional[str] = None, *, timeout_s: float = 2.0, allow_local_collector: bool = False) -> None:
        raw = endpoint if endpoint is not None else os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")
        self.endpoint = str(raw).strip()
        self.timeout_s = max(0.5, float(timeout_s))
        self.allow_local_collector = allow_local_collector

    def export(self, otlp_payload: Mapping[str, Any]) -> Dict[str, Any]:
        if not self.endpoint:
            return {"ok": False, "skipped": "no_otlp_endpoint"}
        if not self.allow_local_collector:
            ssrf_err = SSRFValidator.validate_url(self.endpoint)
            if ssrf_err:
                return {"ok": False, "blocked_by_ssrf": True, "error": ssrf_err}
        body = json.dumps(otlp_payload, ensure_ascii=False, default=str).encode("utf-8")
        target = self.endpoint if self.endpoint.endswith("/v1/traces") else f"{self.endpoint.rstrip('/')}/v1/traces"
        req = urllib.request.Request(
            target,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                return {"ok": 200 <= int(resp.status) < 300, "status": int(resp.status), "endpoint": target}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "endpoint": target}


__all__ = [
    "AgentRuntimeEventBus",
    "ExecutionBudgetWatchdog",
    "OTLPLiveExporter",
]
