"""Live zero-dependency OpenTelemetry OTLP tracer & structured JSON logger (`am_ua.execution.otel_tracing`).

Part of the Execution Organ (OMNI_TOPOLOGY_V2 compliant).
Provides:
  - `OmniSpan` & `OmniTracer`: W3C hex `trace_id`/`span_id` nested span tracking,
    p50/p95 latency summaries, OTLP/HTTP JSON (`resourceSpans`) export via `OTLPLiveExporter`,
    and local JSONL persistence with automatic `GlobalSecretRedactor` attribute scrubbing.
  - `StructuredJsonLogger`: secret-scrubbed thread-safe structured JSONL logger.
  - `summarize_trace_dir`: CLI/telemetry aggregation over persisted span files.
"""

from __future__ import annotations

import contextlib
import datetime
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional

from am_ua.execution.agent_events import OTLPLiveExporter
from am_ua.security.secret_redactor import DEFAULT_SECRET_REDACTOR, GlobalSecretRedactor


def _otlp_attr_value(val: Any) -> Dict[str, Any]:
    if isinstance(val, bool):
        return {"boolValue": val}
    if isinstance(val, int):
        return {"intValue": str(val)}
    if isinstance(val, float):
        return {"doubleValue": val}
    if isinstance(val, (list, tuple)):
        return {"arrayValue": {"values": [_otlp_attr_value(x) for x in val[:32]]}}
    return {"stringValue": str(val)[:512]}


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


@dataclass
class OmniSpan:
    """Single OpenTelemetry-compatible execution span."""

    trace_id: str
    span_id: str
    parent_span_id: Optional[str]
    name: str
    start_time_unix_nano: int
    end_time_unix_nano: int = 0
    duration_ms: float = 0.0
    status: str = "OK"
    error_message: str = ""
    attributes: Dict[str, Any] = field(default_factory=dict)
    events: List[Dict[str, Any]] = field(default_factory=list)

    def set_attribute(self, key: str, value: Any, *, redactor: GlobalSecretRedactor = DEFAULT_SECRET_REDACTOR) -> None:
        clean_val, _ = redactor.redact_structure(value)
        self.attributes[str(key)] = clean_val

    def add_event(
        self,
        name: str,
        attributes: Optional[Mapping[str, Any]] = None,
        *,
        redactor: GlobalSecretRedactor = DEFAULT_SECRET_REDACTOR,
    ) -> None:
        clean_attrs, _ = redactor.redact_structure(dict(attributes or {}))
        self.events.append({
            "name": str(name),
            "timeUnixNano": str(time.time_ns()),
            "attributes": clean_attrs,
        })

    def to_otlp_span(self) -> Dict[str, Any]:
        span_obj: Dict[str, Any] = {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "name": self.name,
            "kind": 1,
            "startTimeUnixNano": str(self.start_time_unix_nano),
            "endTimeUnixNano": str(self.end_time_unix_nano or self.start_time_unix_nano),
            "attributes": [{"key": k, "value": _otlp_attr_value(v)} for k, v in self.attributes.items()],
            "status": {
                "code": 2 if self.status == "ERROR" else 1,
                **({"message": self.error_message[:300]} if self.error_message else {}),
            },
        }
        if self.parent_span_id:
            span_obj["parentSpanId"] = self.parent_span_id
        if self.events:
            span_obj["events"] = [
                {
                    "name": ev["name"],
                    "timeUnixNano": ev["timeUnixNano"],
                    "attributes": [
                        {"key": k, "value": _otlp_attr_value(v)}
                        for k, v in (ev.get("attributes") or {}).items()
                    ],
                }
                for ev in self.events
            ]
        return span_obj

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "name": self.name,
            "start_time_unix_nano": self.start_time_unix_nano,
            "end_time_unix_nano": self.end_time_unix_nano,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "error_message": self.error_message,
            "attributes": self.attributes,
            "events": self.events,
        }


class OmniTracer:
    """Thread-safe nested OpenTelemetry span collector with secret redaction & OTLP export."""

    def __init__(
        self,
        *,
        trace_id: Optional[str] = None,
        service_name: str = "omni-executor",
        service_version: str = "16.0.0",
        redactor: Optional[GlobalSecretRedactor] = None,
    ) -> None:
        self.trace_id = trace_id or secrets.token_hex(16)
        self.service_name = service_name
        self.service_version = service_version
        self._redactor = redactor or DEFAULT_SECRET_REDACTOR
        self._lock = threading.RLock()
        self._local = threading.local()
        self._spans: List[OmniSpan] = []

    def _stack(self) -> List[str]:
        st: Optional[List[str]] = getattr(self._local, "stack", None)
        if st is None:
            st = []
            self._local.stack = st
        return st

    def current_span_id(self) -> Optional[str]:
        st = self._stack()
        return st[-1] if st else None

    @contextlib.contextmanager
    def start_span(
        self,
        name: str,
        attributes: Optional[Mapping[str, Any]] = None,
    ) -> Iterator[OmniSpan]:
        stack = self._stack()
        parent_id = stack[-1] if stack else None
        span_id = secrets.token_hex(8)
        clean_attrs, _ = self._redactor.redact_structure(dict(attributes or {}))
        start_ns = time.time_ns()
        t0 = time.perf_counter()
        span = OmniSpan(
            trace_id=self.trace_id,
            span_id=span_id,
            parent_span_id=parent_id,
            name=str(name),
            start_time_unix_nano=start_ns,
            attributes=clean_attrs if isinstance(clean_attrs, dict) else {},
        )
        stack.append(span_id)
        try:
            yield span
        except BaseException as exc:
            span.status = "ERROR"
            err_clean, _ = self._redactor.redact_text(f"{type(exc).__name__}: {exc}")
            span.error_message = err_clean[:300]
            raise
        finally:
            span.end_time_unix_nano = time.time_ns()
            span.duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            if stack and stack[-1] == span_id:
                stack.pop()
            with self._lock:
                self._spans.append(span)

    def spans(self) -> List[OmniSpan]:
        with self._lock:
            return list(self._spans)

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            snap = list(self._spans)
        durs = [s.duration_ms for s in snap]
        by_name: Dict[str, int] = {}
        err_cnt = 0
        for s in snap:
            by_name[s.name] = by_name.get(s.name, 0) + 1
            if s.status == "ERROR":
                err_cnt += 1
        return {
            "trace_id": self.trace_id,
            "span_count": len(snap),
            "error_count": err_cnt,
            "p50_ms": _percentile(durs, 50.0),
            "p95_ms": _percentile(durs, 95.0),
            "total_ms": round(sum(durs), 3),
            "by_name": by_name,
        }

    def to_otlp_payload(self) -> Dict[str, Any]:
        with self._lock:
            otlp_spans = [s.to_otlp_span() for s in self._spans]
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": self.service_name}},
                            {"key": "service.version", "value": {"stringValue": self.service_version}},
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "am_ua.execution.otel_tracing", "version": self.service_version},
                            "spans": otlp_spans,
                        }
                    ],
                }
            ]
        }

    def persist_jsonl(self, path: Path | str) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            lines = [json.dumps(s.to_dict(), ensure_ascii=False, separators=(",", ":")) for s in self._spans]
        with out.open("a", encoding="utf-8", newline="\n") as fh:
            for ln in lines:
                fh.write(ln + "\n")
        return out

    def flush_otlp(
        self,
        *,
        endpoint: Optional[str] = None,
        allow_local_collector: bool = False,
        timeout_s: float = 2.0,
    ) -> Dict[str, Any]:
        exporter = OTLPLiveExporter(
            endpoint=endpoint,
            timeout_s=timeout_s,
            allow_local_collector=allow_local_collector,
        )
        return exporter.export(self.to_otlp_payload())


class StructuredJsonLogger:
    """Thread-safe secret-scrubbed JSONL structured logger with trace correlation."""

    def __init__(
        self,
        path: Optional[Path | str] = None,
        *,
        tracer: Optional[OmniTracer] = None,
        redactor: Optional[GlobalSecretRedactor] = None,
    ) -> None:
        self.path = Path(path) if path is not None else None
        self._tracer = tracer
        self._redactor = redactor or DEFAULT_SECRET_REDACTOR
        self._lock = threading.RLock()
        self._records: List[Dict[str, Any]] = []

    def log(self, level: str, event: str, **fields: Any) -> Dict[str, Any]:
        clean_fields, redacted = self._redactor.redact_structure(fields)
        record: Dict[str, Any] = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "level": str(level).upper(),
            "event": str(event),
            "trace_id": self._tracer.trace_id if self._tracer is not None else None,
            "span_id": self._tracer.current_span_id() if self._tracer is not None else None,
            "fields": clean_fields if isinstance(clean_fields, dict) else {},
        }
        if redacted:
            record["redacted_rules"] = redacted
        with self._lock:
            self._records.append(record)
            if self.path is not None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str) + "\n")
        return record

    def records(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._records)


def summarize_trace_dir(trace_dir: Path | str, *, limit: int = 50) -> Dict[str, Any]:
    """Inspect persisted OpenTelemetry JSONL trace files under `trace_dir`."""
    root = Path(trace_dir)
    endpoint_configured = bool(str(os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")).strip())
    if not root.exists():
        return {
            "ok": True,
            "trace_dir": str(root),
            "otlp_endpoint_configured": endpoint_configured,
            "files": 0,
            "trace_count": 0,
            "span_count": 0,
            "error_count": 0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "recent_spans": [],
        }
    files = sorted(root.glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
    spans: List[Dict[str, Any]] = []
    trace_ids: set[str] = set()
    durations: List[float] = []
    err_cnt = 0
    for fp in files[:25]:
        try:
            for line in fp.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if isinstance(obj, dict) and "span_id" in obj:
                    spans.append(obj)
                    if obj.get("trace_id"):
                        trace_ids.add(str(obj["trace_id"]))
                    durations.append(float(obj.get("duration_ms", 0.0)))
                    if obj.get("status") == "ERROR":
                        err_cnt += 1
        except Exception:
            continue
    return {
        "ok": True,
        "trace_dir": str(root),
        "otlp_endpoint_configured": endpoint_configured,
        "files": len(files),
        "trace_count": len(trace_ids),
        "span_count": len(spans),
        "error_count": err_cnt,
        "p50_ms": _percentile(durations, 50.0),
        "p95_ms": _percentile(durations, 95.0),
        "recent_spans": spans[-max(1, int(limit)):],
    }


__all__ = [
    "OmniSpan",
    "OmniTracer",
    "StructuredJsonLogger",
    "summarize_trace_dir",
]
