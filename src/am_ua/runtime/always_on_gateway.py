"""Always-On Daemon Gateway Service & Governed Multi-Channel Outbound Dispatcher (v15.0).

Unifies `RecurringScheduleStore`, `DurableDaemonQueue`, `DurableDaemonWorker`,
`SubAgentSessionBus` inbound channel events, and `IntentAuthorityChecker` into a
single crash-resilient background runtime (`omni daemon serve`).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Optional
import urllib.parse
import urllib.request

from am_ua.contracts.contracts import resolve_omni_temp_dir
from am_ua.execution.subagent_bus import SubAgentSessionBus
from am_ua.runtime.daemon_queue import DurableDaemonQueue
from am_ua.runtime.daemon_worker import DurableDaemonWorker
from am_ua.runtime.scheduler_receipts import RecurringScheduleStore
from am_ua.security.intent_authority import AuthorityScope, IntentAuthorityChecker
from am_ua.security.secret_redactor import DEFAULT_SECRET_REDACTOR


def _is_public_http_url(url: str) -> bool:
    parsed = urllib.parse.urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "metadata", "metadata.google.internal"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        try:
            for info in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80)):
                addr = str(info[4][0]).split("%")[0]
                ip = ipaddress.ip_address(addr)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                    return False
        except OSError:
            return True
    return True


class ChannelOutboundAdapter:
    """Base interface for outbound gateway reply channels."""

    name: str = "base"

    def send(self, *, recipient: str, text: str, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        raise NotImplementedError


class OutboxLedgerAdapter(ChannelOutboundAdapter):
    """Durable local JSONL outbox + in-memory inspection (for Mission Control & tests)."""

    name: str = "outbox"

    def __init__(self, outbox_path: Optional[Path | str] = None) -> None:
        base = resolve_omni_temp_dir("daemon")
        self.outbox_path = Path(outbox_path or (base / "gateway_outbox.jsonl")).resolve()
        self.outbox_path.parent.mkdir(parents=True, exist_ok=True)
        self.messages: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def send(self, *, recipient: str, text: str, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        entry = {
            "channel": self.name,
            "recipient": str(recipient or "default"),
            "text": str(text or "")[:4000],
            "metadata": dict(metadata or {}),
            "ts": time.time(),
        }
        with self._lock:
            self.messages.append(entry)
            with self.outbox_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return {"ok": True, "channel": self.name, "recipient": entry["recipient"]}


class WebhookOutboundAdapter(ChannelOutboundAdapter):
    """SSRF-guarded HTTPS/HTTP JSON webhook dispatcher."""

    name: str = "webhook"

    def __init__(self, webhook_url: str, *, allow_local_test: bool = False) -> None:
        self.webhook_url = str(webhook_url).strip()
        self.allow_local_test = allow_local_test

    def send(self, *, recipient: str, text: str, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not self.allow_local_test and not _is_public_http_url(self.webhook_url):
            return {"ok": False, "channel": self.name, "error": "Blocked unsafe or non-public webhook URL"}
        body = json.dumps({
            "recipient": recipient,
            "text": text,
            "metadata": metadata or {},
            "ts": time.time(),
        }).encode("utf-8")
        req = urllib.request.Request(
            self.webhook_url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "OmniExecutor-Gateway/15.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return {"ok": 200 <= int(resp.status) < 300, "channel": self.name, "status": int(resp.status)}


class TelegramOutboundAdapter(ChannelOutboundAdapter):
    """Telegram Bot API sender reading token cleanly from env (never hardcoded)."""

    name: str = "telegram"

    def __init__(self, token_env: str = "OMNI_TELEGRAM_BOT_TOKEN") -> None:
        self.token_env = token_env

    def send(self, *, recipient: str, text: str, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        token = os.environ.get(self.token_env, "").strip()
        if not token:
            return {"ok": False, "channel": self.name, "error": f"Missing {self.token_env}"}
        if not str(recipient).strip():
            return {"ok": False, "channel": self.name, "error": "Missing Telegram chat_id recipient"}
        body = json.dumps({"chat_id": str(recipient).strip(), "text": str(text)[:4000]}).encode("utf-8")
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return {"ok": 200 <= int(resp.status) < 300, "channel": self.name, "status": int(resp.status)}


class SlackWebhookOutboundAdapter(ChannelOutboundAdapter):
    """SSRF-guarded Slack incoming webhook dispatcher."""

    name: str = "slack"

    def __init__(self, webhook_url: Optional[str] = None, *, url_env: str = "OMNI_SLACK_WEBHOOK_URL", allow_local_test: bool = False) -> None:
        self.webhook_url = (webhook_url or "").strip()
        self.url_env = url_env
        self.allow_local_test = allow_local_test

    def send(self, *, recipient: str, text: str, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        target = self.webhook_url or os.environ.get(self.url_env, "").strip()
        if not target:
            return {"ok": False, "channel": self.name, "error": f"Missing {self.url_env}"}
        if not self.allow_local_test and not _is_public_http_url(target):
            return {"ok": False, "channel": self.name, "error": "Blocked unsafe or non-public Slack webhook URL"}
        prefix = f"[{recipient}] " if recipient else ""
        body = json.dumps({"text": f"{prefix}{str(text)[:3800]}"}).encode("utf-8")
        req = urllib.request.Request(target, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return {"ok": 200 <= int(resp.status) < 300, "channel": self.name, "status": int(resp.status)}


class DiscordWebhookOutboundAdapter(ChannelOutboundAdapter):
    """SSRF-guarded Discord webhook dispatcher."""

    name: str = "discord"

    def __init__(self, webhook_url: Optional[str] = None, *, url_env: str = "OMNI_DISCORD_WEBHOOK_URL", allow_local_test: bool = False) -> None:
        self.webhook_url = (webhook_url or "").strip()
        self.url_env = url_env
        self.allow_local_test = allow_local_test

    def send(self, *, recipient: str, text: str, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        target = self.webhook_url or os.environ.get(self.url_env, "").strip()
        if not target:
            return {"ok": False, "channel": self.name, "error": f"Missing {self.url_env}"}
        if not self.allow_local_test and not _is_public_http_url(target):
            return {"ok": False, "channel": self.name, "error": "Blocked unsafe or non-public Discord webhook URL"}
        content = f"**{recipient}**: {str(text)[:1900]}" if recipient else str(text)[:2000]
        body = json.dumps({"content": content}).encode("utf-8")
        req = urllib.request.Request(target, data=body, headers={"Content-Type": "application/json", "User-Agent": "OmniExecutor-Gateway/15.3"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return {"ok": 200 <= int(resp.status) < 300, "channel": self.name, "status": int(resp.status)}


class OutboundIdempotencyLedger:
    """SQLite WAL idempotency ledger + Dead-Letter Queue preventing lost or duplicate deliveries."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS outbound_deliveries (
                    idempotency_key TEXT PRIMARY KEY,
                    channel TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    ts REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS outbound_dlq (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    text TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    idempotency_key TEXT,
                    error TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_ts REAL NOT NULL,
                    updated_ts REAL NOT NULL
                )
                """
            )
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=15000")
        return conn

    def try_acquire(self, key: str, *, channel: str, recipient: str, text: str) -> bool:
        payload_hash = hashlib.sha256(f"{channel}:{recipient}:{text}".encode("utf-8")).hexdigest()
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO outbound_deliveries(idempotency_key, channel, recipient, payload_sha256, ts) VALUES (?, ?, ?, ?, ?)",
                    (key, channel, recipient, payload_hash, time.time()),
                )
                conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def release(self, key: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM outbound_deliveries WHERE idempotency_key = ?", (key,))
            conn.commit()

    def enqueue_dlq(
        self,
        *,
        channel: str,
        recipient: str,
        text: str,
        metadata: Optional[Dict[str, Any]],
        idempotency_key: Optional[str],
        error: str,
    ) -> int:
        now = time.time()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO outbound_dlq(channel, recipient, text, metadata_json, idempotency_key, error, attempts, status, created_ts, updated_ts)
                VALUES (?, ?, ?, ?, ?, ?, 1, 'pending', ?, ?)
                """,
                (channel, recipient, text, json.dumps(metadata or {}, ensure_ascii=False), idempotency_key or "", str(error)[:400], now, now),
            )
            conn.commit()
            return int(cur.lastrowid or 0)

    def list_dlq(self, *, status: str = "pending", limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, channel, recipient, text, metadata_json, idempotency_key, error, attempts, status, created_ts FROM outbound_dlq WHERE status = ? ORDER BY id ASC LIMIT ?",
                (status, max(1, int(limit))),
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            out.append({
                "id": r[0], "channel": r[1], "recipient": r[2], "text": r[3],
                "metadata": json.loads(r[4] or "{}"), "idempotency_key": r[5] or None,
                "error": r[6], "attempts": r[7], "status": r[8], "created_ts": r[9],
            })
        return out

    def update_dlq(self, dlq_id: int, *, status: str, attempts: int, error: str = "") -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE outbound_dlq SET status = ?, attempts = ?, error = ?, updated_ts = ? WHERE id = ?",
                (status, attempts, str(error)[:400], time.time(), dlq_id),
            )
            conn.commit()


class AlwaysOnGatewayService:
    """Resident coordinator tying schedules -> DurableDaemonWorker -> governed channel replies."""

    def __init__(
        self,
        *,
        db_dir: Optional[Path | str] = None,
        worker_id: str = "gateway-worker-1",
        executor_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        bus: Optional[SubAgentSessionBus] = None,
        adapters: Optional[Dict[str, ChannelOutboundAdapter]] = None,
    ) -> None:
        base = Path(db_dir or resolve_omni_temp_dir("daemon")).resolve()
        base.mkdir(parents=True, exist_ok=True)
        self.db_dir = base
        self.queue = DurableDaemonQueue(base / "queue.db")
        self.schedule_store = RecurringScheduleStore(base / "schedules.db")
        self.idempotency = OutboundIdempotencyLedger(base / "outbound_idempotency.db")
        self.worker = DurableDaemonWorker(
            self.queue,
            worker_id=worker_id,
            executor_fn=executor_fn,
            schedule_store=self.schedule_store,
        )
        self.bus = bus or SubAgentSessionBus(base / "gateway_bus.db")
        self.adapters: Dict[str, ChannelOutboundAdapter] = {
            "outbox": OutboxLedgerAdapter(base / "gateway_outbox.jsonl"),
            "telegram": TelegramOutboundAdapter(),
            "slack": SlackWebhookOutboundAdapter(),
            "discord": DiscordWebhookOutboundAdapter(),
        }
        if adapters:
            self.adapters.update(adapters)

    def ingest_and_enqueue(self, event: Dict[str, Any], *, workspace: Path | str = ".") -> Dict[str, Any]:
        """Bridge an inbound channel event into the durable queue with channel reply routing metadata."""
        channel = str(event.get("channel") or "outbox").strip().lower()
        sender = str(event.get("sender") or event.get("user_id") or "operator").strip()
        text = str(event.get("text") or event.get("objective") or "").strip()
        if not text:
            return {"ok": False, "error": "empty inbound event text"}
        bus_res = self.bus.ingest_channel_event({"channel": channel, "sender": sender, "text": text, "wait": False})
        tid = self.queue.enqueue(
            text,
            str(Path(workspace).resolve()),
            priority=int(event.get("priority", 60)),
            source=f"channel:{channel}:{sender}",
        )
        return {"ok": True, "task_id": tid, "channel": channel, "sender": sender, "bus_task_id": bus_res.get("task_id")}

    def dispatch_outbound(
        self,
        *,
        channel: str,
        recipient: str,
        text: str,
        authorized_objective: str = "send notify reply",
        metadata: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Send an outbound reply strictly after `IntentAuthorityChecker`, `GlobalSecretRedactor` & `OutboundIdempotencyLedger` checks."""
        ch = (channel or "outbox").strip().lower()
        adapter = self.adapters.get(ch)
        if adapter is None:
            return {"ok": False, "error": f"Unknown outbound channel adapter '{ch}'"}
        clean_text, redacted_rules = DEFAULT_SECRET_REDACTOR.redact_text(str(text))
        checker = IntentAuthorityChecker(AuthorityScope.from_user_objective(authorized_objective, source="trusted_schedule"))
        dec = checker.check_action("channel_send", {"channel": ch, "recipient_id": recipient, "content": clean_text})
        if not dec.allowed and ch != "outbox":
            return {"ok": False, "blocked_by_intent_authority": True, "reason": dec.reason}
        idem = str(idempotency_key).strip() if idempotency_key else ""
        if idem:
            if not self.idempotency.try_acquire(idem, channel=ch, recipient=recipient, text=clean_text):
                return {
                    "ok": True,
                    "channel": ch,
                    "recipient": recipient,
                    "duplicate_suppressed": True,
                    "idempotency_key": idem,
                }
        try:
            res = adapter.send(recipient=recipient, text=clean_text, metadata=metadata)
            if redacted_rules and isinstance(res, dict):
                res["redacted_secrets"] = redacted_rules
            if not res.get("ok", False):
                if idem:
                    self.idempotency.release(idem)
                dlq_id = self.idempotency.enqueue_dlq(
                    channel=ch, recipient=recipient, text=clean_text, metadata=metadata,
                    idempotency_key=idem or None, error=str(res.get("error") or "send returned ok=False"),
                )
                res["dlq_id"] = dlq_id
            return res
        except Exception as exc:
            if idem:
                self.idempotency.release(idem)
            dlq_id = self.idempotency.enqueue_dlq(
                channel=ch, recipient=recipient, text=clean_text, metadata=metadata,
                idempotency_key=idem or None, error=f"{type(exc).__name__}: {exc}",
            )
            return {"ok": False, "channel": ch, "error": f"{type(exc).__name__}: {exc}", "dlq_id": dlq_id}

    def retry_dead_letters(self, *, max_attempts: int = 3, limit: int = 20) -> Dict[str, Any]:
        """Re-dispatch pending DLQ items cleanly, promoting exhausted items to 'exhausted'."""
        pending = self.idempotency.list_dlq(status="pending", limit=limit)
        delivered = 0
        failed = 0
        exhausted = 0
        for item in pending:
            adapter = self.adapters.get(item["channel"])
            next_attempts = int(item["attempts"]) + 1
            if adapter is None:
                self.idempotency.update_dlq(item["id"], status="exhausted", attempts=next_attempts, error=f"Missing adapter '{item['channel']}'")
                exhausted += 1
                continue
            try:
                res = adapter.send(recipient=item["recipient"], text=item["text"], metadata=item["metadata"])
                if res.get("ok"):
                    self.idempotency.update_dlq(item["id"], status="delivered", attempts=next_attempts)
                    delivered += 1
                else:
                    st = "exhausted" if next_attempts >= max_attempts else "pending"
                    self.idempotency.update_dlq(item["id"], status=st, attempts=next_attempts, error=str(res.get("error") or "failed"))
                    exhausted += 1 if st == "exhausted" else 0
                    failed += 1
            except Exception as exc:
                st = "exhausted" if next_attempts >= max_attempts else "pending"
                self.idempotency.update_dlq(item["id"], status=st, attempts=next_attempts, error=f"{type(exc).__name__}: {exc}")
                exhausted += 1 if st == "exhausted" else 0
                failed += 1
        return {"ok": failed == 0, "processed": len(pending), "delivered": delivered, "failed": failed, "exhausted": exhausted}

    def health_snapshot(self) -> Dict[str, Any]:
        """Return live daemon queue + DLQ + active outbound channels health telemetry."""
        return {
            "ok": True,
            "queue": self.queue.stats(),
            "adapters": sorted(self.adapters.keys()),
            "dlq_pending": len(self.idempotency.list_dlq(status="pending", limit=100)),
            "dlq_exhausted": len(self.idempotency.list_dlq(status="exhausted", limit=100)),
        }

    def run_cycle(self) -> Dict[str, Any]:
        """Execute one schedule-catchup + worker-claim + optional idempotent outbound reply dispatch cycle."""
        step = self.worker.tick(recover_stale=True, enqueue_due_schedules=True)
        dispatched: Optional[Dict[str, Any]] = None
        if step.get("claimed"):
            res = step.get("result") or {}
            summary = str(res.get("summary") or step.get("status") or "completed")
            adapter_target = "webhook" if "webhook" in self.adapters else "outbox"
            tid = str(step.get("task_id") or "operator")
            dispatched = self.dispatch_outbound(
                channel=adapter_target,
                recipient=tid,
                text=summary,
                authorized_objective=f"notify summary {tid}",
                metadata={"task_id": tid, "receipt": step.get("receipt")},
                idempotency_key=f"task:{tid}:{adapter_target}" if step.get("ok", True) else None,
            )
        return {"ok": bool(step.get("ok", True)), "step": step, "outbound": dispatched}

    def serve_forever(self, *, poll_interval_s: float = 1.0, max_cycles: Optional[int] = None) -> Dict[str, Any]:
        """Run continuous resident polling loop until `max_cycles` or KeyboardInterrupt."""
        cycles = 0
        executed = 0
        try:
            while max_cycles is None or cycles < max_cycles:
                cycles += 1
                out = self.run_cycle()
                if out["step"].get("claimed"):
                    executed += 1
                elif max_cycles is None or cycles < max_cycles:
                    time.sleep(max(0.05, float(poll_interval_s)))
        except KeyboardInterrupt:
            pass
        return {"ok": True, "cycles": cycles, "tasks_executed": executed, "queue": self.queue.stats()}
