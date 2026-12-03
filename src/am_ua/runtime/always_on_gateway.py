"""Always-On Daemon Gateway Service & Governed Multi-Channel Outbound Dispatcher (v15.0).

Unifies `RecurringScheduleStore`, `DurableDaemonQueue`, `DurableDaemonWorker`,
`SubAgentSessionBus` inbound channel events, and `IntentAuthorityChecker` into a
single crash-resilient background runtime (`omni daemon serve`).
"""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import socket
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
    ) -> Dict[str, Any]:
        """Send an outbound reply strictly after `IntentAuthorityChecker` boundary verification."""
        ch = (channel or "outbox").strip().lower()
        adapter = self.adapters.get(ch)
        if adapter is None:
            return {"ok": False, "error": f"Unknown outbound channel adapter '{ch}'"}
        checker = IntentAuthorityChecker(AuthorityScope.from_user_objective(authorized_objective, source="trusted_schedule"))
        dec = checker.check_action("channel_send", {"channel": ch, "recipient_id": recipient, "content": text})
        if not dec.allowed and ch != "outbox":
            return {"ok": False, "blocked_by_intent_authority": True, "reason": dec.reason}
        return adapter.send(recipient=recipient, text=text, metadata=metadata)

    def run_cycle(self) -> Dict[str, Any]:
        """Execute one schedule-catchup + worker-claim + optional outbound reply dispatch cycle."""
        step = self.worker.tick(recover_stale=True, enqueue_due_schedules=True)
        dispatched: Optional[Dict[str, Any]] = None
        if step.get("claimed"):
            res = step.get("result") or {}
            summary = str(res.get("summary") or step.get("status") or "completed")
            adapter_target = "webhook" if "webhook" in self.adapters else "outbox"
            dispatched = self.dispatch_outbound(
                channel=adapter_target,
                recipient=str(step.get("task_id") or "operator"),
                text=summary,
                authorized_objective=f"notify summary {step.get('task_id')}",
                metadata={"task_id": step.get("task_id"), "receipt": step.get("receipt")},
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
