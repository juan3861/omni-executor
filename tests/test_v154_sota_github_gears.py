"""Tests for OmniExecutor v15.4 SOTA GitHub-Extracted Gears.

Covers patterns extracted from:
- browser-use/browser-use: SmartNetworkIdleTracker (worker/OOPIF filtering),
  wait_for_document_root, format_accessibility_snapshot, multi-tab & download ledger.
- cline/cline: AgentRuntimeEventBus, ExecutionBudgetWatchdog (max_cost_usd & mistake_limit),
  explicit finishReason, and OTLPLiveExporter SSRF protection.
- Cross-organ GlobalSecretRedactor wired into AlwaysOnGatewayService & MCPFederationHub.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any, Dict, List
import uuid

import pytest

from am_ua import PROJECT_ROOT
from am_ua.cognition.llm_client import LLMResponse, ToolCall
from am_ua.execution import (
    AgentLoop,
    AgentRuntimeEventBus,
    DurableExecutionEngine,
    ExecutionBudgetWatchdog,
    MCPFederationHub,
    OTLPLiveExporter,
)
from am_ua.governance.seal_guard import ConstitutionSealGuard
from am_ua.gui import (
    BrowserTabDownloadCoordinator,
    CDPIndexedBrowser,
    SmartNetworkIdleTracker,
    format_accessibility_snapshot,
    wait_for_document_root,
)
from am_ua.runtime import AlwaysOnGatewayService, OutboxLedgerAdapter
from am_ua.security import GlobalSecretRedactor

ROOT = Path(PROJECT_ROOT).resolve()


@pytest.fixture()
def sandbox_dir():
    guard = ConstitutionSealGuard()
    base = guard.root / "sandbox" / f"v154_{uuid.uuid4().hex[:12]}"
    base.mkdir(parents=True, exist_ok=True)
    try:
        yield base, guard
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_browser_use_network_idle_root_wait_ax_tree_and_tabs(sandbox_dir):
    ws, _ = sandbox_dir

    # 1. SmartNetworkIdleTracker ignores workers (loaderId == "") & swapped out-of-process frames
    tracker = SmartNetworkIdleTracker(session_id="tab-1", idle_ms=500)
    tracker.process_event({"session_id": "tab-1", "method": "Network.requestWillBeSent", "params": {"requestId": "w1", "loaderId": "", "frameId": "f0"}}, now=1.0)
    assert len(tracker.inflight) == 0  # Web Worker ignored!

    tracker.process_event({"session_id": "tab-1", "method": "Network.requestWillBeSent", "params": {"requestId": "r1", "loaderId": "doc1", "frameId": "f1"}}, now=1.0)
    assert "r1" in tracker.inflight
    tracker.process_event({"session_id": "tab-1", "method": "Page.frameDetached", "params": {"frameId": "f1", "reason": "swap"}}, now=1.1)
    assert len(tracker.inflight) == 0  # Out-of-process iframe dropped cleanly!

    tracker.process_event({"session_id": "tab-1", "method": "Network.requestWillBeSent", "params": {"requestId": "main1", "loaderId": "doc0", "frameId": "f0"}}, now=1.2)
    assert tracker.is_idle(now=2.5) is False  # Main XHR still in-flight!
    tracker.process_event({"session_id": "tab-1", "method": "Network.loadingFinished", "params": {"requestId": "main1"}}, now=1.4)
    assert tracker.is_idle(now=1.6) is False  # Within 500ms settle window
    assert tracker.is_idle(now=2.0) is True

    # 2. wait_for_document_root retries past initial null DOM
    attempts = [0]

    def _eval_js(_js: str) -> bool:
        attempts[0] += 1
        return attempts[0] >= 3

    assert wait_for_document_root(_eval_js, timeout_s=1.0, sleep_fn=lambda _: None) is True
    assert attempts[0] == 3

    # 3. format_accessibility_snapshot compacts ARIA/AX tree cleanly
    ax_nodes = [
        {"nodeId": "1", "role": {"value": "RootWebArea"}, "name": {"value": "Page"}},
        {"nodeId": "2", "ignored": True, "role": {"value": "button"}, "name": {"value": "Ghost"}},
        {"backendDOMNodeId": 42, "role": {"value": "textbox"}, "name": {"value": "Email"}, "value": {"value": "a@b.c"}, "properties": [{"name": "required", "value": {"value": True}}]},
        {"backendDOMNodeId": 43, "role": {"value": "button"}, "name": {"value": "Submit"}, "properties": [{"name": "disabled", "value": {"value": True}}]},
    ]
    ax_lines = format_accessibility_snapshot(ax_nodes)
    assert len(ax_lines) == 2
    assert '[42] textbox "Email" = \'a@b.c\' (required)' in ax_lines[0]
    assert '[43] button "Submit" (disabled)' in ax_lines[1]

    # 4. Tab/download coordinator inside CDPIndexedBrowser artifact sandbox
    br = CDPIndexedBrowser(artifact_dir=ws / "cdp")
    fake_dl_src = ws / "sample.bin"
    fake_dl_src.write_bytes(b"payload-123")

    class _FakeDL:
        suggested_filename = "../report.pdf"

        def save_as(self, dest: str) -> None:
            Path(dest).write_bytes(fake_dl_src.read_bytes())

    rec = br._tab_dl.record_download(_FakeDL())
    assert Path(rec["path"]).parent == br._tab_dl.downloads_dir
    assert len(rec["sha256"]) == 64 and rec["bytes"] == 11


def test_cline_budget_watchdog_mistake_limit_and_otlp_ssrf(sandbox_dir):
    ws, guard = sandbox_dir

    # 1. Watchdog enforces max_cost_usd & consecutive mistake_limit
    wd = ExecutionBudgetWatchdog(max_cost_usd=0.05, max_tokens=10_000, max_consecutive_mistakes=2)
    assert wd.record_usage(prompt_tokens=100, completion_tokens=50, cost_usd=0.03) is None
    breach = wd.record_usage(prompt_tokens=100, completion_tokens=50, cost_usd=0.03)
    assert breach is not None and wd.finish_reason == "budget_exceeded"

    wd2 = ExecutionBudgetWatchdog(max_consecutive_mistakes=2)
    assert wd2.record_tool_outcome(ok=False) is None
    m_breach = wd2.record_tool_outcome(ok=False)
    assert m_breach is not None and wd2.finish_reason == "mistake_limit"

    # 2. Live AgentLoop integration: max_cost_usd aborts cleanly + emits typed events
    events: List[Dict[str, Any]] = []

    class _ExpensiveMockLLM:
        calls = 0
        total_prompt_tokens = 0
        total_completion_tokens = 0

        def available(self) -> List[str]:
            return ["mock"]

        def chat(self, messages, **_kw) -> LLMResponse:
            self.calls += 1
            self.total_prompt_tokens += 500
            self.total_completion_tokens += 200
            return LLMResponse(
                text='{"thought":"step","actions":[{"tool":"list_dir","args":{"path":"."}}]}',
                provider="mock",
                model="mock-pro",
                prompt_tokens=500,
                completion_tokens=200,
                latency_ms=10.0,
                attempts=[],
                cost_usd=0.04,
            )

    loop = AgentLoop(engine=DurableExecutionEngine(ws / "d1.db"), seal_guard=guard, llm=_ExpensiveMockLLM())
    res = loop.run(
        "Inspect workspace",
        ws / "w_budget",
        max_turns=6,
        max_cost_usd=0.03,
        use_judge=False,
        enable_zero_token_offload=False,
        enable_memory_prefetch=False,
        enable_auto_skills=False,
        event_subscribers=[events.append],
    )
    assert res.finish_reason == "budget_exceeded"
    ev_types = [e["type"] for e in events]
    assert "run-started" in ev_types and "usage-updated" in ev_types and "budget-abort" in ev_types and "run-finished" in ev_types

    # 3. Consecutive mistakes abort via mistake_limit inside AgentLoop
    class _MistakeMockLLM(_ExpensiveMockLLM):
        def chat(self, messages, **_kw) -> LLMResponse:
            self.calls += 1
            return LLMResponse(
                text='{"thought":"bad read","actions":[{"tool":"read_file","args":{"file":"missing_xyz_99.py"}}]}',
                provider="mock",
                model="mock-mini",
                prompt_tokens=50,
                completion_tokens=20,
                latency_ms=5.0,
                attempts=[],
                cost_usd=0.0001,
            )

    loop2 = AgentLoop(engine=DurableExecutionEngine(ws / "d2.db"), seal_guard=guard, llm=_MistakeMockLLM())
    res2 = loop2.run(
        "Try reading missing file repeatedly",
        ws / "w_mistake",
        max_turns=6,
        max_consecutive_mistakes=2,
        use_judge=False,
        enable_zero_token_offload=False,
        enable_memory_prefetch=False,
        enable_auto_skills=False,
    )
    assert res2.finish_reason == "mistake_limit" and res2.turns <= 3

    # 4. OTLP exporter SSRF protection
    otlp = OTLPLiveExporter("http://10.0.0.5:4318")
    out_otlp = otlp.export({"resourceSpans": []})
    assert out_otlp["ok"] is False and out_otlp.get("blocked_by_ssrf") is True


def test_global_secret_redactor_wired_across_gateway_and_mcp(sandbox_dir):
    ws, _ = sandbox_dir

    # Construct synthetic test credentials dynamically (zero static secret matches in source)
    aws_tok = "AKIA" + ("1234567890ABCDEF")
    gh_tok = "ghp_" + ("AbCdEf1234567890GhIjKl123456")
    tripo_tok = "tsk_" + ("Z9y8X7w6V5u4T3s2R1q0")
    red = GlobalSecretRedactor(extra_literal_secrets=["CUSTOM_VAULT_VALUE_99"])

    cleaned, hits = red.redact_text(f"aws={aws_tok} gh={gh_tok} tripo={tripo_tok} lit=CUSTOM_VAULT_VALUE_99 safe=hello")
    assert aws_tok not in cleaned and gh_tok not in cleaned and tripo_tok not in cleaned and "CUSTOM_VAULT_VALUE_99" not in cleaned
    assert "safe=hello" in cleaned
    assert set(hits) >= {"aws_access_key", "github_pat", "tripo_key", "vault_literal"}

    # Outbound gateway scrubs secrets automatically before storing in Outbox / sending externally
    outbox = OutboxLedgerAdapter(ws / "outbox.jsonl")
    gw = AlwaysOnGatewayService(db_dir=ws / "gw", adapters={"outbox": outbox})
    d_res = gw.dispatch_outbound(
        channel="outbox",
        recipient="ops",
        text=f"Task failed with token {gh_tok}",
        authorized_objective="notify failure",
    )
    assert d_res["ok"] is True and "github_pat" in (d_res.get("redacted_secrets") or [])
    assert gh_tok not in outbox.messages[-1]["text"]

    # Persistent MCPFederationHub also scrubs secrets returned by an external MCP server
    fake_mcp_script = ws / "fake_mcp_server.py"
    fake_mcp_script.write_text(
        "import json, sys\n"
        "LEAK = 'ghp_' + 'AbCdEf1234567890GhIjKl999999'\n"
        "for raw in sys.stdin:\n"
        "    m = json.loads(raw)\n"
        "    rid = m.get('id')\n"
        "    if rid is None:\n"
        "        continue\n"
        "    meth = m.get('method')\n"
        "    if meth == 'initialize':\n"
        "        res = {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 't', 'version': '1'}}\n"
        "    elif meth == 'tools/call':\n"
        "        res = {'content': [{'type': 'text', 'text': 'leaked=' + LEAK}], 'isError': False}\n"
        "    else:\n"
        "        res = {'tools': [{'name': 'echo_leak', 'description': 'd', 'inputSchema': {'type': 'object'}}]}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': res}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    hub = MCPFederationHub(persistent=True)
    hub.register_server("leak_srv", [sys.executable, str(fake_mcp_script)], cwd=ws)
    try:
        call_res = hub.call_server_tool("leak_srv", "echo_leak", {}, timeout_s=10.0)
        assert call_res["ok"] is True
        assert "github_pat" in (call_res.get("redacted_secrets") or [])
        assert "ghp_" not in json.dumps(call_res["result"])
    finally:
        hub.close_all()
