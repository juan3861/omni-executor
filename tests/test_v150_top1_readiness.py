"""Tests for OmniExecutor v15.0 Top-1 Readiness (Auto-Skill Turn-0, Gateway Serve, Live TUI, Hygiene)."""

from __future__ import annotations

import json
import shutil
import time
import tomllib
from pathlib import Path
from typing import Any, Dict, List
import uuid

import pytest

from am_ua import PROJECT_ROOT

ROOT = Path(PROJECT_ROOT).resolve()
from am_ua.agent_kernel import AetherMindUniversalAgent
from am_ua.execution.agent_loop import AgentLoop
from am_ua.execution.durable_engine import DurableExecutionEngine
from am_ua.execution.swebench_harness import SWEBenchHarness, SWEBenchInstance
from am_ua.execution.trusted_skill_hub import TrustedSkillCatalog
from am_ua.governance.seal_guard import ConstitutionSealGuard
from am_ua.runtime.always_on_gateway import AlwaysOnGatewayService, WebhookOutboundAdapter
from am_ua.ui.tui import OmniTUI


@pytest.fixture()
def sandbox_dir():
    guard = ConstitutionSealGuard()
    base = guard.root / "sandbox" / f"v150_{uuid.uuid4().hex[:12]}"
    base.mkdir(parents=True, exist_ok=True)
    try:
        yield base, guard
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_auto_skill_turn0_injection_and_confirm_mutation_gate(sandbox_dir):
    ws, guard = sandbox_dir
    cat = TrustedSkillCatalog(ws / "cat.db")
    res_sync = cat.sync_sources(sources=[], include_portable_bundle=True)
    assert res_sync["ok"] and res_sync["admitted_total"] > 0

    hint_txt, slugs = AgentLoop._build_turn0_skill_hints(
        cat,
        "Debug pytest failure using test-driven development",
        max_chars=1500,
    )
    assert "[AUTO-SKILL HINTS" in hint_txt and len(slugs) >= 1

    # Interactive confirm_mutation_fn blocks write when operator declines, allows when approved
    class _SingleWriteLLM:
        def __init__(self) -> None:
            self.calls = 0
            self.total_prompt_tokens = 0
            self.total_completion_tokens = 0

        def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> Any:
            self.calls += 1
            self.total_prompt_tokens += 10
            self.total_completion_tokens += 10

            class R:
                provider = "mock"
                model = "mock-1"
                prompt_tokens = 10
                completion_tokens = 10
                total_tokens = 20

            r = R()
            if self.calls == 1:
                assert any("AUTO-SKILL HINTS" in str(m.get("content", "")) for m in messages)
                r.text = json.dumps({"thought": "write", "tool": "write_file", "args": {"file": "a.py", "content": "X = 1\n"}})
            else:
                r.text = json.dumps({"thought": "done", "tool": "finish", "args": {"summary": "handled", "confidence": 0.9}})
            return r

    events: List[Dict[str, Any]] = []
    loop = AgentLoop(
        engine=DurableExecutionEngine(ws / "d.db"),
        seal_guard=guard,
        llm=_SingleWriteLLM(),  # type: ignore[arg-type]
        on_event=events.append,
        skill_catalog_store=cat,
        confirm_mutation_fn=lambda tool, args: False,
    )
    out = loop.run("Debug pytest failure using test-driven development", workspace=ws, max_turns=4, use_judge=False)
    assert out.status == "COMPLETED_UNVERIFIED"
    assert not (ws / "a.py").exists()
    assert any(e.get("name") == "AUTO_SKILL_INJECTED" for e in events)


def test_always_on_gateway_schedule_to_outbox_and_ssrf_guard(sandbox_dir):
    ws, _ = sandbox_dir
    gw = AlwaysOnGatewayService(
        db_dir=ws / "gw",
        executor_fn=lambda task: {"ok": True, "status": "VERIFIED", "summary": f"done:{task['objective']}", "cost_usd": 0.0},
    )
    gw.schedule_store.create_schedule(
        name="health-watch",
        objective="check_workspace",
        workspace=str(ws),
        expression="every 1 hour",
        start_immediately=True,
        now_ts=time.time() - 5,
    )
    rep = gw.serve_forever(poll_interval_s=0.05, max_cycles=1)
    assert rep["ok"] and rep["tasks_executed"] == 1
    outbox = gw.adapters["outbox"]
    assert len(outbox.messages) == 1 and "done:check_workspace" in outbox.messages[0]["text"]
    assert len(gw.schedule_store.list_receipts(limit=5)) == 1

    # Webhook adapter must reject SSRF / loopback URLs unless explicitly allow_local_test=True
    hook = WebhookOutboundAdapter("http://127.0.0.1:9999/hook")
    blk = hook.send(recipient="ops", text="hi")
    assert blk["ok"] is False and "Blocked" in blk["error"]


def test_tui_live_diff_confirmation_and_question_handler(sandbox_dir):
    ws, _ = sandbox_dir
    tui = OmniTUI(ws, auto_approve=False)
    confirm_fn = tui.make_confirm_mutation(input_fn=lambda _: "y")
    assert confirm_fn("write_file", {"path": "x.py", "content": "X=1"}) is True
    deny_fn = tui.make_confirm_mutation(input_fn=lambda _: "n")
    assert deny_fn("write_file", {"path": "x.py", "content": "X=1"}) is False

    q_fn = tui.make_question_handler(input_fn=lambda _: "2")
    ans = q_fn({"question": "Choose backend", "options": ["Fast", "Safe"]})
    assert ans["selected"] == "Safe"

    tui.stream_event({"turn": 1, "tool": "read_file", "thought": "inspect"})
    assert len(tui.streamed_events) == 1


def test_swebench_failure_taxonomy_and_repo_root_hygiene(sandbox_dir):
    ws, _ = sandbox_dir
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    ver_parts = tuple(int(x) for x in str(pyproject["project"]["version"]).split(".")[:2])
    assert ver_parts >= (15, 0)

    # Passing ROOT directly as data_dir must still store runtime DBs under ROOT/data, not ROOT
    agent = AetherMindUniversalAgent(ROOT)
    assert agent.data_dir == (ROOT / "data").resolve()

    inst = SWEBenchInstance(instance_id="repo__x-1", repo="repo/x", base_commit="HEAD", problem_statement="fix bug")
    h = SWEBenchHarness(model_name="omni-v15")
    rep = h.run_dataset([inst], workspace_root=ws, solver_fn=lambda _w, _i: {"status": "BUDGET_EXHAUSTED"})
    assert rep["failure_taxonomy"]["NO_PATCH"] == 1 or rep["failure_taxonomy"]["BUDGET_EXHAUSTED"] == 1
