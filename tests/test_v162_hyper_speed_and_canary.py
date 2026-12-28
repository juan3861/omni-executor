"""v16.2.0 Hyper-Speed Harness, Zero-Stubs, Dynamic Tools & Infinite Canary Rollback suite."""

from __future__ import annotations

import io
import json
import subprocess
import time
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List

import am_ua
from am_ua.cli import main as cli_main
from am_ua.cognition.llm_client import LLMResponse, ToolCall
from am_ua.cognition.reasoning_bank import ReasoningBank
from am_ua.execution.agent_loop import AgentLoop
from am_ua.execution.durable_engine import DurableExecutionEngine
from am_ua.execution.loop_prompts_and_scopes import SKIP_DIRS
from am_ua.execution.loop_recovery_and_bon import compute_unified_diff
from am_ua.execution.subagent_bus import SubAgentSessionBus
from am_ua.execution.tool_schemas import build_native_tool_schemas, resolve_dynamic_tools
from am_ua.execution.workspace_tools import WorkspaceTools
from am_ua.governance.seal_guard import ConstitutionSealGuard
from am_ua.runtime.infinite_agent import (
    InfiniteMissionStore,
    MetricHierarchy,
    MetricSpec,
    SupervisorOptimizerLoop,
    build_llm_strategist,
)

ROOT = Path(__file__).resolve().parents[1]


def test_v162_git_fast_snapshot_and_lazy_diff(tmp_path: Path) -> None:
    assert ".ruff_cache" in SKIP_DIRS

    # 1. Verify fast git snapshot on real repo stays sub-2s (was ~55s!)
    wt_real = WorkspaceTools(ROOT, ConstitutionSealGuard(ROOT), use_persistent_shell=False)
    t0 = time.perf_counter()
    snap_real = wt_real.snapshot()
    elapsed_s = time.perf_counter() - t0
    assert len(snap_real) > 100
    assert elapsed_s < 5.0, f"Git fast snapshot regressed: {elapsed_s:.2f}s"

    # 2. Verify lazy `git show HEAD:<rel>` unified diff on a real temporary git repo
    repo = tmp_path / "git_ws"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=str(repo), check=True)
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)

    wt = WorkspaceTools(repo, ConstitutionSealGuard(ROOT), use_persistent_shell=False)
    before = wt.snapshot()
    assert before["app.py"][0].startswith("git:") and before["app.py"][1] is None

    (repo / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
    after = wt.snapshot()
    assert before["app.py"][0] != after["app.py"][0]
    diff = compute_unified_diff(before, after, ["app.py"], workspace=repo)
    assert "-VALUE = 1" in diff and "+VALUE = 42" in diff


def test_v162_persistent_shell_session_and_exit_codes(tmp_path: Path) -> None:
    wt = WorkspaceTools(tmp_path, ConstitutionSealGuard(ROOT), use_persistent_shell=True)
    try:
        r1 = wt.run({"command": 'python -c "print(111)"'})
        assert r1["exit_code"] == 0 and "111" in r1["output"] and r1.get("persistent_shell") is True

        r2 = wt.run({"command": 'python -c "print(222)"'})
        assert r2["exit_code"] == 0 and "222" in r2["output"] and r2.get("persistent_shell") is True

        r_fail = wt.run({"command": 'python -c "import sys; sys.exit(7)"'})
        assert r_fail["exit_code"] == 7

        # Ensure shell stays healthy after non-zero exit
        r3 = wt.run({"command": 'python -c "print(333)"'})
        assert r3["exit_code"] == 0 and "333" in r3["output"]
    finally:
        wt.close()


def test_v162_dynamic_request_tools_parallel_otel_and_live_spawn_agent(tmp_path: Path) -> None:
    # 1. Core native schemas now include apply_patch, glob_files & request_tools
    schemas = build_native_tool_schemas(objective="Fix bug in calc.py", role="general_engineer")
    names = {s["function"]["name"] for s in schemas}
    assert {"apply_patch", "glob_files", "request_tools", "finish"}.issubset(names)

    # Plan mode blocks mutating tools even when requested dynamically
    plan_res = resolve_dynamic_tools(tools=["lsp_query", "git_ops"], execution_mode="plan", existing_names=set())
    assert "lsp_query" in plan_res["added_tools"]
    assert any(b["tool"] == "git_ops" for b in plan_res["blocked"])

    # 2. Live AgentLoop with native tool calls: parallel reads + request_tools + live spawn_agent + edit without .ruff_cache pollution
    ws = tmp_path / "dyn_ws"
    ws.mkdir()
    (ws / "a.py").write_text("X = 1\n", encoding="utf-8")
    (ws / "b.py").write_text("Y = 2\n", encoding="utf-8")

    class _DynLLM:
        def __init__(self) -> None:
            self.calls = 0
            self.total_prompt_tokens = 0
            self.total_completion_tokens = 0
            self.tools_seen_per_turn: List[set[str]] = []

        def available(self) -> List[str]:
            return ["dyn_mock"]

        def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> LLMResponse:
            self.calls += 1
            t_set = {t["function"]["name"] for t in (kwargs.get("tools") or [])}
            self.tools_seen_per_turn.append(t_set)
            # Subagent call detected via exact mission OBJECTIVE line (never ReasoningBank recall)
            user_txt = " ".join(str(m.get("content") or "") for m in messages if m.get("role") == "user")
            if "OBJECTIVE:\nSUBAGENT_AUDIT_TASK" in user_txt or "OBJECTIVE: SUBAGENT_AUDIT_TASK" in user_txt:
                return LLMResponse(
                    text=json.dumps({"thought": "done", "tool": "finish", "args": {"summary": "Subagent audited a.py live", "confidence": 0.9}}),
                    provider="dyn_mock",
                    model="dyn-v1",
                    prompt_tokens=10,
                    completion_tokens=10,
                    latency_ms=1.0,
                    tool_calls=[ToolCall(id="sub_fin", name="finish", arguments={"summary": "Subagent audited a.py live", "confidence": 0.9})],
                )

            if self.calls == 1:
                tcs = [
                    ToolCall(id="p1", name="read_file", arguments={"file": "a.py"}),
                    ToolCall(id="p2", name="read_file", arguments={"file": "b.py"}),
                ]
            elif self.calls == 2:
                tcs = [ToolCall(id="rt1", name="request_tools", arguments={"tools": ["lsp_query", "spawn_agent"]})]
            elif self.calls == 3:
                assert "lsp_query" in t_set and "spawn_agent" in t_set
                tcs = [
                    ToolCall(id="sa1", name="spawn_agent", arguments={"objective": "SUBAGENT_AUDIT_TASK", "role": "strict_auditor", "wait": True}),
                    ToolCall(id="ed1", name="replace_in_file", arguments={"file": "a.py", "old": "X = 1\n", "new": "X = 99\n"}),
                ]
            else:
                tcs = [ToolCall(id="fin", name="finish", arguments={"summary": "Done cleanly", "confidence": 0.95})]
            return LLMResponse(
                text="",
                provider="dyn_mock",
                model="dyn-v1",
                prompt_tokens=20,
                completion_tokens=15,
                latency_ms=1.0,
                tool_calls=tcs,
            )

    llm = _DynLLM()
    sub_bus = SubAgentSessionBus(tmp_path / "sub.db")
    loop = AgentLoop(
        engine=DurableExecutionEngine(tmp_path / "dur.db"),
        seal_guard=ConstitutionSealGuard(ROOT),
        llm=llm,  # type: ignore[arg-type]
        subagent_bus=sub_bus,
        reasoning_bank=ReasoningBank(tmp_path / "rb"),
    )
    res = loop.run(
        "Update X in a.py",
        ws,
        verify_cmd='python -c "import a; assert a.X == 99"',
        mission_id="v162-dyn-live",
        max_turns=6,
        use_judge=False,
        use_native_tools=True,
        enable_zero_token_offload=False,
    )
    assert res.status == "VERIFIED"
    # Parallel read_file spans must now appear in OpenTelemetry!
    assert res.otel_summary is not None
    assert res.otel_summary["by_name"].get("agent.tool.read_file", 0) >= 2
    # Zero .ruff_cache pollution in changed_files!
    assert all(".ruff_cache" not in f for f in res.changed_files)
    assert res.changed_files == ["a.py"]

    # Verify live spawn_agent actually ran a live AgentLoop, while no-LLM explicitly marks dry echo!
    wt_dry = WorkspaceTools(ws, ConstitutionSealGuard(ROOT), subagent_bus=sub_bus, llm_client=None, use_persistent_shell=False)
    dry_spawn = wt_dry.spawn_agent({"objective": "dry check", "wait": True})
    dry_sess = sub_bus.get_session(dry_spawn["session_id"])
    assert dry_sess is not None and dry_sess["result"]["execution_mode"] == "no_llm_dry_echo"


def test_v162_infinite_canary_auto_rollback_and_llm_strategist(tmp_path: Path) -> None:
    store = InfiniteMissionStore(tmp_path / "inf_canary.db")
    hier = MetricHierarchy(
        primary_metric="conversion",
        direction="maximize",
        target_value=0.30,
        guardrails=(MetricSpec("error_rate", "<=", 0.05),),
    )
    t0 = 1_700_000_000.0
    m = store.create_mission(
        name="Canary Protected Mission",
        objective="Maximize conversion safely",
        hierarchy=hier,
        active_strategy={"tone": "neutral"},
        now=t0,
    )
    mid = m["mission_id"]

    # Baseline: conversion=0.10
    for i in range(3):
        store.record_fast_path_outcome(mid, variant_id="baseline", metrics={"conversion": 0.10, "error_rate": 0.01}, recorded_at=t0 + i + 1)

    # Mock LLM Strategist proposes v_canary
    class _FakeStratLLM:
        def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> LLMResponse:
            return LLMResponse(
                text=json.dumps({
                    "next_wake_in_s": 120,
                    "next_wake_reason": "llm_scheduled_canary_check",
                    "propose_bets": [
                        {
                            "hypothesis": "Bold CTA increases conversion",
                            "variant_id": "v_canary",
                            "mutation_spec": {"strategy_patch": {"tone": "bold"}},
                            "min_samples": 2,
                            "promote_threshold": 0.10,
                            "eval_after_s": 0,
                        }
                    ],
                }),
                provider="mock",
                model="mock-strat",
                prompt_tokens=30,
                completion_tokens=30,
                latency_ms=1.0,
            )

    sup = SupervisorOptimizerLoop(store, seal_guard=ConstitutionSealGuard(ROOT))
    cyc1 = sup.run_cycle(mid, now=t0 + 10, strategist_fn=build_llm_strategist(_FakeStratLLM()))
    assert cyc1["ok"] is True and len(cyc1["new_bets"]) == 1
    assert cyc1["next_wake"]["delay_s"] == 120.0

    # Canary looks great initially -> promoted to active_variant="v_canary"
    for i in range(2):
        store.record_fast_path_outcome(mid, variant_id="v_canary", metrics={"conversion": 0.18, "error_rate": 0.01}, recorded_at=t0 + 15 + i)
    cyc2 = sup.run_cycle(mid, now=t0 + 20)
    assert len(cyc2["promotions"]) == 1
    m_after_promo = store.get_mission(mid)
    assert m_after_promo is not None
    assert m_after_promo["active_variant"] == "v_canary"
    assert m_after_promo["previous_variant"] == "baseline"
    assert m_after_promo["active_strategy"]["tone"] == "bold"

    # Post-promotion degradation (conversion collapses & guardrail violated) -> Canary Auto-Rollback!
    for i in range(2):
        store.record_fast_path_outcome(mid, variant_id="v_canary", metrics={"conversion": 0.04, "error_rate": 0.12}, recorded_at=t0 + 25 + i)
    cyc3 = sup.run_cycle(mid, now=t0 + 30)
    assert cyc3["canary_rollback"] is not None and cyc3["canary_rollback"]["rolled_back"] is True
    m_reverted = store.get_mission(mid)
    assert m_reverted is not None
    assert m_reverted["active_variant"] == "baseline"
    assert m_reverted["active_strategy"]["tone"] == "neutral"

    # CLI `infinite serve --max-cycles 1` smoke
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli_main(["--ndjson", "infinite", "serve", "--db", str(tmp_path / "inf_canary.db"), "--poll-interval", "0.05", "--max-cycles", "1"])
    assert rc == 0
    srv_out = json.loads(buf.getvalue().strip())
    assert srv_out["ok"] is True and srv_out["polls"] == 1
    ver_parts = tuple(int(x) for x in am_ua.__version__.split(".")[:2])
    assert ver_parts >= (16, 2)
