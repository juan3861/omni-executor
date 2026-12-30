"""v17.1.0 Turn-0 Git Compact Preload, Pre-Finish Edge-Case Discipline & Deep Coverage Suite."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List

import pytest

import am_ua
from am_ua.cognition.agui_protocol import (
    AGUIEvent,
    AGUIEventBus,
    AGUIEventType,
    CallbackSink,
    JsonlFileSink,
    LoopbackSSEServer,
    StderrPrettySink,
    redact_sensitive_payload,
    sanitize_finite_numbers,
)
from am_ua.cognition.llm_client import LLMResponse, ToolCall
from am_ua.cognition.reasoning_bank import ReasoningBank
from am_ua.contracts.contracts import CognitiveEnvelope, EpistemicTag, TrustLevel
from am_ua.evolution.constitutional_evolver import AutoHarnessSynthesizer, ConstitutionalEvolver
from am_ua.execution.agent_loop import AgentLoop
from am_ua.execution.durable_engine import (
    DurableExecutionEngine,
    EffectClass,
    FairDispatchScheduler,
    LastMileSecurityError,
    OutcomeUnknownError,
    ReconcileObservation,
    StaleLeaseFenceError,
    StepStatus,
    ToolContract,
)
from am_ua.execution.eval_task_packs import load_external_dataset_tasks, materialise_task_workspace
from am_ua.execution.workspace_shell import (
    PersistentShellSession,
    eval_code_sandbox,
    fetch_web_url,
    run_post_edit_diagnostics,
    run_shell_command,
    translate_windows_heredoc,
    validate_ssrf_url,
)
from am_ua.execution.workspace_tools import WorkspaceTools
from am_ua.governance.homeostasis import HomeostasisGovernor
from am_ua.governance.seal_guard import ConstitutionSealGuard, ConstitutionalViolationError
from am_ua.runtime.scheduler_receipts import RecurringScheduleStore
from am_ua.security.blind_vault import BlindSecretVault
from am_ua.ui.mission_control_web import MissionControlServer

ROOT = Path(__file__).resolve().parents[1]


def test_v171_turn0_compact_git_preload_and_file_state_ledger(tmp_path: Path) -> None:
    """Verify Turn-0 preloads clean git-tracked repos, avoids false `(bin)`, skips secrets/lockfiles, and seeds FileStateLedger."""
    pack = load_external_dataset_tasks(ROOT / "benchmarks" / "hard_multifile_pack_v170.jsonl")
    ws_dir = tmp_path / "hard01_git_ws"
    materialise_task_workspace(pack[0], ws_dir)
    # Add sensitive & binary & lockfile entries that MUST NOT be inlined
    (ws_dir / ".env").write_text("API_TOKEN=do-not-inline\n", encoding="utf-8")
    (ws_dir / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (ws_dir / "blob.dat").write_bytes(b"\x00\x01\x02binary")

    ws = WorkspaceTools(ws_dir, ConstitutionSealGuard(ROOT), strict_read_before_edit=True)
    snap = ws.snapshot()
    inv = AgentLoop._build_turn0_inventory(ws, snap)

    assert "COMPACT WORKSPACE SOURCE SNAPSHOT" in inv
    assert "di/container.py (" in inv and "di/container.py (bin)" not in inv
    assert "=== di/container.py ===" in inv
    assert "=== di/registry.py ===" in inv
    assert "do-not-inline" not in inv
    assert "=== uv.lock ===" not in inv
    assert "=== blob.dat ===" not in inv
    # FileStateLedger must allow immediate Turn-1 edit on preloaded file without redundant read_file
    target = ws_dir / "di" / "container.py"
    assert ws._file_ledger.check_before_edit(target) is None
    # External modification must still trigger stale_file_conflict
    target.write_text(target.read_text(encoding="utf-8") + "\n# external drift\n", encoding="utf-8")
    drift = ws._file_ledger.check_before_edit(target)
    assert drift is not None and drift["error"] == "stale_file_conflict"

    # Large repo threshold bypass: never inline when file count > max_preload_files
    big_dir = tmp_path / "big_ws"
    big_dir.mkdir()
    for i in range(25):
        (big_dir / f"f{i}.py").write_text(f"X = {i}\n", encoding="utf-8")
    ws_big = WorkspaceTools(big_dir, ConstitutionSealGuard(ROOT))
    inv_big = AgentLoop._build_turn0_inventory(ws_big, ws_big.snapshot())
    assert "COMPACT WORKSPACE SOURCE SNAPSHOT" not in inv_big


def test_v171_agent_loop_baseline_only_edge_case_self_test_nudge(tmp_path: Path) -> None:
    """When baseline suite passes after edit with zero prior failures or ad-hoc probes, nudge ONE python -c check."""
    ws = tmp_path / "selftest_ws"
    ws.mkdir()
    (ws / "mod.py").write_text("def compute(x: int) -> int:\n    return x\n", encoding="utf-8")
    (ws / "test_mod.py").write_text("from mod import compute\ndef test_basic():\n    assert compute(1) >= 1\n", encoding="utf-8")

    class _SelfTestScriptLLM:
        def __init__(self) -> None:
            self.calls = 0
            self.total_prompt_tokens = 0
            self.total_completion_tokens = 0
            self.saw_turn0_snapshot = False
            self.saw_self_test_nudge = False
            self.saw_stop_reverify = False

        def available(self) -> List[str]:
            return ["mock_v171"]

        def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> LLMResponse:
            self.calls += 1
            joined = "\n".join(str(m.get("content") or "") for m in messages)
            if "COMPACT WORKSPACE SOURCE SNAPSHOT" in joined:
                self.saw_turn0_snapshot = True
            if "REQUIREMENT_SELF_TEST_RECOMMENDED" in joined:
                self.saw_self_test_nudge = True
            if "STOP_REVERIFYING_CALL_FINISH_NOW" in joined:
                self.saw_stop_reverify = True

            py = sys.executable
            if self.calls == 1:
                tcs = [ToolCall(id="e1", name="replace_in_file", arguments={"file": "mod.py", "old": "return x", "new": "return x * 2"})]
            elif self.calls == 2:
                # Baseline regression test passes without ever failing before
                tcs = [ToolCall(id="r1", name="run", arguments={"command": f'"{py}" -m pytest test_mod.py -q'})]
            elif self.calls == 3:
                # Agent runs one concise python -c adversarial edge-case check
                tcs = [ToolCall(id="r2", name="run", arguments={"command": f'"{py}" -c "import mod; assert mod.compute(5) == 10"'})]
            else:
                tcs = [ToolCall(id="f1", name="finish", arguments={"summary": "Doubled compute and verified edge cases", "confidence": 0.99})]
            return LLMResponse(
                text="",
                provider="mock_v171",
                model="mock-v171",
                prompt_tokens=25,
                completion_tokens=18,
                latency_ms=1.0,
                tool_calls=tcs,
            )

    llm = _SelfTestScriptLLM()
    loop = AgentLoop(
        engine=DurableExecutionEngine(tmp_path / "dur.db"),
        seal_guard=ConstitutionSealGuard(ROOT),
        llm=llm,  # type: ignore[arg-type]
        reasoning_bank=ReasoningBank(tmp_path / "rb"),
    )
    res = loop.run(
        "Update mod.compute(x) to return x * 2.",
        ws,
        verify_cmd=f'"{sys.executable}" -m pytest test_mod.py -q',
        mission_id="v171-selftest-01",
        max_turns=10,
        use_judge=False,
        use_native_tools=True,
        enable_zero_token_offload=False,
    )
    assert res.status == "VERIFIED"
    assert llm.saw_turn0_snapshot is True
    assert llm.saw_self_test_nudge is True
    assert llm.saw_stop_reverify is True


def test_v171_constitutional_evolver_and_autoharness_full_lifecycle(tmp_path: Path) -> None:
    guard = ConstitutionSealGuard(ROOT)
    evo = ConstitutionalEvolver(tmp_path / "evo.db", seal_guard=guard)
    assert evo.select_parent_ucb1() is None

    safe_target = str(tmp_path / "candidate_module.py")
    # Constitutional wall must block attempts against sealed constitution/
    with pytest.raises(ConstitutionalViolationError):
        evo.seed_baseline("bad", str(ROOT / "constitution" / "IMMUTABLE_CONSTITUTION.json"), "x=1", holdout_score=1.0, latency_ms=10.0)

    evo.seed_baseline("base-1", safe_target, "def f(x): return x\n", holdout_score=0.70, latency_ms=100.0, complexity_bin="compact", speed_bin="fast")
    parent = evo.select_parent_ucb1()
    assert parent is not None and parent["candidate_id"] == "base-1"

    # Regression failure rejected
    r_reg = evo.evaluate_and_commit_mutation(
        candidate_id="c-reg", parent_id="base-1", target_rel_path=safe_target, artifact_code="def f(x): return x+1",
        evaluator_fn=lambda _c: {"regression_pass_rate": 0.5, "holdout_score": 0.99, "latency_ms": 10.0},
        baseline_score=0.70, baseline_latency_ms=100.0,
    )
    assert r_reg.admitted is False and "regression" in r_reg.rejection_reason

    # Below baseline rejected
    r_low = evo.evaluate_and_commit_mutation(
        candidate_id="c-low", parent_id="base-1", target_rel_path=safe_target, artifact_code="def f(x): return x",
        evaluator_fn=lambda _c: {"regression_pass_rate": 1.0, "holdout_score": 0.65, "latency_ms": 10.0},
        baseline_score=0.70, baseline_latency_ms=100.0,
    )
    assert r_low.admitted is False and "below_baseline" in r_low.rejection_reason

    # Equal score & slower rejected (no Pareto gain)
    r_nop = evo.evaluate_and_commit_mutation(
        candidate_id="c-nop", parent_id="base-1", target_rel_path=safe_target, artifact_code="def f(x): return x",
        evaluator_fn=lambda _c: {"regression_pass_rate": 1.0, "holdout_score": 0.70, "latency_ms": 100.0},
        baseline_score=0.70, baseline_latency_ms=100.0,
    )
    assert r_nop.admitted is False and "pareto" in r_nop.rejection_reason

    # Strictly better candidate replaces compact:fast niche incumbent
    r_win = evo.evaluate_and_commit_mutation(
        candidate_id="c-win", parent_id="base-1", target_rel_path=safe_target, artifact_code="def f(x): return x*2",
        evaluator_fn=lambda _c: {"regression_pass_rate": 1.0, "holdout_score": 0.92, "latency_ms": 40.0},
        baseline_score=0.70, baseline_latency_ms=100.0,
    )
    assert r_win.admitted is True

    # Dominated by niche incumbent rejected
    r_dom = evo.evaluate_and_commit_mutation(
        candidate_id="c-dom", parent_id="c-win", target_rel_path=safe_target, artifact_code="def f(x): return x*2",
        evaluator_fn=lambda _c: {"regression_pass_rate": 1.0, "holdout_score": 0.85, "latency_ms": 50.0},
        baseline_score=0.70, baseline_latency_ms=100.0,
    )
    assert r_dom.admitted is False and "niche_incumbent" in r_dom.rejection_reason

    # New niche (elaborate:thorough) admitted cleanly
    r_new_niche = evo.evaluate_and_commit_mutation(
        candidate_id="c-thorough", parent_id="c-win", target_rel_path=safe_target, artifact_code="x = 1\n" * 150,
        evaluator_fn=lambda _c: {"regression_pass_rate": 1.0, "holdout_score": 0.95, "latency_ms": 150.0},
        baseline_score=0.70, baseline_latency_ms=100.0,
    )
    assert r_new_niche.admitted is True and r_new_niche.complexity_bin == "elaborate" and r_new_niche.speed_bin == "thorough"

    # AutoHarnessSynthesizer: pure valid harness + forbidden AST/call + missing fn + failing vector
    synth = AutoHarnessSynthesizer()
    ok_src = "def validate_action(action):\n    if action.get('cmd') == 'rm':\n        return False, 'blocked'\n    return True, 'ok'\n"
    res_ok = synth.compile_and_verify_harness(ok_src, [({"cmd": "ls"}, True), ({"cmd": "rm"}, False)])
    assert res_ok["ok"] is True and res_ok["pass_rate"] == 1.0 and callable(res_ok["fn"])
    res_fail = synth.compile_and_verify_harness(ok_src, [({"cmd": "rm"}, True)])
    assert res_fail["ok"] is False and len(res_fail["failures"]) == 1
    with pytest.raises(ValueError, match="forbids import"):
        synth.compile_and_verify_harness("import os\ndef validate_action(a): return True, ''", [])
    with pytest.raises(ValueError, match="forbids call"):
        synth.compile_and_verify_harness("def validate_action(a): return eval('True'), ''", [])
    with pytest.raises(ValueError, match="callable"):
        synth.compile_and_verify_harness("X = 1\n", [])


def test_v171_agui_protocol_and_mission_control_http_api(tmp_path: Path) -> None:
    # 1. AG-UI finite number sanitizer, redactor, event validation, sinks & LoopbackSSEServer
    assert sanitize_finite_numbers({"a": [1, 2.5, True]}) == {"a": [1, 2.5, True]}
    with pytest.raises(ValueError, match="Non-finite"):
        sanitize_finite_numbers({"x": float("nan")})
    red = redact_sensitive_payload({"api_token": "abc", "nested": [{"password": "p", "ok": 1}]})
    assert red["api_token"] == "[REDACTED_SECRET]" and red["nested"][0]["password"] == "[REDACTED_SECRET]"
    with pytest.raises(ValueError):
        AGUIEvent(type=AGUIEventType.CUSTOM, thread_id="t", run_id="r", seq=0, timestamp_ms=1, payload={})
    with pytest.raises(PermissionError):
        LoopbackSSEServer(port=0, host="0.0.0.0")

    jsonl_p = tmp_path / "agui.jsonl"
    seen_cb: List[Dict[str, Any]] = []
    sse_srv = LoopbackSSEServer(port=0)
    bus = AGUIEventBus("t1", "r1", sinks=[JsonlFileSink(jsonl_p), StderrPrettySink(), CallbackSink(seen_cb.append), sse_srv])
    try:
        bus.emit(AGUIEventType.RUN_STARTED, role="engineer", workflow="react")
        bus.emit(AGUIEventType.STEP_STARTED, turn=1, stepName="S1")
        bus.emit(AGUIEventType.TOOL_CALL_START, toolName="read_file", args_preview="a.py")
        bus.emit(AGUIEventType.TOOL_CALL_RESULT, ok=True, result="ok")
        bus.emit(AGUIEventType.STATE_DELTA, deltas=[{"path": "/a.py"}])
        bus.emit(AGUIEventType.CUSTOM, name="PING", secret_key="hide")
        bus.emit(AGUIEventType.RUN_FINISHED, status="VERIFIED", brier_score=0.01)
        bus.emit(AGUIEventType.RUN_ERROR, stop_reason="err", error="x")
        assert len(seen_cb) == 8 and seen_cb[5]["payload"]["secret_key"] == "[REDACTED_SECRET]"
        assert len(jsonl_p.read_text(encoding="utf-8").splitlines()) == 8
        # Verify 404 path on LoopbackSSEServer
        sse_port = sse_srv.httpd.server_address[1]
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{sse_port}/nope", timeout=3)
        assert exc_info.value.code == 404
    finally:
        bus.close()

    # 2. MissionControlServer full REST endpoints (GET & POST across health/state/budget/wheel/approvals/vault/schedules/receipts/memory/404)
    with pytest.raises(PermissionError):
        MissionControlServer(host="0.0.0.0", port=0)

    vault = BlindSecretVault(tmp_path / "vault.json")
    sched_store = RecurringScheduleStore(tmp_path / "sched.db")
    mc_bus = AGUIEventBus("t2", "r2")
    srv = MissionControlServer(
        port=0,
        governor=HomeostasisGovernor(),
        event_bus=mc_bus,
        vault=vault,
        schedule_store=sched_store,
    )
    port = srv.start()
    base = f"http://127.0.0.1:{port}"

    def _req(path: str, data: Dict[str, Any] | None = None) -> tuple[int, Any]:
        body = json.dumps(data).encode("utf-8") if data is not None else None
        req = urllib.request.Request(base + path, data=body, headers={"Content-Type": "application/json"} if body else {})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw.startswith("{") else raw)
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    try:
        srv.record_deterministic_savings(500)
        srv.enqueue_approval_card({"card_id": "card-1", "summary": "Send email"})
        srv.record_receipt({"id": "rcpt-1"})
        mc_bus.emit(AGUIEventType.CUSTOM, name="HEARTBEAT")

        assert _req("/")[0] == 200
        assert _req("/api/health")[1]["ok"] is True
        assert _req("/api/state")[1]["deterministic_tokens_saved"] == 500
        assert _req("/api/approvals")[1]["pending"][0]["card_id"] == "card-1"
        assert _req("/api/vault")[1]["ok"] is True
        assert _req("/api/schedules")[1]["ok"] is True
        assert _req("/api/receipts")[1]["ok"] is True
        assert _req("/api/memory")[1]["ok"] is True
        assert _req("/api/missing")[0] == 404

        assert _req("/api/budget", {"mode": "fixed", "max_cost_usd": 2.5})[1]["ok"] is True
        assert _req("/api/budget", {"mode": "invalid_mode"})[0] == 400
        assert _req("/api/wheel", {"action": "resume", "note": "ok"})[1]["wheel_status"] == "resume"
        assert _req("/api/approvals", {"card_id": "card-1", "decision": "approve"})[1]["matched"] is True
        assert _req("/api/vault", {"action": "add", "alias": "gh", "secret": "demo-val", "allowed_domains": ["github.com"]})[1]["ok"] is True
        assert _req("/api/vault", {"action": "revoke", "alias": "gh"})[1]["ok"] is True
        sch_res = _req("/api/schedules", {"action": "create", "name": "s1", "objective": "ping", "workspace": str(tmp_path), "expression": "every hour"})[1]
        assert sch_res["ok"] is True
        sid = sch_res["schedule"]["schedule_id"]
        assert _req("/api/schedules", {"action": "pause", "schedule_id": sid})[1]["status"] == "paused"
        assert _req("/api/schedules", {"action": "resume", "schedule_id": sid})[1]["status"] == "active"
        assert _req("/api/memory", {"action": "delete", "id": "x"})[0] == 400
        assert _req("/api/unknown", {})[0] == 404
    finally:
        srv.close()
        mc_bus.close()


def test_v171_durable_engine_reconciliation_and_workspace_shell(tmp_path: Path) -> None:
    # 1. FairDispatchScheduler + DurableExecutionEngine (OUTCOME_UNKNOWN, reconcile absent vs occurred, stale lease, taint, fork)
    fds = FairDispatchScheduler(aging_interval=2, max_priority=10)
    fds.observe(["low"])
    fds.advance(6)
    sel = fds.select([{"task_id": "low", "priority": 1}, {"task_id": "high", "priority": 3}])
    assert sel["selected"] == ["low"]  # aging prevented starvation

    eng = DurableExecutionEngine(tmp_path / "dur171.db")
    call_log: List[str] = []

    def _timeout_once(args: Dict[str, Any]) -> Dict[str, Any]:
        call_log.append(args["id"])
        if len(call_log) == 1:
            raise TimeoutError("simulated timeout")
        return {"applied": args["id"]}

    eng.register_tool(
        ToolContract(
            name="mut_tool",
            effect_class=EffectClass.COMPENSATABLE_MUTATION,
            required_args={"id"},
            execute_fn=_timeout_once,
            reconcile_fn=lambda a: ReconcileObservation(effect_occurred=False, evidence="not_on_disk"),
        )
    )
    eng.register_tool(
        ToolContract(
            name="mut_occurred",
            effect_class=EffectClass.IDEMPOTENT_WRITE,
            required_args={"id"},
            execute_fn=lambda _a: (_ for _ in ()).throw(ConnectionError("drop")),
            reconcile_fn=lambda a: ReconcileObservation(effect_occurred=True, observed_output={"done": a["id"]}, evidence="found"),
        )
    )
    eng.register_tool(
        ToolContract(
            name="read_fail",
            effect_class=EffectClass.PURE_READ,
            execute_fn=lambda _a: (_ for _ in ()).throw(TimeoutError("read timeout")),
        )
    )

    ep1 = eng.fencer.acquire_lease("run-1", "w1")
    with pytest.raises(OutcomeUnknownError):
        eng.execute_step(run_id="run-1", step_id="s1", step_index=1, tool_name="mut_tool", args={"id": "a"}, state={}, lease_epoch=ep1)
    # Blind retry blocked by R08
    with pytest.raises(OutcomeUnknownError):
        eng.execute_step(run_id="run-1", step_id="s1", step_index=1, tool_name="mut_tool", args={"id": "a"}, state={}, lease_epoch=ep1)
    # Reconcile absent -> safe to retry -> succeeds
    rec1 = eng.reconcile_step("run-1", "s1", lease_epoch=ep1)
    assert rec1["status"] == StepStatus.RECONCILED_SAFE_TO_RETRY.value
    ok_cp = eng.execute_step(run_id="run-1", step_id="s1", step_index=1, tool_name="mut_tool", args={"id": "a"}, state={}, lease_epoch=ep1)
    assert ok_cp["status"] == StepStatus.COMPLETED.value

    # Reconcile occurred -> immediately COMPLETED without re-executing
    with pytest.raises(OutcomeUnknownError):
        eng.execute_step(run_id="run-1", step_id="s2", step_index=2, tool_name="mut_occurred", args={"id": "b"}, state={}, lease_epoch=ep1)
    rec2 = eng.reconcile_step("run-1", "s2", lease_epoch=ep1)
    assert rec2["status"] == StepStatus.COMPLETED.value and rec2["output"] == {"done": "b"}

    # PURE_READ timeout marks FAILED (not OUTCOME_UNKNOWN)
    with pytest.raises(TimeoutError):
        eng.execute_step(run_id="run-1", step_id="s3", step_index=3, tool_name="read_fail", args={}, state={}, lease_epoch=ep1)
    assert eng.get_step_checkpoint("run-1", "s3")["status"] == StepStatus.FAILED.value

    # Untrusted envelope blocked by LastMileSecurityGate
    bad_env = CognitiveEnvelope(source="web", target="eng", task_id="t", payload={}, confidence=0.5, epistemic_tag=EpistemicTag.INFERIDO, trust_level=TrustLevel.UNTRUSTED_DATA)
    with pytest.raises(LastMileSecurityError):
        eng.execute_step(run_id="run-1", step_id="s4", step_index=4, tool_name="mut_tool", args={"id": "c"}, state={}, lease_epoch=ep1, envelope=bad_env)

    # Stale lease blocked
    ep2 = eng.fencer.acquire_lease("run-1", "w2")
    assert ep2 > ep1
    with pytest.raises(StaleLeaseFenceError):
        eng.execute_step(run_id="run-1", step_id="s5", step_index=5, tool_name="mut_tool", args={"id": "d"}, state={}, lease_epoch=ep1)

    forked = eng.fork_run_from_step("run-1", up_to_step_index=2, new_run_id="run-1-fork")
    assert forked["ok"] is True and forked["copied_steps"] == ["s1", "s2"]
    assert eng.create_replay_engine() is not None

    # 2. workspace_shell (post-edit diagnostics, heredoc translator, SSRF, file:// web fetch, code sandbox, shell runner)
    py_ok = tmp_path / "good.py"
    py_ok.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    assert run_post_edit_diagnostics(py_ok, workspace=tmp_path)["ok"] is True
    py_bad = tmp_path / "bad.py"
    py_bad.write_text("def broken(:\n", encoding="utf-8")
    assert run_post_edit_diagnostics(py_bad, workspace=tmp_path)["ok"] is False
    js_ok = tmp_path / "ok.json"
    js_ok.write_text('{"a": 1}', encoding="utf-8")
    assert run_post_edit_diagnostics(js_ok)["ok"] is True
    js_bad = tmp_path / "bad.json"
    js_bad.write_text("{bad", encoding="utf-8")
    assert run_post_edit_diagnostics(js_bad)["ok"] is False

    tr_cat = translate_windows_heredoc("cat > out.txt << 'EOF'\nhello\nEOF")
    assert "Set-Content" in tr_cat
    tr_py = translate_windows_heredoc("python3 - << 'EOF'\nprint(1)\nEOF")
    assert "| python -" in tr_py

    assert validate_ssrf_url("http://127.0.0.1/x") is not None
    assert validate_ssrf_url("http://100.64.0.1/x") is not None
    assert validate_ssrf_url("http://169.254.169.254/latest") is not None
    assert validate_ssrf_url("ftp://example.com") is not None
    assert validate_ssrf_url("file:///tmp/a.html") is None

    html_f = tmp_path / "doc.html"
    html_f.write_text("<html><script>x=1</script><h1>Title</h1><p>Body &amp; text</p></html>", encoding="utf-8")
    fetched = fetch_web_url({"url": html_f.as_uri()})
    assert fetched["ok"] is True and "# Title" in fetched["content"] and "Body & text" in fetched["content"]
    assert fetch_web_url({"url": "http://127.0.0.1/"})["ok"] is False

    assert eval_code_sandbox({"code": "x = sum(range(10))\nmath.sqrt(x + 4)"})["result"] == 7.0
    assert eval_code_sandbox({"code": ""})["ok"] is False
    assert eval_code_sandbox({"code": "import os"})["ok"] is False
    assert eval_code_sandbox({"code": "open('x')"})["ok"] is False
    assert eval_code_sandbox({"code": "list(range(9999))"})["ok"] is False

    sess = PersistentShellSession(tmp_path)
    try:
        r_sh = run_shell_command(tmp_path, {"command": "echo hi_v171"}, shell_session=sess)
        assert r_sh["exit_code"] == 0 and "hi_v171" in r_sh["output"]
        r_one = run_shell_command(tmp_path, {"command": "echo one_shot", "persistent": False})
        assert r_one["exit_code"] == 0 and "one_shot" in r_one["output"]
        lines_seen: List[str] = []
        r_str = run_shell_command(tmp_path, {"command": "echo streamed_line", "persistent": False}, on_output_line=lines_seen.append)
        assert r_str["exit_code"] == 0 and any("streamed_line" in ln for ln in lines_seen)
        with pytest.raises(ConstitutionalViolationError):
            run_shell_command(tmp_path, {"command": "rm -rf /"})
    finally:
        sess.close()

    ver_parts = tuple(int(x) for x in am_ua.__version__.split(".")[:2])
    assert ver_parts >= (17, 1), am_ua.__version__
