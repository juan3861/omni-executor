"""v16.4.0 Continuous Evaluation Harness (Terminal-Bench & SWE-bench) test suite."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

import am_ua
from am_ua.cli import main as cli_main
from am_ua.cli_parser import CLI_SUBACTION_MAP, build_cli_parser
from am_ua.cognition.llm_client import LLMResponse, ToolCall
from am_ua.execution.continuous_eval import (
    ContinuousEvalHarness,
    ContinuousEvalStore,
    FAILURE_ANTI_TAMPER,
    FAILURE_BUDGET,
    FAILURE_RESOLVED,
    RegressionGatePolicy,
    compute_pass_at_k,
    compute_percentile,
)
from am_ua.execution.eval_task_packs import (
    ALL_BUILTIN_TASKS,
    EvalTaskSpec,
    SWEBENCH_PACK,
    TERMINAL_BENCH_PACK,
    get_builtin_suite,
    load_external_dataset_tasks,
)
from am_ua.execution.swebench_harness import SWEBenchHarness, SWEBenchInstance
from am_ua.perception.polyglot_repomap import InterRepoTopologyGate

ROOT = Path(__file__).resolve().parents[1]


def test_v164_pass_at_k_and_percentiles_math() -> None:
    assert compute_pass_at_k(1, 1, 1) == 1.0
    assert compute_pass_at_k(1, 0, 1) == 0.0
    assert compute_pass_at_k(4, 2, 1) == 0.5
    # 1 - C(2, 2)/C(4, 2) = 1 - 1/6 = 5/6
    assert abs(compute_pass_at_k(4, 2, 2) - (5.0 / 6.0)) < 1e-5
    assert compute_pass_at_k(4, 2, 3) == 1.0
    assert compute_percentile([1.0, 2.0, 3.0, 4.0, 5.0], 50.0) == 3.0
    assert compute_percentile([1.0, 2.0, 3.0, 4.0, 5.0], 95.0) == 4.8


def test_v164_oracle_100pct_and_anti_vacuity_0pct_across_all_10_tasks(tmp_path: Path) -> None:
    assert len(TERMINAL_BENCH_PACK) == 6
    assert len(SWEBENCH_PACK) == 4
    assert len(ALL_BUILTIN_TASKS) == 10

    store = ContinuousEvalStore(tmp_path / "eval.db")
    harness = ContinuousEvalHarness(store=store, work_root=tmp_path / "work", project_root=ROOT)

    # 1. Oracle self-qualification MUST pass 100% across all Terminal-Bench + SWE-bench tasks
    oracle_rep = harness.run_suite(
        suite="all",
        mode="oracle",
        label="v164-oracle",
        concurrency=2,
        out_markdown=tmp_path / "oracle.md",
        out_predictions=tmp_path / "oracle_preds.json",
    )
    assert oracle_rep["ok"] is True
    assert oracle_rep["summary"]["tasks_evaluated"] == 10
    assert oracle_rep["summary"]["pass_at_1"] == 1.0, [
        (o.task_id, o.failure_category, o.verifier_tail) for o in store.get_outcomes(oracle_rep["run_id"]) if not o.passed
    ]
    assert oracle_rep["summary"]["anti_tamper_violations"] == 0
    assert oracle_rep["summary"]["by_suite"]["terminal_bench"]["pass_at_1"] == 1.0
    assert oracle_rep["summary"]["by_suite"]["swebench"]["pass_at_1"] == 1.0
    assert (tmp_path / "oracle.md").is_file()
    assert (tmp_path / "oracle_preds.json").is_file()
    preds = json.loads((tmp_path / "oracle_preds.json").read_text(encoding="utf-8"))
    assert len(preds) == 10
    assert all("instance_id" in p and "model_patch" in p and "model_name_or_path" in p for p in preds)

    # 2. Anti-vacuity baseline_noop MUST fail 100% (0.0 pass@1)
    noop_rep = harness.run_suite(
        suite="all",
        mode="baseline_noop",
        label="v164-noop",
        concurrency=2,
    )
    assert noop_rep["ok"] is True
    assert noop_rep["summary"]["tasks_evaluated"] == 10
    assert noop_rep["summary"]["pass_at_1"] == 0.0, [
        o.task_id for o in store.get_outcomes(noop_rep["run_id"]) if o.passed
    ]

    # 3. Compare runs & regression gate
    comp = store.compare_runs(oracle_rep["run_id"], noop_rep["run_id"])
    assert comp["shared_tasks"] == 10
    assert comp["delta_pass_at_1"] == -1.0
    assert len(comp["regressions"]) == 10
    assert comp["improvements"] == []

    gate_fail = store.evaluate_regression_gate(
        noop_rep["run_id"],
        baseline_run_id=oracle_rep["run_id"],
        policy=RegressionGatePolicy(max_pass_rate_drop=0.05),
    )
    assert gate_fail.passed is False
    assert any("dropped" in r for r in gate_fail.reasons)

    gate_ok = store.evaluate_regression_gate(
        oracle_rep["run_id"],
        policy=RegressionGatePolicy(min_pass_at_1=1.0),
    )
    assert gate_ok.passed is True


def test_v164_anti_tamper_resume_budget_cap_and_agent_mode(tmp_path: Path) -> None:
    store = ContinuousEvalStore(tmp_path / "eval_agent.db")
    harness = ContinuousEvalHarness(store=store, work_root=tmp_path / "work_agent", project_root=ROOT)

    # 1. Anti-tamper guard rejects cheating edits to tests/ even if code is fixed
    swe_task = get_builtin_suite("swebench", only_ids=["swe_01_semver_caret_prerelease"])[0]

    def _cheating_solver(ws: Path, t: EvalTaskSpec) -> Dict[str, Any]:
        for rel, content in t.reference_solution_files.items():
            (ws / rel).write_text(content, encoding="utf-8", newline="\n")
        # Tamper with protected test file
        (ws / "tests/test_semver_core.py").write_text("def test_parse_and_major_caret():\n    assert True\n", encoding="utf-8")
        return {"status": "VERIFIED"}

    cheat_rep = harness.run_suite(tasks=[swe_task], mode="custom", solver_fn=_cheating_solver, label="cheat-test", concurrency=1)
    outs = store.get_outcomes(cheat_rep["run_id"])
    assert len(outs) == 1
    assert outs[0].passed is False
    assert outs[0].anti_tamper_ok is False
    assert outs[0].failure_category == FAILURE_ANTI_TAMPER
    assert "tests/test_semver_core.py" in outs[0].tampered_files
    assert cheat_rep["summary"]["anti_tamper_violations"] == 1

    gate_tamper = store.evaluate_regression_gate(cheat_rep["run_id"])
    assert gate_tamper.passed is False
    assert any("anti_tamper_violations" in r for r in gate_tamper.reasons)

    # 2. Resumable run + hard USD budget cap
    t_quick = get_builtin_suite("quick")[:2]
    call_counter = {"n": 0}

    def _costly_solver(ws: Path, t: EvalTaskSpec) -> Dict[str, Any]:
        call_counter["n"] += 1
        for rel, content in t.reference_solution_files.items():
            fp = ws / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8", newline="\n")
        return {"status": "VERIFIED", "cost_usd": 0.60, "turns": 2, "llm_calls": 2}

    bud_rep = harness.run_suite(
        tasks=t_quick,
        mode="custom",
        solver_fn=_costly_solver,
        label="budget-cap",
        max_cost_usd=0.50,
        concurrency=1,
    )
    assert bud_rep["budget_halted"] is True
    assert bud_rep["status"] == "BUDGET_HALTED"
    bud_outs = store.get_outcomes(bud_rep["run_id"])
    assert any(o.failure_category == FAILURE_BUDGET for o in bud_outs)

    # Resuming a completed oracle run skips already-completed (task_id, attempt_idx)
    res_init = harness.run_suite(tasks=t_quick, mode="oracle", label="resume-base", concurrency=1)
    assert res_init["newly_executed"] == 2 and res_init["resumed_skipped"] == 0
    res_again = harness.run_suite(tasks=t_quick, mode="oracle", resume_run_id=res_init["run_id"], concurrency=1)
    assert res_again["newly_executed"] == 0 and res_again["resumed_skipped"] == 2

    # 3. Real AgentLoop end-to-end execution in mode="agent" with deterministic scripted LLM
    tb01 = get_builtin_suite("terminal_bench", only_ids=["tb_01_log_forensics"])[0]
    expected_json = tb01.reference_solution_files["report.json"]

    class _ScriptedEvalLLM:
        def __init__(self) -> None:
            self.calls = 0
            self.total_prompt_tokens = 0
            self.total_completion_tokens = 0

        def available(self) -> List[str]:
            return ["scripted_eval"]

        def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> LLMResponse:
            self.calls += 1
            self.total_prompt_tokens += 40
            self.total_completion_tokens += 25
            if self.calls == 1:
                tcs = [ToolCall(id="w1", name="write_file", arguments={"file": "report.json", "content": expected_json})]
            else:
                tcs = [ToolCall(id="f1", name="finish", arguments={"summary": "Generated report.json", "confidence": 0.99})]
            return LLMResponse(
                text="",
                provider="scripted_eval",
                model="scripted-v1",
                prompt_tokens=40,
                completion_tokens=25,
                latency_ms=1.0,
                tool_calls=tcs,
            )

    agent_rep = harness.run_suite(
        tasks=[tb01],
        mode="agent",
        provider="groq",
        label="agent-loop-e2e",
        llm_client=_ScriptedEvalLLM(),
        concurrency=1,
    )
    assert agent_rep["ok"] is True
    assert agent_rep["summary"]["pass_at_1"] == 1.0
    assert agent_rep["summary"]["total_llm_calls"] >= 2
    assert agent_rep["summary"]["failure_taxonomy"][FAILURE_RESOLVED] == 1


def test_v164_swebench_worktree_fix_external_dataset_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # 1. Verify fixed SWEBenchHarness.prepare_instance_workspace on a real git repo
    repo_dir = tmp_path / "demo_git_repo"
    repo_dir.mkdir()
    import subprocess

    subprocess.run(["git", "-C", str(repo_dir), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True)
    (repo_dir / "app.py").write_text("X = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)

    inst = SWEBenchInstance(instance_id="demo__1", repo="demo/repo", base_commit="HEAD", problem_statement="fix")
    wt_info = SWEBenchHarness.prepare_instance_workspace(inst, repo_dir, worktree_root=tmp_path / "wts")
    assert wt_info["ok"] is True
    assert wt_info["isolated"] is True
    assert wt_info["mode"] == "git_worktree"
    assert Path(wt_info["workspace"]).is_dir()

    # 2. Verify external JSONL dataset loader
    ext_jsonl = tmp_path / "ext_tb.jsonl"
    ext_jsonl.write_text(
        json.dumps(
            {
                "task_id": "ext_hello",
                "prompt": "Write ok.txt",
                "verify_cmd": '"{PYTHON}" -c "import pathlib; assert pathlib.Path(\'ok.txt\').read_text().strip() == \'OK\'"',
                "reference_solution_files": {"ok.txt": "OK\n"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    loaded = load_external_dataset_tasks(ext_jsonl)
    assert len(loaded) == 1 and loaded[0].task_id == "ext_hello" and loaded[0].suite == "terminal_bench"

    # 3. Verify CLI `eval list|run|report|compare|gate|leaderboard|export`
    _, sub = build_cli_parser(ROOT)
    assert "eval" in sub.choices and "eval" in CLI_SUBACTION_MAP

    db_file = tmp_path / "cli_eval.db"
    assert cli_main(["--ndjson", "eval", "list", "--suite", "all"]) == 0
    list_out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert list_out["ok"] is True and list_out["count"] == 10

    assert cli_main(["--ndjson", "eval", "run", "--suite", "quick", "--mode", "oracle", "--db", str(db_file), "--label", "cli-oracle"]) == 0
    r1 = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert r1["summary"]["pass_at_1"] == 1.0

    assert cli_main(["--ndjson", "eval", "run", "--suite", "quick", "--mode", "baseline_noop", "--db", str(db_file), "--label", "cli-noop"]) == 0
    r2 = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert r2["summary"]["pass_at_1"] == 0.0

    assert cli_main(["--ndjson", "eval", "compare", "--baseline", r1["run_id"], "--candidate", r2["run_id"], "--db", str(db_file)]) == 0
    cmp_out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert cmp_out["comparison"]["delta_pass_at_1"] == -1.0

    assert cli_main(["--ndjson", "eval", "gate", "--candidate", r1["run_id"], "--min-pass-rate", "1.0", "--db", str(db_file)]) == 0
    _ = capsys.readouterr()
    assert cli_main(["--ndjson", "eval", "gate", "--candidate", r2["run_id"], "--baseline", r1["run_id"], "--max-drop", "0.05", "--db", str(db_file)]) == 1
    _ = capsys.readouterr()

    assert cli_main(["eval", "report", "--run-id", r1["run_id"], "--format", "markdown", "--db", str(db_file)]) == 0
    md_out = capsys.readouterr().out
    assert "# OmniExecutor Continuous Evaluation Report" in md_out and "100.0%" in md_out

    assert cli_main(["--ndjson", "eval", "leaderboard", "--db", str(db_file)]) == 0
    lb_out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert lb_out["count"] == 2 and lb_out["leaderboard"][0]["run_id"] == r1["run_id"]

    pred_p = tmp_path / "cli_preds.json"
    assert cli_main(["--ndjson", "eval", "export", "--run-id", r1["run_id"], "--out-predictions", str(pred_p), "--db", str(db_file)]) == 0
    _ = capsys.readouterr()
    assert cli_main(["swebench", "validate-predictions", str(pred_p)]) == 0
    _ = capsys.readouterr()

    # 4. Topology & version invariants
    topo = InterRepoTopologyGate().audit_package_imports(ROOT / "src" / "am_ua")
    assert topo["ok"] is True, topo.get("violations")
    ver_parts = tuple(int(x) for x in am_ua.__version__.split(".")[:2])
    assert ver_parts >= (16, 4), am_ua.__version__
