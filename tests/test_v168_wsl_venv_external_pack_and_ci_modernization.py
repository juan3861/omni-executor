"""v16.8.0 WSL2 Hermetic Pytest Venv PATH Hardening, External 6-Task JSONL Pack & Node 24 / Coverage CI tests."""

from __future__ import annotations

from pathlib import Path
import pytest

import am_ua
from am_ua.execution.continuous_eval import ContinuousEvalHarness, ContinuousEvalStore
from am_ua.execution.eval_task_packs import load_external_dataset_tasks
from am_ua.execution.swebench_harness import SWEBenchHarness

ROOT = Path(__file__).resolve().parents[1]


def test_v168_wsl_namespace_command_quotes_path_for_windows_parentheses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OMNI_WSL_VENV_BIN", raising=False)
    cmd = SWEBenchHarness.build_wsl_namespace_command(tmp_path, "python3 -m pytest -q", network_none=True)
    inner = cmd[-1]
    assert 'export PATH=/opt/omni-eval-venv/bin:"$PATH";' in inner, inner
    assert "--net" in cmd and "--pid" in cmd and "--fork" in cmd and "--mount-proc" in cmd

    monkeypatch.setenv("OMNI_WSL_VENV_BIN", "/opt/my venv (x86)/bin")
    cmd_custom = SWEBenchHarness.build_wsl_namespace_command(tmp_path, "python3 -V", network_none=True)
    inner_custom = cmd_custom[-1]
    assert "'/opt/my venv (x86)/bin':\"$PATH\"" in inner_custom, inner_custom


def test_v168_external_6task_jsonl_pack_oracle_100pct_and_anti_vacuity_0pct(tmp_path: Path) -> None:
    pack_path = ROOT / "benchmarks" / "external_eval_pack_v168.jsonl"
    assert pack_path.is_file(), f"Missing external benchmark pack: {pack_path}"
    tasks = load_external_dataset_tasks(pack_path)
    assert len(tasks) == 6
    assert sum(1 for t in tasks if t.suite == "swebench") == 5
    assert sum(1 for t in tasks if t.suite == "terminal_bench") == 1

    store = ContinuousEvalStore(tmp_path / "ext6.db")
    harness = ContinuousEvalHarness(store=store, work_root=tmp_path / "work", project_root=ROOT)

    oracle_rep = harness.run_suite(
        tasks=tasks,
        mode="oracle",
        label="v168-ext6-oracle",
        concurrency=2,
    )
    assert oracle_rep["ok"] is True
    assert oracle_rep["summary"]["tasks_evaluated"] == 6
    assert oracle_rep["summary"]["pass_at_1"] == 1.0, [
        (o.task_id, o.failure_category, o.verifier_tail)
        for o in store.get_outcomes(oracle_rep["run_id"])
        if not o.passed
    ]
    assert oracle_rep["summary"]["anti_tamper_violations"] == 0

    noop_rep = harness.run_suite(
        tasks=tasks,
        mode="baseline_noop",
        label="v168-ext6-noop",
        concurrency=2,
    )
    assert noop_rep["ok"] is True
    assert noop_rep["summary"]["pass_at_1"] == 0.0, [
        o.task_id for o in store.get_outcomes(noop_rep["run_id"]) if o.passed
    ]


def test_v168_workflows_node24_actions_coverage_gate_and_version() -> None:
    wf_dir = ROOT / ".github" / "workflows"
    ci_txt = (wf_dir / "ci.yml").read_text(encoding="utf-8")
    rel_txt = (wf_dir / "release.yml").read_text(encoding="utf-8")
    ce_txt = (wf_dir / "continuous-eval.yml").read_text(encoding="utf-8")

    # Zero Node 20 deprecated action versions across all workflows
    for name, txt in (("ci.yml", ci_txt), ("release.yml", rel_txt), ("continuous-eval.yml", ce_txt)):
        for legacy in (
            "actions/checkout@v4",
            "actions/setup-python@v5",
            "actions/upload-artifact@v4",
            "softprops/action-gh-release@v2",
        ):
            assert legacy not in txt, f"Legacy Node 20 action {legacy} still present in {name}"
        assert "actions/checkout@v7" in txt, name
        assert "actions/setup-python@v7" in txt, name

    assert "actions/upload-artifact@v7" in rel_txt
    assert "softprops/action-gh-release@v3" in rel_txt
    assert "actions/upload-artifact@v7" in ce_txt

    # Coverage anti-regression gate enforced in CI & external 6-task pack qualified in continuous-eval
    assert "--cov=am_ua" in ci_txt and "--cov-fail-under=" in ci_txt
    assert "benchmarks/external_eval_pack_v168.jsonl" in ce_txt

    ver_parts = tuple(int(x) for x in am_ua.__version__.split(".")[:2])
    assert ver_parts >= (16, 8), am_ua.__version__
