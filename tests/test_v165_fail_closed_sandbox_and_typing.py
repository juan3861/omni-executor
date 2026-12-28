"""v16.5.0 Fail-Closed Sandbox Policy, Zero-Dep Wheel Honesty, Deterministic WAL & 85-Module Typing suite."""

from __future__ import annotations

from pathlib import Path
import pytest

import am_ua
from am_ua.cognition import sona_memory
from am_ua.execution.continuous_eval import (
    ContinuousEvalHarness,
    ContinuousEvalStore,
    FAILURE_SANDBOX_BLOCKED,
)
from am_ua.execution.eval_task_packs import get_builtin_suite
from am_ua.execution.hermetic_sandbox_bridge import (
    HermeticSandboxBridge,
    SANDBOX_POLICY_HOST_ALLOWED,
    SANDBOX_POLICY_PREFER_ISOLATED,
    SANDBOX_POLICY_STRICT,
    SandboxIsolationRequiredError,
)
from am_ua.runtime.severe_resilience import SevereFailureResilienceSuite

ROOT = Path(__file__).resolve().parents[1]


def test_v165_fail_closed_sandbox_policy_never_falls_back_silently(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bridge = HermeticSandboxBridge(ROOT / "vendor" / "hermetic_sandbox")
    dead_probe = {
        "strict_isolation_available": False,
        "recommended_backend": None,
        "available_backends": [],
        "docker_daemon_alive": False,
        "wsl_namespace_ready": False,
        "hermetic_installed": False,
        "hermetic_runtime_ready": False,
        "e2b_configured": False,
    }

    # 1. Strict policy MUST raise SandboxIsolationRequiredError when no isolated backend is alive
    with pytest.raises(SandboxIsolationRequiredError):
        bridge.resolve_backend(policy=SANDBOX_POLICY_STRICT, probe_override=dead_probe)

    # 2. run_governed_command under strict policy refuses execution (never creates side-effect file!)
    sentinel = tmp_path / "should_never_exist.txt"
    blocked = bridge.run_governed_command(
        f'python -c "import pathlib; pathlib.Path({str(sentinel)!r}).write_text(\'pwned\')"',
        workspace=tmp_path,
        policy=SANDBOX_POLICY_STRICT,
        probe_override=dead_probe,
    )
    assert blocked["ok"] is False
    assert blocked["blocked_fail_closed"] is True
    assert blocked["sandbox"] == "blocked_fail_closed"
    assert not sentinel.exists()

    # 3. prefer_isolated explicitly flags fallback_used=True when host fallback is permitted
    prefer_res = bridge.run_governed_command(
        'python -c "print(\'PREFER_OK\')"',
        workspace=tmp_path,
        policy=SANDBOX_POLICY_PREFER_ISOLATED,
        probe_override=dead_probe,
    )
    assert prefer_res["ok"] is True
    assert prefer_res["isolated"] is False
    assert prefer_res["fallback_used"] is True
    assert "PREFER_OK" in prefer_res["output"]

    # 4. host_allowed explicitly runs on host with fallback_used=False
    host_res = bridge.run_governed_command(
        'python -c "print(\'HOST_OK\')"',
        workspace=tmp_path,
        policy=SANDBOX_POLICY_HOST_ALLOWED,
        probe_override=dead_probe,
    )
    assert host_res["ok"] is True and "HOST_OK" in host_res["output"]

    # 5. ContinuousEvalHarness under sandbox_policy="strict" fails closed with SANDBOX_ISOLATION_REQUIRED
    monkeypatch.setattr(HermeticSandboxBridge, "probe_isolation_backends", lambda self: dead_probe)
    store = ContinuousEvalStore(tmp_path / "strict_eval.db")
    harness = ContinuousEvalHarness(store=store, work_root=tmp_path / "work", project_root=ROOT)
    tb01 = get_builtin_suite("terminal_bench", only_ids=["tb_01_log_forensics"])[0]
    rep = harness.run_suite(
        tasks=[tb01],
        mode="oracle",
        label="strict-blocked",
        sandbox_policy=SANDBOX_POLICY_STRICT,
        concurrency=1,
    )
    outs = store.get_outcomes(rep["run_id"])
    assert len(outs) == 1
    assert outs[0].passed is False
    assert outs[0].failure_category == FAILURE_SANDBOX_BLOCKED
    assert rep["summary"]["failure_taxonomy"][FAILURE_SANDBOX_BLOCKED] == 1


def test_v165_sona_pure_python_zero_dep_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sona_memory, "np", None)
    mem = sona_memory.SONAVectorMemory(tmp_path / "sona.json", dim=64)
    rec = mem.record_episode(
        objective="Fix semver caret range calculation in pkgver",
        workflow="react",
        role="general_engineer",
        success=True,
        tokens=1500,
    )
    assert rec["episode_count"] == 1
    hits = mem.search_similar("Fix semver caret range calculation", top_k=2, min_score=0.1)
    assert len(hits) == 1 and hits[0]["similarity"] > 0.5
    strat = mem.recommend_strategy()
    assert strat["source"] == "sona_q" and strat["workflow"] == "react"


def test_v165_wal_high_contention_deterministic_and_mypy_manifest(tmp_path: Path) -> None:
    wal = SevereFailureResilienceSuite._s3_sqlite_wal_high_contention(tmp_path / "wal")
    assert wal["completed_tasks"] == 300 and wal["lock_errors"] == 0

    manifest = ROOT / ".github" / "mypy_strict_modules.txt"
    assert manifest.is_file()
    entries = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    assert len(entries) >= 85
    missing = [rel for rel in entries if not (ROOT / rel).is_file()]
    assert missing == [], missing

    ver_parts = tuple(int(x) for x in am_ua.__version__.split(".")[:2])
    assert ver_parts >= (16, 5), am_ua.__version__
