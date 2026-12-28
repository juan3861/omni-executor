"""v16.1.0 Infinite Agent Engine verification suite.

Tests:
  1. Hierarchical MetricHierarchy + hard guardrails evaluation & relative improvement math
  2. AdaptiveWakePolicy self-scheduled wakeup clamping, guardrail rapid recheck, bet maturation & backoff
  3. InfiniteMissionStore + Autonomous Bet Ledger verdicts (`PROMOTED`, `DOUBLE_DOWN`, `KILLED`, `EXTEND`)
  4. Two-Speed SupervisorOptimizerLoop: Fast-Path outcomes -> Slow-Path strategist -> mutation promotion,
     `ConstitutionSealGuard` write-boundary blocking, USD budget halt, secret redaction & OTel tracing
  5. Kernel wiring (`infinite_store`, `infinite_supervisor`, `doctor()` flags) & `omni infinite` CLI
  6. Governance gates (`OMNI_TOPOLOGY_V2`, `AgentShield Grade A`, `ConstitutionSealGuard`, version `16.1.0`)
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict

import am_ua
from am_ua.agent_kernel import AetherMindUniversalAgent
from am_ua.cli import main as cli_main
from am_ua.cli_parser import CLI_SUBACTION_MAP, build_cli_parser
from am_ua.governance.seal_guard import ConstitutionSealGuard
from am_ua.perception.polyglot_repomap import InterRepoTopologyGate
from am_ua.runtime.infinite_agent import (
    AdaptiveWakePolicy,
    InfiniteMissionStore,
    MetricHierarchy,
    MetricSpec,
    SupervisorOptimizerLoop,
)
from am_ua.security.agent_shield import AgentShieldAuditor

ROOT = Path(__file__).resolve().parents[1]


def test_v161_metric_hierarchy_and_adaptive_wake_policy() -> None:
    hier = MetricHierarchy(
        primary_metric="conversion_rate",
        direction="maximize",
        target_value=0.20,
        guardrails=(
            MetricSpec("error_rate", "<=", 0.05),
            MetricSpec("latency_ms", "<", 800.0),
        ),
    )
    ok_ev = hier.evaluate({"conversion_rate": 0.22, "error_rate": 0.02, "latency_ms": 350.0})
    assert ok_ev["target_reached"] is True and ok_ev["guardrails_passed"] is True

    bad_ev = hier.evaluate({"conversion_rate": 0.30, "error_rate": 0.09, "latency_ms": 350.0})
    assert bad_ev["guardrails_passed"] is False and bad_ev["target_reached"] is False
    assert bad_ev["guardrail_violations"][0]["metric"] == "error_rate"

    assert hier.improvement_ratio(0.10, 0.15) == 0.5

    # AdaptiveWakePolicy clamping & priority rules
    w_clamped = AdaptiveWakePolicy.decide_next_wake(
        now=1000.0,
        min_interval_s=60.0,
        max_interval_s=3600.0,
        previous_delay_s=300.0,
        requested_delay_s=99999.0,
        requested_reason="wait_for_campaign",
    )
    assert w_clamped["delay_s"] == 3600.0 and w_clamped["reason"] == "wait_for_campaign"

    w_gr = AdaptiveWakePolicy.decide_next_wake(
        now=1000.0,
        min_interval_s=60.0,
        max_interval_s=3600.0,
        previous_delay_s=600.0,
        guardrail_violated=True,
    )
    assert w_gr["delay_s"] == 60.0 and w_gr["reason"] == "guardrail_violation_rapid_recheck"

    w_bet = AdaptiveWakePolicy.decide_next_wake(
        now=1000.0,
        min_interval_s=60.0,
        max_interval_s=3600.0,
        previous_delay_s=600.0,
        next_bet_eval_at=1420.0,
    )
    assert w_bet["delay_s"] == 420.0 and w_bet["reason"] == "await_open_bet_maturation"

    w_backoff = AdaptiveWakePolicy.decide_next_wake(
        now=1000.0,
        min_interval_s=60.0,
        max_interval_s=3600.0,
        previous_delay_s=300.0,
        target_reached=True,
    )
    assert w_backoff["delay_s"] == 600.0 and w_backoff["reason"] == "target_reached_backoff"


def test_v161_bet_ledger_verdicts_and_two_speed_supervisor(tmp_path: Path) -> None:
    store = InfiniteMissionStore(tmp_path / "infinite.db")
    hier = MetricHierarchy(
        primary_metric="roas",
        direction="maximize",
        target_value=5.0,
        guardrails=(MetricSpec("refund_rate", "<=", 0.05),),
    )
    t0 = 1_700_000_000.0
    m = store.create_mission(
        name="Paid Growth Optimizer",
        objective="Maximize ROAS with refund_rate <= 5%",
        hierarchy=hier,
        budget_usd_cap=20.0,
        min_interval_s=60.0,
        max_interval_s=7200.0,
        now=t0,
    )
    mid = m["mission_id"]

    # Record baseline outcomes + secret-scrubbed note
    fake_secret = "sk-" + ("X" * 28)
    for i in range(3):
        store.record_fast_path_outcome(
            mid,
            variant_id="baseline",
            metrics={"roas": 2.0, "refund_rate": 0.02},
            cost_usd=0.5,
            notes=f"batch {i} token={fake_secret}",
            recorded_at=t0 + i + 1,
        )
    # Verify secret was redacted in SQLite
    raw_db = store.db_path.read_bytes()
    assert fake_secret.encode("utf-8") not in raw_db

    # Bet 1: Strong winner -> DOUBLE_DOWN & strategy promotion
    bet_win = store.propose_bet(
        mid,
        hypothesis="Short follow-up cadence increases ROAS",
        variant_id="v_short_followup",
        mutation_spec={"strategy_patch": {"followup_hours": 12}},
        allocated_budget_usd=4.0,
        min_samples=3,
        promote_threshold=0.10,
        eval_after_s=0.0,
        now=t0 + 10,
    )
    for i in range(3):
        store.record_fast_path_outcome(
            mid,
            variant_id="v_short_followup",
            metrics={"roas": 3.2, "refund_rate": 0.02},
            cost_usd=0.4,
            recorded_at=t0 + 11 + i,
        )

    # Bet 2: Violates hard guardrail -> immediate KILLED even with 1 sample!
    bet_bad = store.propose_bet(
        mid,
        hypothesis="Aggressive discount banner",
        variant_id="v_aggressive",
        allocated_budget_usd=4.0,
        min_samples=5,
        now=t0 + 15,
    )
    store.record_fast_path_outcome(
        mid,
        variant_id="v_aggressive",
        metrics={"roas": 4.5, "refund_rate": 0.14},
        cost_usd=0.2,
        recorded_at=t0 + 16,
    )

    # Bet 3: Attempts constitutional violation on promotion -> blocked by ConstitutionSealGuard
    bet_illegal = store.propose_bet(
        mid,
        hypothesis="Modify sealed constitution file",
        variant_id="v_sealed_hack",
        mutation_spec={"target_path": str(ROOT / "constitution" / "IMMUTABLE_CONSTITUTION.json")},
        allocated_budget_usd=4.0,
        min_samples=1,
        promote_threshold=0.05,
        now=t0 + 17,
    )
    store.record_fast_path_outcome(
        mid,
        variant_id="v_sealed_hack",
        metrics={"roas": 3.0, "refund_rate": 0.01},
        cost_usd=0.1,
        recorded_at=t0 + 18,
    )

    promoted_hooks: list[str] = []

    def _strategist(ctx: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "next_wake_in_s": 900.0,
            "next_wake_reason": "await_next_creative_cohort",
            "propose_bets": [
                {
                    "hypothesis": "Test video hook B",
                    "variant_id": "v_hook_b",
                    "min_samples": 3,
                    "eval_after_s": 600.0,
                }
            ],
        }

    sup = SupervisorOptimizerLoop(store, seal_guard=ConstitutionSealGuard(ROOT))
    cyc = sup.run_cycle(
        mid,
        now=t0 + 20,
        strategist_fn=_strategist,
        mutator_fn=lambda b, _v: (promoted_hooks.append(b["variant_id"]) or {"hook_ran": True}),
    )
    assert cyc["ok"] is True
    assert len(cyc["otel_trace_id"]) == 32 and cyc["otel_spans_count"] >= 4
    verdicts_by_id = {v["bet_id"]: v["decision"] for v in cyc["verdicts"]}
    assert verdicts_by_id[bet_win["bet_id"]] == "DOUBLE_DOWN"
    assert verdicts_by_id[bet_bad["bet_id"]] == "KILLED"
    assert verdicts_by_id[bet_illegal["bet_id"]] == "DOUBLE_DOWN"
    assert len(cyc["blocked_mutations"]) == 1
    assert cyc["blocked_mutations"][0]["blocked_by_constitution"] is True
    assert "v_short_followup" in promoted_hooks
    assert "v_sealed_hack" not in promoted_hooks
    assert cyc["next_wake"]["delay_s"] == 900.0
    assert len(cyc["new_bets"]) == 1

    updated = store.get_mission(mid)
    assert updated is not None
    assert updated["active_variant"] == "v_short_followup"
    assert updated["active_strategy"]["followup_hours"] == 12
    assert updated["cycle_count"] == 1

    # Budget exhaustion halts mission cleanly
    store.record_fast_path_outcome(mid, variant_id="v_short_followup", metrics={"roas": 3.0}, cost_usd=25.0, recorded_at=t0 + 25)
    halted = sup.run_cycle(mid, now=t0 + 30)
    assert halted["ok"] is False and halted["halted"] is True
    assert store.get_mission(mid)["status"] == "HALTED"  # type: ignore[index]


def test_v161_cli_kernel_and_governance_gates(tmp_path: Path) -> None:
    _, sub = build_cli_parser(ROOT)
    assert len(sub.choices) >= 35
    assert "infinite" in sub.choices and "infinite" in CLI_SUBACTION_MAP

    db = tmp_path / "cli_infinite.db"

    def _run_cli(*argv: str) -> Dict[str, Any]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--ndjson", *argv])
        assert rc == 0, f"CLI failed ({rc}): {argv}"
        return json.loads(buf.getvalue().strip())

    created = _run_cli(
        "infinite", "create",
        "--db", str(db),
        "--name", "SDR Follow-up Loop",
        "--metric", "reply_rate",
        "--target", "0.25",
        "--guardrails", '[{"metric":"spam_rate","op":"<=","threshold":0.02}]',
    )
    mid = created["mission"]["mission_id"]

    for _ in range(3):
        _run_cli("infinite", "record", "--db", str(db), "--id", mid, "--variant", "baseline", "--metrics", '{"reply_rate":0.10,"spam_rate":0.005}')

    _run_cli("infinite", "bet", "--db", str(db), "--id", mid, "--variant", "v_concise", "--hypothesis", "Shorter message lifts reply_rate", "--min-samples", "3", "--mutation", '{"tone":"concise"}')
    for _ in range(3):
        _run_cli("infinite", "record", "--db", str(db), "--id", mid, "--variant", "v_concise", "--metrics", '{"reply_rate":0.18,"spam_rate":0.005}')

    cyc = _run_cli("infinite", "cycle", "--db", str(db), "--id", mid)
    assert cyc["ok"] is True and len(cyc["promotions"]) == 1

    wake = _run_cli("infinite", "wake", "--db", str(db), "--id", mid, "--delay-s", "1800", "--reason", "check_tomorrow_cohort")
    assert wake["ok"] is True and wake["delay_s"] == 1800.0

    rep = _run_cli("infinite", "report", "--db", str(db), "--id", mid)
    assert rep["ok"] is True and rep["mission"]["active_variant"] == "v_concise"
    assert rep["bets_summary"]["promoted"] == 1

    # Kernel & Governance gates
    agent = AetherMindUniversalAgent(data_dir=tmp_path / "kdata")
    doc = agent.doctor()
    assert doc["infinite_agent_ready"] is True
    assert doc["topology_v2_ok"] is True
    assert doc["seal_valid"] is True

    ver_parts = tuple(int(x) for x in am_ua.__version__.split(".")[:2])
    assert ver_parts >= (16, 1)
    assert InterRepoTopologyGate().audit_package_imports(ROOT / "src" / "am_ua")["ok"] is True
    shield = AgentShieldAuditor().scan_directory(ROOT)
    assert shield.passed is True and shield.grade == "A"
