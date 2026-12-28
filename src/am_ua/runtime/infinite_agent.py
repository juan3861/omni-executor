"""Infinite Agent Engine (`am_ua.runtime.infinite_agent` — v16.1.0).

Part of the Runtime Organ (OMNI_TOPOLOGY_V2 compliant: imports governance, contracts, security, execution).

Implements the three continuous self-optimizing autonomous agent gears:
  1. `AdaptiveWakePolicy`: Self-scheduled dynamic wakeup intervals based on guardrail alerts,
     open bet maturation deadlines, and steady-state exponential backoff (replaces blind fixed crons).
  2. `InfiniteMissionStore` (SQLite-WAL + `BEGIN IMMEDIATE`):
     - Hierarchical mission metrics (`MetricHierarchy`: primary target + hard guardrail metrics).
     - Fast-Path outcome ledger (`fast_path_outcomes`) with automatic `GlobalSecretRedactor` scrubbing.
     - Autonomous Bet Ledger (`autonomous_bets`): A/B hypothesis experiments with budget allocation,
       minimum sample gates, and formal verdicts (`PROMOTED`, `DOUBLE_DOWN`, `KILLED`, `EXTEND`).
  3. `SupervisorOptimizerLoop` (Two-Speed Architecture):
     - Separates low-latency Fast-Path execution from the asynchronous Slow-Path Meta-Supervisor.
     - Evaluates accumulated outcomes, issues bet verdicts, applies constitution-guarded strategy
       mutations (`ConstitutionSealGuard` blocks sealed paths), emits OpenTelemetry spans (`OmniTracer`),
       and dynamically self-schedules the next wakeup cycle.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from am_ua.execution.otel_tracing import OmniTracer
from am_ua.governance.homeostasis import HomeostasisGovernor
from am_ua.governance.seal_guard import ConstitutionSealGuard, ConstitutionalViolationError
from am_ua.security.secret_redactor import DEFAULT_SECRET_REDACTOR


_VALID_OPS = ("<=", "<", ">=", ">", "==")


@dataclass(frozen=True)
class MetricSpec:
    """Guardrail or objective threshold specification."""

    metric: str
    op: str
    threshold: float

    def check(self, value: float) -> bool:
        if self.op == "<=":
            return value <= self.threshold
        if self.op == "<":
            return value < self.threshold
        if self.op == ">=":
            return value >= self.threshold
        if self.op == ">":
            return value > self.threshold
        if self.op == "==":
            return abs(value - self.threshold) <= 1e-9
        raise ValueError(f"Unsupported guardrail operator: {self.op!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {"metric": self.metric, "op": self.op, "threshold": float(self.threshold)}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "MetricSpec":
        op = str(raw.get("op", "<=")).strip()
        if op not in _VALID_OPS:
            raise ValueError(f"Unsupported guardrail operator: {op!r}")
        return cls(
            metric=str(raw["metric"]).strip(),
            op=op,
            threshold=float(raw["threshold"]),
        )


@dataclass(frozen=True)
class MetricHierarchy:
    """Primary optimization metric + hard guardrail bounds that cannot be violated."""

    primary_metric: str
    direction: str = "maximize"  # "maximize" | "minimize"
    target_value: float = 1.0
    guardrails: Sequence[MetricSpec] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.direction not in ("maximize", "minimize"):
            raise ValueError(f"direction must be 'maximize' or 'minimize', got {self.direction!r}")
        if not self.primary_metric.strip():
            raise ValueError("primary_metric must be non-empty")

    def improvement_ratio(self, baseline_val: float, candidate_val: float) -> float:
        """Signed relative improvement (>0 means candidate beat baseline in `direction`)."""
        denom = max(abs(baseline_val), 1e-6)
        delta = (candidate_val - baseline_val) if self.direction == "maximize" else (baseline_val - candidate_val)
        return round(delta / denom, 6)

    def evaluate(self, observed: Mapping[str, float]) -> Dict[str, Any]:
        primary_val = float(observed.get(self.primary_metric, 0.0))
        violations: List[Dict[str, Any]] = []
        for gr in self.guardrails:
            if gr.metric in observed:
                obs_v = float(observed[gr.metric])
                if not gr.check(obs_v):
                    violations.append({
                        "metric": gr.metric,
                        "observed": obs_v,
                        "op": gr.op,
                        "threshold": gr.threshold,
                    })
        if self.direction == "maximize":
            target_reached = primary_val >= self.target_value
            gap = round(self.target_value - primary_val, 6)
        else:
            target_reached = primary_val <= self.target_value
            gap = round(primary_val - self.target_value, 6)
        return {
            "primary_metric": self.primary_metric,
            "direction": self.direction,
            "primary_value": round(primary_val, 6),
            "target_value": self.target_value,
            "target_reached": target_reached and len(violations) == 0,
            "gap_to_target": gap,
            "guardrails_passed": len(violations) == 0,
            "guardrail_violations": violations,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "primary_metric": self.primary_metric,
            "direction": self.direction,
            "target_value": float(self.target_value),
            "guardrails": [g.to_dict() for g in self.guardrails],
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "MetricHierarchy":
        raw_grs = raw.get("guardrails") or []
        specs = tuple(
            g if isinstance(g, MetricSpec) else MetricSpec.from_dict(g)
            for g in raw_grs
        )
        return cls(
            primary_metric=str(raw["primary_metric"]).strip(),
            direction=str(raw.get("direction", "maximize")).strip().lower(),
            target_value=float(raw.get("target_value", 1.0)),
            guardrails=specs,
        )


class AdaptiveWakePolicy:
    """Computes self-scheduled wakeup delays within `[min_interval_s, max_interval_s]`."""

    @staticmethod
    def clamp_delay(delay_s: float, *, min_interval_s: float, max_interval_s: float) -> float:
        lo = max(1.0, float(min_interval_s))
        hi = max(lo, float(max_interval_s))
        return round(min(hi, max(lo, float(delay_s))), 2)

    @classmethod
    def decide_next_wake(
        cls,
        *,
        now: float,
        min_interval_s: float,
        max_interval_s: float,
        previous_delay_s: float,
        guardrail_violated: bool = False,
        target_reached: bool = False,
        new_outcomes_count: int = 0,
        next_bet_eval_at: Optional[float] = None,
        requested_delay_s: Optional[float] = None,
        requested_reason: str = "",
    ) -> Dict[str, Any]:
        """Determine next wakeup timestamp and human-readable reason."""
        if requested_delay_s is not None:
            clamped = cls.clamp_delay(requested_delay_s, min_interval_s=min_interval_s, max_interval_s=max_interval_s)
            return {
                "delay_s": clamped,
                "next_wake_at": round(now + clamped, 3),
                "reason": requested_reason.strip() or "agent_self_scheduled",
            }
        if guardrail_violated:
            delay = cls.clamp_delay(min_interval_s, min_interval_s=min_interval_s, max_interval_s=max_interval_s)
            return {
                "delay_s": delay,
                "next_wake_at": round(now + delay, 3),
                "reason": "guardrail_violation_rapid_recheck",
            }
        if next_bet_eval_at is not None and next_bet_eval_at > now:
            bet_wait = next_bet_eval_at - now
            delay = cls.clamp_delay(bet_wait, min_interval_s=min_interval_s, max_interval_s=max_interval_s)
            return {
                "delay_s": delay,
                "next_wake_at": round(now + delay, 3),
                "reason": "await_open_bet_maturation",
            }
        if target_reached or new_outcomes_count == 0:
            base = max(min_interval_s, previous_delay_s or min_interval_s)
            delay = cls.clamp_delay(base * 2.0, min_interval_s=min_interval_s, max_interval_s=max_interval_s)
            why = "target_reached_backoff" if target_reached else "idle_no_new_outcomes_backoff"
            return {
                "delay_s": delay,
                "next_wake_at": round(now + delay, 3),
                "reason": why,
            }
        # Active learning phase with fresh outcomes: stay responsive near baseline cadence
        base = max(min_interval_s, min(max_interval_s, (previous_delay_s or min_interval_s) * 0.75))
        delay = cls.clamp_delay(base, min_interval_s=min_interval_s, max_interval_s=max_interval_s)
        return {
            "delay_s": delay,
            "next_wake_at": round(now + delay, 3),
            "reason": "active_optimization_cadence",
        }


class InfiniteMissionStore:
    """Durable SQLite-WAL store for Infinite Missions, Fast-Path outcomes, Bets & Supervisor cycles."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000;")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS infinite_missions (
                        mission_id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        objective TEXT NOT NULL,
                        hierarchy_json TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'ACTIVE',
                        budget_usd_cap REAL NOT NULL DEFAULT 10.0,
                        budget_usd_spent REAL NOT NULL DEFAULT 0.0,
                        min_interval_s REAL NOT NULL DEFAULT 60.0,
                        max_interval_s REAL NOT NULL DEFAULT 86400.0,
                        last_delay_s REAL NOT NULL DEFAULT 300.0,
                        next_wake_at REAL NOT NULL,
                        last_wake_at REAL NOT NULL DEFAULT 0.0,
                        last_wake_reason TEXT NOT NULL DEFAULT 'initial_schedule',
                        cycle_count INTEGER NOT NULL DEFAULT 0,
                        active_variant TEXT NOT NULL DEFAULT 'baseline',
                        active_strategy_json TEXT NOT NULL DEFAULT '{}',
                        previous_variant TEXT NOT NULL DEFAULT '',
                        previous_strategy_json TEXT NOT NULL DEFAULT '{}',
                        promoted_at REAL NOT NULL DEFAULT 0.0,
                        promotion_baseline_metric REAL,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    )
                    """
                )
                # Forward-compatible migration for existing v16.1 SQLite DBs
                existing_cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(infinite_missions);").fetchall()
                }
                for col_name, col_ddl in (
                    ("previous_variant", "TEXT NOT NULL DEFAULT ''"),
                    ("previous_strategy_json", "TEXT NOT NULL DEFAULT '{}'"),
                    ("promoted_at", "REAL NOT NULL DEFAULT 0.0"),
                    ("promotion_baseline_metric", "REAL"),
                ):
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE infinite_missions ADD COLUMN {col_name} {col_ddl};")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS fast_path_outcomes (
                        outcome_id TEXT PRIMARY KEY,
                        mission_id TEXT NOT NULL,
                        variant_id TEXT NOT NULL,
                        metrics_json TEXT NOT NULL,
                        cost_usd REAL NOT NULL DEFAULT 0.0,
                        ok INTEGER NOT NULL DEFAULT 1,
                        notes TEXT NOT NULL DEFAULT '',
                        recorded_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_fpo_mission_time ON fast_path_outcomes(mission_id, recorded_at);"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS autonomous_bets (
                        bet_id TEXT PRIMARY KEY,
                        mission_id TEXT NOT NULL,
                        hypothesis TEXT NOT NULL,
                        variant_id TEXT NOT NULL,
                        baseline_variant_id TEXT NOT NULL DEFAULT 'baseline',
                        mutation_spec_json TEXT NOT NULL DEFAULT '{}',
                        allocated_budget_usd REAL NOT NULL DEFAULT 1.0,
                        spent_budget_usd REAL NOT NULL DEFAULT 0.0,
                        min_samples INTEGER NOT NULL DEFAULT 3,
                        promote_threshold REAL NOT NULL DEFAULT 0.05,
                        eval_after_at REAL NOT NULL,
                        status TEXT NOT NULL DEFAULT 'OPEN',
                        verdict_json TEXT NOT NULL DEFAULT '{}',
                        created_at REAL NOT NULL,
                        resolved_at REAL NOT NULL DEFAULT 0.0
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS supervisor_cycles (
                        cycle_id TEXT PRIMARY KEY,
                        mission_id TEXT NOT NULL,
                        trace_id TEXT NOT NULL,
                        verdicts_json TEXT NOT NULL,
                        promotions_json TEXT NOT NULL,
                        new_bets_json TEXT NOT NULL,
                        next_wake_at REAL NOT NULL,
                        next_wake_reason TEXT NOT NULL,
                        created_at REAL NOT NULL
                    )
                    """
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

    # ------------------------------------------------------------------ Missions
    def create_mission(
        self,
        *,
        name: str,
        objective: str,
        hierarchy: MetricHierarchy,
        budget_usd_cap: float = 10.0,
        min_interval_s: float = 60.0,
        max_interval_s: float = 86400.0,
        initial_delay_s: float = 0.0,
        mission_id: Optional[str] = None,
        active_strategy: Optional[Dict[str, Any]] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = float(now if now is not None else time.time())
        mid = mission_id or f"inf-{uuid.uuid4().hex[:10]}"
        min_s = max(1.0, float(min_interval_s))
        max_s = max(min_s, float(max_interval_s))
        clean_obj, _ = DEFAULT_SECRET_REDACTOR.redact_text(objective)
        strat_clean, _ = DEFAULT_SECRET_REDACTOR.redact_structure(active_strategy or {})
        next_wake = ts + max(0.0, float(initial_delay_s))
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO infinite_missions (
                        mission_id, name, objective, hierarchy_json, status,
                        budget_usd_cap, budget_usd_spent, min_interval_s, max_interval_s,
                        last_delay_s, next_wake_at, last_wake_at, last_wake_reason,
                        cycle_count, active_variant, active_strategy_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 'ACTIVE', ?, 0.0, ?, ?, ?, ?, 0.0, 'initial_schedule', 0, 'baseline', ?, ?, ?)
                    """,
                    (
                        mid,
                        name.strip()[:160],
                        clean_obj.strip()[:2000],
                        json.dumps(hierarchy.to_dict(), ensure_ascii=False),
                        max(0.0, float(budget_usd_cap)),
                        min_s,
                        max_s,
                        min_s,
                        next_wake,
                        json.dumps(strat_clean, ensure_ascii=False),
                        ts,
                        ts,
                    ),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
        res = self.get_mission(mid)
        assert res is not None
        return res

    @staticmethod
    def _row_to_mission(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "mission_id": str(row["mission_id"]),
            "name": str(row["name"]),
            "objective": str(row["objective"]),
            "hierarchy": json.loads(row["hierarchy_json"]),
            "status": str(row["status"]),
            "budget_usd_cap": float(row["budget_usd_cap"]),
            "budget_usd_spent": float(row["budget_usd_spent"]),
            "min_interval_s": float(row["min_interval_s"]),
            "max_interval_s": float(row["max_interval_s"]),
            "last_delay_s": float(row["last_delay_s"]),
            "next_wake_at": float(row["next_wake_at"]),
            "last_wake_at": float(row["last_wake_at"]),
            "last_wake_reason": str(row["last_wake_reason"]),
            "cycle_count": int(row["cycle_count"]),
            "active_variant": str(row["active_variant"]),
            "active_strategy": json.loads(row["active_strategy_json"]),
            "previous_variant": str(row["previous_variant"] or ""),
            "previous_strategy": json.loads(row["previous_strategy_json"] or "{}"),
            "promoted_at": float(row["promoted_at"] or 0.0),
            "promotion_baseline_metric": (
                float(row["promotion_baseline_metric"])
                if row["promotion_baseline_metric"] is not None
                else None
            ),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }

    def get_mission(self, mission_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM infinite_missions WHERE mission_id = ?",
                (mission_id,),
            ).fetchone()
        return self._row_to_mission(row) if row is not None else None

    def list_missions(self, *, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM infinite_missions WHERE status = ? ORDER BY created_at DESC",
                    (status.upper(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM infinite_missions ORDER BY created_at DESC"
                ).fetchall()
        return [self._row_to_mission(r) for r in rows]

    def list_due_missions(self, *, now: Optional[float] = None) -> List[Dict[str, Any]]:
        ts = float(now if now is not None else time.time())
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM infinite_missions WHERE status = 'ACTIVE' AND next_wake_at <= ? ORDER BY next_wake_at ASC",
                (ts,),
            ).fetchall()
        return [self._row_to_mission(r) for r in rows]

    def set_mission_status(self, mission_id: str, status: str) -> Dict[str, Any]:
        st = status.strip().upper()
        if st not in ("ACTIVE", "PAUSED", "COMPLETED", "HALTED"):
            raise ValueError(f"Invalid mission status: {status!r}")
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    "UPDATE infinite_missions SET status = ?, updated_at = ? WHERE mission_id = ?",
                    (st, time.time(), mission_id),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
        m = self.get_mission(mission_id)
        if m is None:
            raise KeyError(f"Unknown infinite mission: {mission_id!r}")
        return m

    def schedule_next_wake(
        self,
        mission_id: str,
        *,
        delay_s: float,
        reason: str = "agent_self_scheduled",
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Self-schedule the mission's next wakeup clamped to `[min_interval_s, max_interval_s]`."""
        m = self.get_mission(mission_id)
        if m is None:
            raise KeyError(f"Unknown infinite mission: {mission_id!r}")
        ts = float(now if now is not None else time.time())
        clamped = AdaptiveWakePolicy.clamp_delay(
            delay_s,
            min_interval_s=m["min_interval_s"],
            max_interval_s=m["max_interval_s"],
        )
        next_at = round(ts + clamped, 3)
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    UPDATE infinite_missions
                    SET last_delay_s = ?, next_wake_at = ?, last_wake_reason = ?, updated_at = ?
                    WHERE mission_id = ?
                    """,
                    (clamped, next_at, reason.strip()[:240], ts, mission_id),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
        return {
            "ok": True,
            "mission_id": mission_id,
            "delay_s": clamped,
            "next_wake_at": next_at,
            "reason": reason.strip()[:240],
        }

    # ------------------------------------------------------------------ Fast-Path Outcomes
    def record_fast_path_outcome(
        self,
        mission_id: str,
        *,
        variant_id: str = "baseline",
        metrics: Mapping[str, float],
        cost_usd: float = 0.0,
        ok: bool = True,
        notes: str = "",
        recorded_at: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Append one low-latency Fast-Path execution observation (secret-redacted)."""
        if self.get_mission(mission_id) is None:
            raise KeyError(f"Unknown infinite mission: {mission_id!r}")
        ts = float(recorded_at if recorded_at is not None else time.time())
        oid = f"out-{uuid.uuid4().hex[:12]}"
        clean_metrics = {str(k): float(v) for k, v in metrics.items()}
        clean_notes, _ = DEFAULT_SECRET_REDACTOR.redact_text(str(notes)[:1000])
        c_usd = max(0.0, float(cost_usd))
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO fast_path_outcomes (
                        outcome_id, mission_id, variant_id, metrics_json, cost_usd, ok, notes, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (oid, mission_id, variant_id.strip(), json.dumps(clean_metrics), c_usd, 1 if ok else 0, clean_notes, ts),
                )
                conn.execute(
                    "UPDATE infinite_missions SET budget_usd_spent = budget_usd_spent + ?, updated_at = ? WHERE mission_id = ?",
                    (c_usd, ts, mission_id),
                )
                conn.execute(
                    "UPDATE autonomous_bets SET spent_budget_usd = spent_budget_usd + ? WHERE mission_id = ? AND variant_id = ? AND status = 'OPEN'",
                    (c_usd, mission_id, variant_id.strip()),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
        return {
            "ok": True,
            "outcome_id": oid,
            "mission_id": mission_id,
            "variant_id": variant_id.strip(),
            "metrics": clean_metrics,
            "cost_usd": c_usd,
            "recorded_at": ts,
        }

    def aggregate_outcomes(
        self,
        mission_id: str,
        *,
        variant_id: Optional[str] = None,
        since_ts: float = 0.0,
    ) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            if variant_id is not None:
                rows = conn.execute(
                    "SELECT metrics_json, cost_usd, ok FROM fast_path_outcomes WHERE mission_id = ? AND variant_id = ? AND recorded_at > ?",
                    (mission_id, variant_id, float(since_ts)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT metrics_json, cost_usd, ok FROM fast_path_outcomes WHERE mission_id = ? AND recorded_at > ?",
                    (mission_id, float(since_ts)),
                ).fetchall()
        sums: Dict[str, float] = {}
        counts: Dict[str, int] = {}
        total_cost = 0.0
        ok_cnt = 0
        for r in rows:
            total_cost += float(r["cost_usd"])
            ok_cnt += int(r["ok"])
            md = json.loads(r["metrics_json"])
            for k, v in md.items():
                sums[k] = sums.get(k, 0.0) + float(v)
                counts[k] = counts.get(k, 0) + 1
        means = {k: round(sums[k] / counts[k], 6) for k in sums if counts[k] > 0}
        n = len(rows)
        return {
            "sample_count": n,
            "ok_rate": round(ok_cnt / n, 6) if n else 0.0,
            "total_cost_usd": round(total_cost, 6),
            "means": means,
        }

    # ------------------------------------------------------------------ Autonomous Bets
    def propose_bet(
        self,
        mission_id: str,
        *,
        hypothesis: str,
        variant_id: str,
        baseline_variant_id: Optional[str] = None,
        mutation_spec: Optional[Dict[str, Any]] = None,
        allocated_budget_usd: float = 1.0,
        min_samples: int = 3,
        promote_threshold: float = 0.05,
        eval_after_s: float = 0.0,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        m = self.get_mission(mission_id)
        if m is None:
            raise KeyError(f"Unknown infinite mission: {mission_id!r}")
        ts = float(now if now is not None else time.time())
        bid = f"bet-{uuid.uuid4().hex[:10]}"
        base_var = baseline_variant_id or str(m["active_variant"])
        clean_hyp, _ = DEFAULT_SECRET_REDACTOR.redact_text(hypothesis.strip()[:1000])
        clean_mut, _ = DEFAULT_SECRET_REDACTOR.redact_structure(mutation_spec or {})
        eval_at = ts + max(0.0, float(eval_after_s))
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO autonomous_bets (
                        bet_id, mission_id, hypothesis, variant_id, baseline_variant_id,
                        mutation_spec_json, allocated_budget_usd, spent_budget_usd,
                        min_samples, promote_threshold, eval_after_at, status, verdict_json,
                        created_at, resolved_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, ?, ?, ?, 'OPEN', '{}', ?, 0.0)
                    """,
                    (
                        bid,
                        mission_id,
                        clean_hyp,
                        variant_id.strip(),
                        base_var,
                        json.dumps(clean_mut, ensure_ascii=False),
                        max(0.0, float(allocated_budget_usd)),
                        max(1, int(min_samples)),
                        max(0.0, float(promote_threshold)),
                        eval_at,
                        ts,
                    ),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
        bet = self.get_bet(bid)
        assert bet is not None
        return bet

    @staticmethod
    def _row_to_bet(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "bet_id": str(row["bet_id"]),
            "mission_id": str(row["mission_id"]),
            "hypothesis": str(row["hypothesis"]),
            "variant_id": str(row["variant_id"]),
            "baseline_variant_id": str(row["baseline_variant_id"]),
            "mutation_spec": json.loads(row["mutation_spec_json"]),
            "allocated_budget_usd": float(row["allocated_budget_usd"]),
            "spent_budget_usd": float(row["spent_budget_usd"]),
            "min_samples": int(row["min_samples"]),
            "promote_threshold": float(row["promote_threshold"]),
            "eval_after_at": float(row["eval_after_at"]),
            "status": str(row["status"]),
            "verdict": json.loads(row["verdict_json"]),
            "created_at": float(row["created_at"]),
            "resolved_at": float(row["resolved_at"]),
        }

    def get_bet(self, bet_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM autonomous_bets WHERE bet_id = ?", (bet_id,)).fetchone()
        return self._row_to_bet(row) if row is not None else None

    def list_bets(self, mission_id: str, *, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM autonomous_bets WHERE mission_id = ? AND status = ? ORDER BY created_at DESC",
                    (mission_id, status.upper()),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM autonomous_bets WHERE mission_id = ? ORDER BY created_at DESC",
                    (mission_id,),
                ).fetchall()
        return [self._row_to_bet(r) for r in rows]

    def evaluate_bet(self, bet_id: str, *, now: Optional[float] = None) -> Dict[str, Any]:
        """Compute statistical & guardrail verdict for an OPEN bet (`PROMOTED` | `DOUBLE_DOWN` | `KILLED` | `EXTEND`)."""
        bet = self.get_bet(bet_id)
        if bet is None:
            raise KeyError(f"Unknown bet: {bet_id!r}")
        mission = self.get_mission(bet["mission_id"])
        if mission is None:
            raise KeyError(f"Unknown mission: {bet['mission_id']!r}")
        ts = float(now if now is not None else time.time())
        hierarchy = MetricHierarchy.from_dict(mission["hierarchy"])
        cand_agg = self.aggregate_outcomes(mission["mission_id"], variant_id=bet["variant_id"])
        base_agg = self.aggregate_outcomes(mission["mission_id"], variant_id=bet["baseline_variant_id"])
        cand_eval = hierarchy.evaluate(cand_agg["means"])

        decision = "EXTEND"
        reason = "awaiting_samples_or_eval_window"
        rel_imp = 0.0

        # 1. Hard guardrail violation -> immediate KILL (even before min_samples!)
        if cand_agg["sample_count"] > 0 and not cand_eval["guardrails_passed"]:
            decision = "KILLED"
            reason = f"guardrail_violated: {cand_eval['guardrail_violations']}"
        # 2. Bet budget exhausted without enough positive proof -> KILL
        elif bet["allocated_budget_usd"] > 0 and bet["spent_budget_usd"] > bet["allocated_budget_usd"]:
            decision = "KILLED"
            reason = f"bet_budget_exceeded ({bet['spent_budget_usd']:.4f} > {bet['allocated_budget_usd']:.4f})"
        # 3. Matured and enough samples -> compare against baseline
        elif ts >= bet["eval_after_at"] and cand_agg["sample_count"] >= bet["min_samples"]:
            base_val = float(base_agg["means"].get(hierarchy.primary_metric, 0.0))
            cand_val = float(cand_agg["means"].get(hierarchy.primary_metric, 0.0))
            rel_imp = hierarchy.improvement_ratio(base_val, cand_val)
            thresh = float(bet["promote_threshold"])
            if rel_imp >= max(thresh * 2.0, thresh + 0.05):
                decision = "DOUBLE_DOWN"
                reason = f"strong_lift ({rel_imp:+.2%}) on {hierarchy.primary_metric} with all guardrails passing"
            elif rel_imp >= thresh:
                decision = "PROMOTED"
                reason = f"verified_lift ({rel_imp:+.2%}) >= {thresh:.2%} on {hierarchy.primary_metric}"
            else:
                decision = "KILLED"
                reason = f"insufficient_lift ({rel_imp:+.2%}) < {thresh:.2%} on {hierarchy.primary_metric}"

        verdict = {
            "bet_id": bet_id,
            "variant_id": bet["variant_id"],
            "decision": decision,
            "reason": reason,
            "relative_improvement": rel_imp,
            "candidate_samples": cand_agg["sample_count"],
            "baseline_samples": base_agg["sample_count"],
            "candidate_eval": cand_eval,
            "evaluated_at": ts,
        }
        if decision != "EXTEND":
            with self._lock, self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute(
                        "UPDATE autonomous_bets SET status = ?, verdict_json = ?, resolved_at = ? WHERE bet_id = ?",
                        (decision, json.dumps(verdict, ensure_ascii=False), ts, bet_id),
                    )
                    conn.execute("COMMIT;")
                except BaseException:
                    conn.execute("ROLLBACK;")
                    raise
        return verdict

    def apply_promoted_strategy(
        self,
        mission_id: str,
        *,
        winning_variant: str,
        strategy_patch: Mapping[str, Any],
        baseline_metric: Optional[float] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        m = self.get_mission(mission_id)
        if m is None:
            raise KeyError(f"Unknown mission: {mission_id!r}")
        ts = float(now if now is not None else time.time())
        prev_variant = str(m["active_variant"])
        prev_strategy = dict(m["active_strategy"])
        merged = dict(prev_strategy)
        clean_patch, _ = DEFAULT_SECRET_REDACTOR.redact_structure(dict(strategy_patch))
        if isinstance(clean_patch, dict):
            merged.update(clean_patch)
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    UPDATE infinite_missions
                    SET previous_variant = ?,
                        previous_strategy_json = ?,
                        promoted_at = ?,
                        promotion_baseline_metric = ?,
                        active_variant = ?,
                        active_strategy_json = ?,
                        updated_at = ?
                    WHERE mission_id = ?
                    """,
                    (
                        prev_variant,
                        json.dumps(prev_strategy, ensure_ascii=False),
                        ts,
                        baseline_metric,
                        winning_variant,
                        json.dumps(merged, ensure_ascii=False),
                        ts,
                        mission_id,
                    ),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
        return {
            "ok": True,
            "active_variant": winning_variant,
            "previous_variant": prev_variant,
            "active_strategy": merged,
        }

    def rollback_active_strategy(
        self,
        mission_id: str,
        *,
        reason: str,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Canary auto-rollback reverting `active_variant` and `active_strategy` to `previous_*`."""
        m = self.get_mission(mission_id)
        if m is None:
            raise KeyError(f"Unknown mission: {mission_id!r}")
        prev_var = str(m.get("previous_variant") or "").strip()
        if not prev_var:
            return {"ok": False, "rolled_back": False, "reason": "no_previous_variant_recorded"}
        ts = float(now if now is not None else time.time())
        rolled_from = str(m["active_variant"])
        prev_strat = dict(m.get("previous_strategy") or {})
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    UPDATE infinite_missions
                    SET active_variant = ?,
                        active_strategy_json = ?,
                        previous_variant = '',
                        previous_strategy_json = '{}',
                        promoted_at = 0.0,
                        promotion_baseline_metric = NULL,
                        updated_at = ?
                    WHERE mission_id = ?
                    """,
                    (prev_var, json.dumps(prev_strat, ensure_ascii=False), ts, mission_id),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
        return {
            "ok": True,
            "rolled_back": True,
            "from_variant": rolled_from,
            "restored_variant": prev_var,
            "restored_strategy": prev_strat,
            "reason": reason,
            "rolled_back_at": ts,
        }

    def record_supervisor_cycle(
        self,
        mission_id: str,
        *,
        trace_id: str,
        verdicts: Sequence[Mapping[str, Any]],
        promotions: Sequence[Mapping[str, Any]],
        new_bets: Sequence[Mapping[str, Any]],
        next_wake_at: float,
        next_delay_s: float,
        next_wake_reason: str,
        now: float,
    ) -> str:
        cid = f"cyc-{uuid.uuid4().hex[:10]}"
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO supervisor_cycles (
                        cycle_id, mission_id, trace_id, verdicts_json, promotions_json,
                        new_bets_json, next_wake_at, next_wake_reason, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cid,
                        mission_id,
                        trace_id,
                        json.dumps(list(verdicts), ensure_ascii=False),
                        json.dumps(list(promotions), ensure_ascii=False),
                        json.dumps(list(new_bets), ensure_ascii=False),
                        next_wake_at,
                        next_wake_reason,
                        now,
                    ),
                )
                conn.execute(
                    """
                    UPDATE infinite_missions
                    SET cycle_count = cycle_count + 1,
                        last_wake_at = ?,
                        last_delay_s = ?,
                        next_wake_at = ?,
                        last_wake_reason = ?,
                        updated_at = ?
                    WHERE mission_id = ?
                    """,
                    (now, next_delay_s, next_wake_at, next_wake_reason, now, mission_id),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
        return cid

    def mission_report(self, mission_id: str) -> Dict[str, Any]:
        m = self.get_mission(mission_id)
        if m is None:
            raise KeyError(f"Unknown mission: {mission_id!r}")
        hierarchy = MetricHierarchy.from_dict(m["hierarchy"])
        active_agg = self.aggregate_outcomes(mission_id, variant_id=m["active_variant"])
        all_agg = self.aggregate_outcomes(mission_id)
        bets = self.list_bets(mission_id)
        with self._lock, self._connect() as conn:
            cycles = conn.execute(
                "SELECT cycle_id, trace_id, next_wake_at, next_wake_reason, created_at FROM supervisor_cycles WHERE mission_id = ? ORDER BY created_at DESC LIMIT 10",
                (mission_id,),
            ).fetchall()
        return {
            "ok": True,
            "mission": m,
            "active_variant_eval": hierarchy.evaluate(active_agg["means"]),
            "active_variant_outcomes": active_agg,
            "total_outcomes": all_agg["sample_count"],
            "bets_summary": {
                "total": len(bets),
                "open": sum(1 for b in bets if b["status"] == "OPEN"),
                "promoted": sum(1 for b in bets if b["status"] in ("PROMOTED", "DOUBLE_DOWN")),
                "killed": sum(1 for b in bets if b["status"] == "KILLED"),
            },
            "recent_bets": bets[:10],
            "recent_cycles": [dict(c) for c in cycles],
        }


class SupervisorOptimizerLoop:
    """Two-Speed Slow-Path Meta-Supervisor over Fast-Path execution outcomes.

    Enforces:
      - `ConstitutionSealGuard`: no self-modification may write into sealed `constitution/` or `eval/` zones.
      - Mission USD budget cap + `HomeostasisGovernor` health gate.
      - OpenTelemetry `OmniTracer` instrumentation per supervision cycle.
      - Dynamic self-scheduled wakeup (`AdaptiveWakePolicy`).
    """

    def __init__(
        self,
        store: InfiniteMissionStore,
        *,
        seal_guard: Optional[ConstitutionSealGuard] = None,
        homeostasis: Optional[HomeostasisGovernor] = None,
    ) -> None:
        self.store = store
        self.seal_guard = seal_guard
        self.homeostasis = homeostasis

    def _validate_mutation_constitution(self, mutation_spec: Mapping[str, Any]) -> None:
        if self.seal_guard is None:
            return
        for key in ("target_path", "skill_path", "file_path", "path"):
            raw = mutation_spec.get(key)
            if raw:
                self.seal_guard.assert_write_allowed(Path(str(raw)), actor="infinite_supervisor")

    def run_cycle(
        self,
        mission_id: str,
        *,
        now: Optional[float] = None,
        strategist_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        mutator_fn: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]] = None,
        check_host_health: bool = False,
    ) -> Dict[str, Any]:
        """Run one asynchronous Meta-Supervisor cycle for `mission_id`."""
        ts = float(now if now is not None else time.time())
        mission = self.store.get_mission(mission_id)
        if mission is None:
            return {"ok": False, "error": f"Unknown infinite mission: {mission_id!r}"}
        if mission["status"] != "ACTIVE":
            return {"ok": False, "skipped": True, "reason": f"mission_status_{mission['status'].lower()}"}

        if check_host_health and self.homeostasis is not None:
            snap = self.homeostasis.sample()
            if not snap.healthy:
                return {"ok": False, "skipped": True, "reason": "unhealthy_host", "warnings": snap.warnings}

        if mission["budget_usd_cap"] > 0 and mission["budget_usd_spent"] >= mission["budget_usd_cap"]:
            self.store.set_mission_status(mission_id, "HALTED")
            return {
                "ok": False,
                "halted": True,
                "reason": "mission_budget_cap_reached",
                "budget_usd_spent": mission["budget_usd_spent"],
                "budget_usd_cap": mission["budget_usd_cap"],
            }

        tracer = OmniTracer(service_name="omni-executor", service_version="16.2.0")
        verdicts: List[Dict[str, Any]] = []
        promotions: List[Dict[str, Any]] = []
        blocked_mutations: List[Dict[str, Any]] = []
        new_bets: List[Dict[str, Any]] = []
        canary_rollback: Optional[Dict[str, Any]] = None

        with tracer.start_span("infinite.supervisor.cycle", {"mission_id": mission_id, "cycle": mission["cycle_count"] + 1}):
            hierarchy = MetricHierarchy.from_dict(mission["hierarchy"])
            since_last = float(mission["last_wake_at"])
            fresh_agg = self.store.aggregate_outcomes(mission_id, since_ts=since_last)
            active_agg = self.store.aggregate_outcomes(mission_id, variant_id=mission["active_variant"])
            active_eval = hierarchy.evaluate(active_agg["means"])

            # 0. Canary Auto-Rollback Gate: if a promoted variant degrades post-promotion, revert automatically!
            promoted_at = float(mission.get("promoted_at") or 0.0)
            prev_var = str(mission.get("previous_variant") or "").strip()
            if promoted_at > 0.0 and prev_var:
                canary_agg = self.store.aggregate_outcomes(
                    mission_id,
                    variant_id=mission["active_variant"],
                    since_ts=promoted_at,
                )
                if canary_agg["sample_count"] >= 2:
                    canary_eval = hierarchy.evaluate(canary_agg["means"])
                    base_ref = mission.get("promotion_baseline_metric")
                    degraded = False
                    rb_reason = ""
                    if not canary_eval["guardrails_passed"]:
                        degraded = True
                        rb_reason = f"canary_guardrail_violated: {canary_eval['guardrail_violations']}"
                    elif base_ref is not None:
                        rel_delta = hierarchy.improvement_ratio(float(base_ref), float(canary_eval["primary_value"]))
                        if rel_delta <= -0.10:
                            degraded = True
                            rb_reason = (
                                f"canary_primary_metric_regression ({rel_delta:+.2%}) "
                                f"on {hierarchy.primary_metric} ({canary_eval['primary_value']} vs baseline {base_ref})"
                            )
                    if degraded:
                        with tracer.start_span("infinite.canary.rollback", {"mission_id": mission_id, "reason": rb_reason[:200]}):
                            canary_rollback = self.store.rollback_active_strategy(mission_id, reason=rb_reason, now=ts)
                        refreshed = self.store.get_mission(mission_id)
                        if refreshed is not None:
                            mission = refreshed
                            active_agg = self.store.aggregate_outcomes(mission_id, variant_id=mission["active_variant"])
                            active_eval = hierarchy.evaluate(active_agg["means"])

            # 1. Evaluate all OPEN bets
            open_bets = self.store.list_bets(mission_id, status="OPEN")
            remaining_open_evals: List[float] = []
            for bet in open_bets:
                with tracer.start_span("infinite.bet.evaluate", {"bet_id": bet["bet_id"], "variant": bet["variant_id"]}) as b_sp:
                    v = self.store.evaluate_bet(bet["bet_id"], now=ts)
                    b_sp.set_attribute("decision", v["decision"])
                    verdicts.append(v)
                if v["decision"] in ("PROMOTED", "DOUBLE_DOWN"):
                    mut_spec = bet.get("mutation_spec") or {}
                    try:
                        self._validate_mutation_constitution(mut_spec)
                        mut_result: Dict[str, Any] = {"applied": True}
                        if mutator_fn is not None:
                            mut_result = dict(mutator_fn(bet, v))
                        raw_patch = mut_spec.get("strategy_patch")
                        strat_patch: Dict[str, Any] = raw_patch if isinstance(raw_patch, dict) else dict(mut_spec)
                        base_agg_ref = self.store.aggregate_outcomes(mission_id, variant_id=bet["baseline_variant_id"])
                        base_metric_ref = base_agg_ref["means"].get(hierarchy.primary_metric)
                        self.store.apply_promoted_strategy(
                            mission_id,
                            winning_variant=bet["variant_id"],
                            strategy_patch=strat_patch,
                            baseline_metric=float(base_metric_ref) if base_metric_ref is not None else None,
                            now=ts,
                        )
                        promotions.append({
                            "bet_id": bet["bet_id"],
                            "variant_id": bet["variant_id"],
                            "decision": v["decision"],
                            "relative_improvement": v["relative_improvement"],
                            "mutation_result": mut_result,
                        })
                    except ConstitutionalViolationError as exc:
                        blocked_mutations.append({
                            "bet_id": bet["bet_id"],
                            "blocked_by_constitution": True,
                            "error": str(exc),
                        })
                elif v["decision"] == "EXTEND" and bet["eval_after_at"] > ts:
                    remaining_open_evals.append(float(bet["eval_after_at"]))

            # 2. Optional Slow-Path Strategist (frontier LLM or custom planner) proposes new bets & wakeup
            req_delay: Optional[float] = None
            req_reason = ""
            if strategist_fn is not None:
                with tracer.start_span("infinite.strategist.plan", {"mission_id": mission_id}):
                    ctx = {
                        "mission": self.store.get_mission(mission_id),
                        "active_eval": active_eval,
                        "fresh_outcomes": fresh_agg,
                        "verdicts": verdicts,
                        "promotions": promotions,
                    }
                    plan = strategist_fn(ctx) or {}
                if plan.get("next_wake_in_s") is not None:
                    req_delay = float(plan["next_wake_in_s"])
                    req_reason = str(plan.get("next_wake_reason") or "strategist_self_scheduled")
                for b_spec in plan.get("propose_bets") or []:
                    if not isinstance(b_spec, dict) or not b_spec.get("variant_id"):
                        continue
                    created = self.store.propose_bet(
                        mission_id,
                        hypothesis=str(b_spec.get("hypothesis", "Autonomous strategy optimization")),
                        variant_id=str(b_spec["variant_id"]),
                        mutation_spec=b_spec.get("mutation_spec") if isinstance(b_spec.get("mutation_spec"), dict) else {},
                        allocated_budget_usd=float(b_spec.get("allocated_budget_usd", 1.0)),
                        min_samples=int(b_spec.get("min_samples", 3)),
                        promote_threshold=float(b_spec.get("promote_threshold", 0.05)),
                        eval_after_s=float(b_spec.get("eval_after_s", 0.0)),
                        now=ts,
                    )
                    new_bets.append(created)
                    if created["eval_after_at"] > ts:
                        remaining_open_evals.append(float(created["eval_after_at"]))

            # 3. Self-Scheduled Dynamic Wakeup
            any_gr_violation = (
                (not active_eval["guardrails_passed"])
                or (canary_rollback is not None)
                or any(
                    v["decision"] == "KILLED" and str(v.get("reason", "")).startswith("guardrail_violated")
                    for v in verdicts
                )
            )
            wake = AdaptiveWakePolicy.decide_next_wake(
                now=ts,
                min_interval_s=mission["min_interval_s"],
                max_interval_s=mission["max_interval_s"],
                previous_delay_s=mission["last_delay_s"],
                guardrail_violated=any_gr_violation,
                target_reached=bool(active_eval["target_reached"]),
                new_outcomes_count=int(fresh_agg["sample_count"]),
                next_bet_eval_at=min(remaining_open_evals) if remaining_open_evals else None,
                requested_delay_s=req_delay,
                requested_reason=req_reason,
            )

            cycle_id = self.store.record_supervisor_cycle(
                mission_id,
                trace_id=tracer.trace_id,
                verdicts=verdicts,
                promotions=promotions,
                new_bets=[{"bet_id": b["bet_id"], "variant_id": b["variant_id"]} for b in new_bets],
                next_wake_at=wake["next_wake_at"],
                next_delay_s=wake["delay_s"],
                next_wake_reason=wake["reason"],
                now=ts,
            )

        return {
            "ok": True,
            "cycle_id": cycle_id,
            "mission_id": mission_id,
            "otel_trace_id": tracer.trace_id,
            "otel_spans_count": tracer.summary()["span_count"],
            "active_eval": active_eval,
            "fresh_outcomes_count": fresh_agg["sample_count"],
            "verdicts": verdicts,
            "promotions": promotions,
            "canary_rollback": canary_rollback,
            "blocked_mutations": blocked_mutations,
            "new_bets": new_bets,
            "next_wake": wake,
        }

    def run_due_cycles(
        self,
        *,
        now: Optional[float] = None,
        strategist_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        mutator_fn: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        ts = float(now if now is not None else time.time())
        due = self.store.list_due_missions(now=ts)
        results: List[Dict[str, Any]] = []
        for m in due:
            results.append(
                self.run_cycle(
                    m["mission_id"],
                    now=ts,
                    strategist_fn=strategist_fn,
                    mutator_fn=mutator_fn,
                )
            )
        return {"ok": True, "due_count": len(due), "cycles": results}

    def serve(
        self,
        *,
        poll_interval_s: float = 5.0,
        max_cycles: Optional[int] = None,
        strategist_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        mutator_fn: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Run a continuous background Meta-Supervisor loop waking due missions dynamically."""
        polls = 0
        total_executed = 0
        history: List[Dict[str, Any]] = []
        sleep_s = max(0.05, float(poll_interval_s))
        while max_cycles is None or polls < int(max_cycles):
            polls += 1
            batch = self.run_due_cycles(strategist_fn=strategist_fn, mutator_fn=mutator_fn)
            total_executed += int(batch["due_count"])
            history.append(batch)
            if max_cycles is not None and polls >= int(max_cycles):
                break
            time.sleep(sleep_s)
        return {
            "ok": True,
            "polls": polls,
            "missions_cycled": total_executed,
            "batches": history[-10:],
        }


def _parse_json_from_llm_text(text: str) -> Dict[str, Any]:
    raw = (text or "").strip()
    if not raw:
        return {}
    if raw.startswith("```"):
        raw = raw.split("\n", 1)[-1]
        if raw.endswith("```"):
            raw = raw[:-3].strip()
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        start = raw.find("{")
        end = raw.rfind("}")
        if start != -1 and end > start:
            try:
                parsed2 = json.loads(raw[start : end + 1])
                return parsed2 if isinstance(parsed2, dict) else {}
            except json.JSONDecodeError:
                return {}
        return {}


def build_llm_strategist(
    llm_client: Any,
    *,
    prefer_provider: Optional[str] = None,
    max_bets_per_cycle: int = 2,
) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """Build a Slow-Path Meta-Supervisor `strategist_fn` powered by any `LLMClient`-compatible object."""
    sys_prompt = (
        "You are an autonomous Meta-Supervisor optimizing a continuous mission under hard guardrails. "
        "Respond ONLY with a single JSON object containing optional keys:\n"
        '{"next_wake_in_s": <number>, "next_wake_reason": "<short reason>", '
        '"propose_bets": [{"hypothesis": "...", "variant_id": "v_...", '
        '"mutation_spec": {"strategy_patch": {...}}, "allocated_budget_usd": 1.0, '
        '"min_samples": 3, "promote_threshold": 0.05, "eval_after_s": 300}]}\n'
        "Propose at most 2 concise, falsifiable bets. Never violate mission guardrails or budget."
    )

    def _strategist(ctx: Dict[str, Any]) -> Dict[str, Any]:
        payload_txt = json.dumps(ctx, ensure_ascii=False, default=str)[:8000]
        messages = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": f"MISSION TELEMETRY SNAPSHOT:\n{payload_txt}"},
        ]
        try:
            resp = llm_client.chat(
                messages,
                max_tokens=900,
                temperature=0.2,
                json_mode=True,
                prefer=prefer_provider,
            )
        except TypeError:
            resp = llm_client.chat(messages)
        plan = _parse_json_from_llm_text(str(getattr(resp, "text", "")))
        raw_bets = plan.get("propose_bets")
        if isinstance(raw_bets, list):
            plan["propose_bets"] = [b for b in raw_bets if isinstance(b, dict)][:max_bets_per_cycle]
        return plan

    return _strategist


__all__ = [
    "AdaptiveWakePolicy",
    "InfiniteMissionStore",
    "MetricHierarchy",
    "MetricSpec",
    "SupervisorOptimizerLoop",
    "build_llm_strategist",
]
