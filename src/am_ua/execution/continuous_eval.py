"""Continuous Evaluation Harness for Terminal-Bench & SWE-bench (`am_ua.execution.continuous_eval`, v16.4.0).

Industrial-grade, zero-dependency evaluation engine providing:
  1. Isolated per-task workspaces (with genuine git commits, `git apply` hidden `test_patch`,
     and SHA-256 anti-tamper protection over visible/baseline tests).
  2. Multi-mode execution:
       - `agent`         : live `AgentLoop` + `LLMClient` (or injected LLM) blind evaluation
       - `oracle`        : deterministic self-qualification using reference solutions (must pass 100%)
       - `baseline_noop` : zero-edit anti-vacuity probe (must fail 100%)
       - `custom`        : user-supplied `solver_fn(workspace, task)` callback
  3. Parallel worker pool (`ThreadPoolExecutor`), crash-safe resumable runs, hard USD budget cap,
     per-task cooperative cancellation (`MissionSteeringChannel`), and live OpenTelemetry tracing.
  4. Durable longitudinal SQLite-WAL store (`ContinuousEvalStore`) tracking runs by git commit,
     unbiased `pass@k` (Chen et al.), latency p50/p95, token/USD efficiency, failure taxonomy,
     head-to-head run comparisons, McNemar discordant counts, statistical Regression Gate,
     Markdown scorecard rendering, and official SWE-bench `predictions.json` export.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
import uuid

from am_ua.cognition.llm_pricing_and_specs import estimate_cost_usd
from am_ua.contracts.contracts import default_repo_root, resolve_omni_temp_dir
from am_ua.execution.agent_events import MissionSteeringChannel
from am_ua.execution.eval_task_packs import (
    EvalTaskSpec,
    get_builtin_suite,
    load_external_dataset_tasks,
    materialise_task_workspace,
)
from am_ua.execution.hermetic_sandbox_bridge import (
    HermeticSandboxBridge,
    SANDBOX_POLICY_HOST_ALLOWED,
    SANDBOX_POLICY_PREFER_ISOLATED,
    SANDBOX_POLICY_STRICT,
    SandboxIsolationRequiredError,
)
from am_ua.execution.otel_tracing import OmniTracer
from am_ua.execution.swebench_harness import SWEBenchHarness
from am_ua.governance.seal_guard import ConstitutionSealGuard, ConstitutionalViolationError


FAILURE_RESOLVED = "RESOLVED"
FAILURE_TEST_FAIL = "TEST_FAIL"
FAILURE_NO_PATCH = "NO_PATCH"
FAILURE_ANTI_TAMPER = "ANTI_TAMPER_VIOLATION"
FAILURE_TIMEOUT = "TIMEOUT"
FAILURE_BUDGET = "BUDGET_EXHAUSTED"
FAILURE_LLM_UNAVAILABLE = "LLM_UNAVAILABLE"
FAILURE_CANCELLED = "CANCELLED"
FAILURE_INFRA = "INFRA_ERROR"
FAILURE_SANDBOX_BLOCKED = "SANDBOX_ISOLATION_REQUIRED"

ALL_FAILURE_CATEGORIES: Tuple[str, ...] = (
    FAILURE_RESOLVED,
    FAILURE_TEST_FAIL,
    FAILURE_NO_PATCH,
    FAILURE_ANTI_TAMPER,
    FAILURE_TIMEOUT,
    FAILURE_BUDGET,
    FAILURE_LLM_UNAVAILABLE,
    FAILURE_CANCELLED,
    FAILURE_INFRA,
    FAILURE_SANDBOX_BLOCKED,
)

FREE_TIER_PROVIDERS: Set[str] = {"groq", "ollama", "cerebras", "sambanova", "nvidia"}


def compute_pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased Chen et al. (2021) pass@k estimator: 1 - C(n-c, k) / C(n, k)."""
    if n <= 0 or k <= 0:
        return 0.0
    eff_k = min(k, n)
    if c <= 0:
        return 0.0
    if n - c < eff_k:
        return 1.0
    return round(1.0 - (math.comb(n - c, eff_k) / math.comb(n, eff_k)), 6)


def compute_percentile(values: Sequence[float], q: float) -> float:
    """Compute linear-interpolated percentile `q` in [0.0, 100.0]."""
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return round(ordered[0], 4)
    pos = (max(0.0, min(100.0, float(q))) / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return round(ordered[lo], 4)
    frac = pos - lo
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * frac, 4)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _detect_git_meta(repo_root: Path) -> Tuple[str, str]:
    commit = ""
    branch = ""
    try:
        p1 = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if p1.returncode == 0:
            commit = p1.stdout.strip()
        p2 = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if p2.returncode == 0:
            branch = p2.stdout.strip()
    except Exception:
        pass
    return commit, branch


def _resolve_python_cmd(template: str, python_exe: str) -> str:
    return template.replace("{PYTHON}", python_exe)


def _classify_failure(
    *,
    passed: bool,
    anti_tamper_ok: bool,
    model_patch: str,
    suite: str,
    agent_status: str,
    stop_reason: str,
    infra_error: str,
    timed_out: bool,
) -> str:
    if passed:
        return FAILURE_RESOLVED
    if not anti_tamper_ok:
        return FAILURE_ANTI_TAMPER
    if "SANDBOX_ISOLATION_REQUIRED" in (infra_error or ""):
        return FAILURE_SANDBOX_BLOCKED
    if infra_error:
        return FAILURE_INFRA
    sr_low = (stop_reason or "").lower()
    st_up = (agent_status or "").upper()
    if timed_out or "timeout" in sr_low or "wall" in sr_low:
        return FAILURE_TIMEOUT
    if "cancel" in sr_low:
        return FAILURE_CANCELLED
    if "budget" in sr_low or "BUDGET" in st_up:
        return FAILURE_BUDGET
    if "llm_unavailable" in sr_low or "no_llm" in sr_low:
        return FAILURE_LLM_UNAVAILABLE
    if suite == "swebench" and not model_patch.strip():
        return FAILURE_NO_PATCH
    return FAILURE_TEST_FAIL


@dataclass
class EvalTaskOutcome:
    """Single evaluated `(task_id, attempt_idx)` outcome record."""

    run_id: str
    task_id: str
    attempt_idx: int
    suite: str
    category: str
    difficulty: str
    passed: bool
    resolved: bool
    failure_category: str
    anti_tamper_ok: bool = True
    tampered_files: List[str] = field(default_factory=list)
    fail_to_pass_ok: bool = False
    pass_to_pass_ok: bool = True
    turns: int = 0
    llm_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    elapsed_s: float = 0.0
    model_patch: str = ""
    agent_status: str = ""
    stop_reason: str = ""
    verifier_tail: str = ""
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RegressionGatePolicy:
    """Thresholds enforced by CI/nightly regression gating."""

    min_pass_at_1: Optional[float] = None
    max_pass_rate_drop: float = 0.05
    max_cost_regression_ratio: float = 1.50
    max_p95_latency_regression_ratio: float = 2.00
    max_anti_tamper_violations: int = 0
    max_infra_error_rate: float = 0.05


@dataclass
class RegressionGateResult:
    """Verdict returned by `ContinuousEvalStore.evaluate_regression_gate`."""

    passed: bool
    candidate_run_id: str
    baseline_run_id: Optional[str]
    reasons: List[str] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    comparison: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def summarize_outcomes(
    outcomes: Sequence[EvalTaskOutcome],
    *,
    attempts_per_task: int = 1,
) -> Dict[str, Any]:
    """Aggregate outcomes into pass@1, unbiased pass@k, latency p50/p95, cost, tokens, and failure taxonomy."""
    by_task: Dict[str, List[EvalTaskOutcome]] = {}
    for o in outcomes:
        by_task.setdefault(o.task_id, []).append(o)

    task_count = len(by_task)
    attempt_count = len(outcomes)
    passed_attempts = sum(1 for o in outcomes if o.passed)
    resolved_tasks = sum(1 for grp in by_task.values() if any(x.passed for x in grp))

    pass_at_1_vals = [
        compute_pass_at_k(len(grp), sum(1 for x in grp if x.passed), 1)
        for grp in by_task.values()
    ]
    k_eff = max(1, int(attempts_per_task))
    pass_at_k_vals = [
        compute_pass_at_k(len(grp), sum(1 for x in grp if x.passed), k_eff)
        for grp in by_task.values()
    ]

    pass_at_1 = round(sum(pass_at_1_vals) / max(1, task_count), 4) if task_count else 0.0
    pass_at_k = round(sum(pass_at_k_vals) / max(1, task_count), 4) if task_count else 0.0

    latencies = [float(o.elapsed_s) for o in outcomes]
    total_cost = round(sum(float(o.cost_usd) for o in outcomes), 6)
    total_prompt_tok = sum(int(o.prompt_tokens) for o in outcomes)
    total_comp_tok = sum(int(o.completion_tokens) for o in outcomes)
    total_tokens = total_prompt_tok + total_comp_tok
    total_turns = sum(int(o.turns) for o in outcomes)
    total_llm_calls = sum(int(o.llm_calls) for o in outcomes)
    tamper_violations = sum(1 for o in outcomes if not o.anti_tamper_ok)

    taxonomy: Dict[str, int] = {cat: 0 for cat in ALL_FAILURE_CATEGORIES}
    for o in outcomes:
        taxonomy[o.failure_category] = taxonomy.get(o.failure_category, 0) + 1

    infra_rate = round(taxonomy.get(FAILURE_INFRA, 0) / max(1, attempt_count), 4) if attempt_count else 0.0

    def _slice_stats(rows: Sequence[EvalTaskOutcome]) -> Dict[str, Any]:
        sub_tasks: Dict[str, List[EvalTaskOutcome]] = {}
        for r in rows:
            sub_tasks.setdefault(r.task_id, []).append(r)
        sub_p1 = [
            compute_pass_at_k(len(g), sum(1 for x in g if x.passed), 1)
            for g in sub_tasks.values()
        ]
        return {
            "tasks": len(sub_tasks),
            "attempts": len(rows),
            "passed_attempts": sum(1 for r in rows if r.passed),
            "pass_at_1": round(sum(sub_p1) / max(1, len(sub_p1)), 4) if sub_p1 else 0.0,
            "avg_elapsed_s": round(sum(r.elapsed_s for r in rows) / max(1, len(rows)), 3) if rows else 0.0,
            "cost_usd": round(sum(r.cost_usd for r in rows), 6),
        }

    suites = sorted({o.suite for o in outcomes})
    difficulties = sorted({o.difficulty for o in outcomes})
    by_suite = {s: _slice_stats([o for o in outcomes if o.suite == s]) for s in suites}
    by_difficulty = {d: _slice_stats([o for o in outcomes if o.difficulty == d]) for d in difficulties}

    return {
        "tasks_evaluated": task_count,
        "attempts_evaluated": attempt_count,
        "passed_attempts": passed_attempts,
        "resolved_tasks": resolved_tasks,
        "pass_at_1": pass_at_1,
        f"pass_at_{k_eff}": pass_at_k,
        "pass_at_k_label": f"pass@{k_eff}",
        "pass_at_k": pass_at_k,
        "p50_latency_s": compute_percentile(latencies, 50.0),
        "p95_latency_s": compute_percentile(latencies, 95.0),
        "total_elapsed_s": round(sum(latencies), 3),
        "avg_turns": round(total_turns / max(1, attempt_count), 2) if attempt_count else 0.0,
        "total_llm_calls": total_llm_calls,
        "total_prompt_tokens": total_prompt_tok,
        "total_completion_tokens": total_comp_tok,
        "total_tokens": total_tokens,
        "tokens_per_resolved": round(total_tokens / max(1, passed_attempts), 1) if passed_attempts else None,
        "total_cost_usd": total_cost,
        "cost_per_resolved_usd": round(total_cost / max(1, passed_attempts), 6) if passed_attempts else None,
        "anti_tamper_violations": tamper_violations,
        "infra_error_rate": infra_rate,
        "failure_taxonomy": taxonomy,
        "by_suite": by_suite,
        "by_difficulty": by_difficulty,
    }


class ContinuousEvalStore:
    """Durable SQLite-WAL longitudinal leaderboard & regression history store."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000;")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS eval_runs (
                    run_id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    suite TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    workflow TEXT NOT NULL,
                    git_commit TEXT NOT NULL,
                    git_branch TEXT NOT NULL,
                    os_platform TEXT NOT NULL,
                    python_version TEXT NOT NULL,
                    attempts_per_task INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'RUNNING',
                    created_at REAL NOT NULL,
                    completed_at REAL,
                    summary_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS eval_outcomes (
                    run_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    attempt_idx INTEGER NOT NULL,
                    suite TEXT NOT NULL,
                    category TEXT NOT NULL,
                    difficulty TEXT NOT NULL,
                    passed INTEGER NOT NULL,
                    resolved INTEGER NOT NULL,
                    failure_category TEXT NOT NULL,
                    anti_tamper_ok INTEGER NOT NULL,
                    tampered_files_json TEXT NOT NULL DEFAULT '[]',
                    fail_to_pass_ok INTEGER NOT NULL DEFAULT 0,
                    pass_to_pass_ok INTEGER NOT NULL DEFAULT 1,
                    turns INTEGER NOT NULL DEFAULT 0,
                    llm_calls INTEGER NOT NULL DEFAULT 0,
                    prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0.0,
                    elapsed_s REAL NOT NULL DEFAULT 0.0,
                    model_patch TEXT NOT NULL DEFAULT '',
                    agent_status TEXT NOT NULL DEFAULT '',
                    stop_reason TEXT NOT NULL DEFAULT '',
                    verifier_tail TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    PRIMARY KEY (run_id, task_id, attempt_idx),
                    FOREIGN KEY (run_id) REFERENCES eval_runs(run_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_eval_runs_created ON eval_runs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_eval_outcomes_run ON eval_outcomes(run_id);
                """
            )

    def create_run(
        self,
        *,
        run_id: Optional[str] = None,
        label: str = "eval",
        suite: str = "all",
        mode: str = "agent",
        provider: str = "groq",
        model: str = "",
        workflow: str = "react",
        git_commit: str = "",
        git_branch: str = "",
        attempts_per_task: int = 1,
    ) -> Dict[str, Any]:
        rid = run_id or f"eval_{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO eval_runs (
                    run_id, label, suite, mode, provider, model, workflow,
                    git_commit, git_branch, os_platform, python_version,
                    attempts_per_task, status, created_at, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'RUNNING', ?, '{}')
                """,
                (
                    rid,
                    label,
                    suite,
                    mode,
                    provider,
                    model,
                    workflow,
                    git_commit,
                    git_branch,
                    platform.platform(),
                    platform.python_version(),
                    max(1, int(attempts_per_task)),
                    now,
                ),
            )
        rec = self.get_run(rid)
        assert rec is not None
        return rec

    def record_outcome(self, outcome: EvalTaskOutcome) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO eval_outcomes (
                    run_id, task_id, attempt_idx, suite, category, difficulty,
                    passed, resolved, failure_category, anti_tamper_ok, tampered_files_json,
                    fail_to_pass_ok, pass_to_pass_ok, turns, llm_calls,
                    prompt_tokens, completion_tokens, cost_usd, elapsed_s,
                    model_patch, agent_status, stop_reason, verifier_tail, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    outcome.run_id,
                    outcome.task_id,
                    int(outcome.attempt_idx),
                    outcome.suite,
                    outcome.category,
                    outcome.difficulty,
                    1 if outcome.passed else 0,
                    1 if outcome.resolved else 0,
                    outcome.failure_category,
                    1 if outcome.anti_tamper_ok else 0,
                    json.dumps(outcome.tampered_files, ensure_ascii=False),
                    1 if outcome.fail_to_pass_ok else 0,
                    1 if outcome.pass_to_pass_ok else 0,
                    int(outcome.turns),
                    int(outcome.llm_calls),
                    int(outcome.prompt_tokens),
                    int(outcome.completion_tokens),
                    float(outcome.cost_usd),
                    float(outcome.elapsed_s),
                    outcome.model_patch,
                    outcome.agent_status,
                    outcome.stop_reason,
                    outcome.verifier_tail,
                    float(outcome.created_at),
                ),
            )

    def completed_keys(self, run_id: str) -> Set[Tuple[str, int]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT task_id, attempt_idx FROM eval_outcomes WHERE run_id = ?",
                (run_id,),
            ).fetchall()
        return {(str(r["task_id"]), int(r["attempt_idx"])) for r in rows}

    def get_outcomes(self, run_id: str) -> List[EvalTaskOutcome]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM eval_outcomes WHERE run_id = ? ORDER BY task_id, attempt_idx",
                (run_id,),
            ).fetchall()
        out: List[EvalTaskOutcome] = []
        for r in rows:
            out.append(
                EvalTaskOutcome(
                    run_id=str(r["run_id"]),
                    task_id=str(r["task_id"]),
                    attempt_idx=int(r["attempt_idx"]),
                    suite=str(r["suite"]),
                    category=str(r["category"]),
                    difficulty=str(r["difficulty"]),
                    passed=bool(r["passed"]),
                    resolved=bool(r["resolved"]),
                    failure_category=str(r["failure_category"]),
                    anti_tamper_ok=bool(r["anti_tamper_ok"]),
                    tampered_files=list(json.loads(str(r["tampered_files_json"] or "[]"))),
                    fail_to_pass_ok=bool(r["fail_to_pass_ok"]),
                    pass_to_pass_ok=bool(r["pass_to_pass_ok"]),
                    turns=int(r["turns"]),
                    llm_calls=int(r["llm_calls"]),
                    prompt_tokens=int(r["prompt_tokens"]),
                    completion_tokens=int(r["completion_tokens"]),
                    cost_usd=float(r["cost_usd"]),
                    elapsed_s=float(r["elapsed_s"]),
                    model_patch=str(r["model_patch"]),
                    agent_status=str(r["agent_status"]),
                    stop_reason=str(r["stop_reason"]),
                    verifier_tail=str(r["verifier_tail"]),
                    created_at=float(r["created_at"]),
                )
            )
        return out

    def finalize_run(self, run_id: str, *, status: str = "COMPLETED") -> Dict[str, Any]:
        run_rec = self.get_run(run_id)
        if run_rec is None:
            raise KeyError(f"Unknown eval run_id: {run_id!r}")
        outcomes = self.get_outcomes(run_id)
        summary = summarize_outcomes(outcomes, attempts_per_task=int(run_rec["attempts_per_task"]))
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE eval_runs SET status = ?, completed_at = ?, summary_json = ? WHERE run_id = ?",
                (status, now, json.dumps(summary, ensure_ascii=False), run_id),
            )
        updated = self.get_run(run_id)
        assert updated is not None
        return updated

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["summary"] = json.loads(str(d.pop("summary_json", "{}") or "{}"))
        return d

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM eval_runs WHERE run_id = ?", (run_id,)).fetchone()
        return self._row_to_run(row) if row is not None else None

    def list_runs(self, *, suite: Optional[str] = None, mode: Optional[str] = None, limit: int = 20) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if suite:
            clauses.append("suite = ?")
            params.append(suite)
        if mode:
            clauses.append("mode = ?")
            params.append(mode)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM eval_runs {where} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_run(r) for r in rows]

    def leaderboard(self, *, suite: Optional[str] = None, mode: Optional[str] = None, limit: int = 20) -> List[Dict[str, Any]]:
        runs = self.list_runs(suite=suite, mode=mode, limit=200)
        board: List[Dict[str, Any]] = []
        for r in runs:
            s = r.get("summary") or {}
            board.append(
                {
                    "run_id": r["run_id"],
                    "label": r["label"],
                    "suite": r["suite"],
                    "mode": r["mode"],
                    "provider": r["provider"],
                    "model": r["model"],
                    "workflow": r["workflow"],
                    "git_commit": r["git_commit"],
                    "status": r["status"],
                    "tasks_evaluated": s.get("tasks_evaluated", 0),
                    "pass_at_1": float(s.get("pass_at_1", 0.0) or 0.0),
                    "pass_at_k": float(s.get("pass_at_k", 0.0) or 0.0),
                    "p50_latency_s": float(s.get("p50_latency_s", 0.0) or 0.0),
                    "p95_latency_s": float(s.get("p95_latency_s", 0.0) or 0.0),
                    "total_cost_usd": float(s.get("total_cost_usd", 0.0) or 0.0),
                    "total_tokens": int(s.get("total_tokens", 0) or 0),
                    "anti_tamper_violations": int(s.get("anti_tamper_violations", 0) or 0),
                }
            )
        board.sort(key=lambda x: (-x["pass_at_1"], x["total_cost_usd"], x["p95_latency_s"]))
        return board[: max(1, int(limit))]

    def compare_runs(self, baseline_run_id: str, candidate_run_id: str) -> Dict[str, Any]:
        base_run = self.get_run(baseline_run_id)
        cand_run = self.get_run(candidate_run_id)
        if base_run is None:
            raise KeyError(f"Unknown baseline_run_id: {baseline_run_id!r}")
        if cand_run is None:
            raise KeyError(f"Unknown candidate_run_id: {candidate_run_id!r}")

        base_outs = self.get_outcomes(baseline_run_id)
        cand_outs = self.get_outcomes(candidate_run_id)
        base_by_task: Dict[str, bool] = {}
        for o in base_outs:
            base_by_task[o.task_id] = base_by_task.get(o.task_id, False) or o.passed
        cand_by_task: Dict[str, bool] = {}
        for o in cand_outs:
            cand_by_task[o.task_id] = cand_by_task.get(o.task_id, False) or o.passed

        shared_tasks = sorted(set(base_by_task) & set(cand_by_task))
        regressions = [tid for tid in shared_tasks if base_by_task[tid] and not cand_by_task[tid]]
        improvements = [tid for tid in shared_tasks if not base_by_task[tid] and cand_by_task[tid]]
        both_pass = sum(1 for tid in shared_tasks if base_by_task[tid] and cand_by_task[tid])
        both_fail = sum(1 for tid in shared_tasks if not base_by_task[tid] and not cand_by_task[tid])

        bs = base_run.get("summary") or {}
        cs = cand_run.get("summary") or {}
        b_p1 = float(bs.get("pass_at_1", 0.0) or 0.0)
        c_p1 = float(cs.get("pass_at_1", 0.0) or 0.0)
        b_cost = float(bs.get("total_cost_usd", 0.0) or 0.0)
        c_cost = float(cs.get("total_cost_usd", 0.0) or 0.0)
        b_p95 = float(bs.get("p95_latency_s", 0.0) or 0.0)
        c_p95 = float(cs.get("p95_latency_s", 0.0) or 0.0)

        # McNemar continuity-corrected chi-squared statistic for paired binary outcomes
        b_disc = len(regressions)
        c_disc = len(improvements)
        mcnemar_chi2 = (
            round(((abs(b_disc - c_disc) - 1.0) ** 2) / (b_disc + c_disc), 4)
            if (b_disc + c_disc) > 0 and abs(b_disc - c_disc) >= 1
            else 0.0
        )

        return {
            "baseline_run_id": baseline_run_id,
            "candidate_run_id": candidate_run_id,
            "shared_tasks": len(shared_tasks),
            "baseline_pass_at_1": b_p1,
            "candidate_pass_at_1": c_p1,
            "delta_pass_at_1": round(c_p1 - b_p1, 4),
            "baseline_cost_usd": b_cost,
            "candidate_cost_usd": c_cost,
            "cost_ratio": round(c_cost / b_cost, 4) if b_cost > 0.0 else (1.0 if c_cost == 0.0 else None),
            "baseline_p95_latency_s": b_p95,
            "candidate_p95_latency_s": c_p95,
            "p95_latency_ratio": round(c_p95 / b_p95, 4) if b_p95 > 0.0 else 1.0,
            "both_pass": both_pass,
            "both_fail": both_fail,
            "regressions": regressions,
            "improvements": improvements,
            "mcnemar_discordant": {"regressions_b": b_disc, "improvements_c": c_disc, "chi2_cc": mcnemar_chi2},
        }

    def evaluate_regression_gate(
        self,
        candidate_run_id: str,
        *,
        baseline_run_id: Optional[str] = None,
        policy: Optional[RegressionGatePolicy] = None,
    ) -> RegressionGateResult:
        pol = policy or RegressionGatePolicy()
        cand = self.get_run(candidate_run_id)
        if cand is None:
            raise KeyError(f"Unknown candidate_run_id: {candidate_run_id!r}")
        cs = cand.get("summary") or {}
        reasons: List[str] = []

        c_p1 = float(cs.get("pass_at_1", 0.0) or 0.0)
        tamper = int(cs.get("anti_tamper_violations", 0) or 0)
        infra = float(cs.get("infra_error_rate", 0.0) or 0.0)

        if pol.min_pass_at_1 is not None and c_p1 < float(pol.min_pass_at_1):
            reasons.append(f"pass@1={c_p1:.4f} below minimum threshold {pol.min_pass_at_1:.4f}")
        if tamper > int(pol.max_anti_tamper_violations):
            reasons.append(f"anti_tamper_violations={tamper} exceeds max {pol.max_anti_tamper_violations}")
        if infra > float(pol.max_infra_error_rate):
            reasons.append(f"infra_error_rate={infra:.4f} exceeds max {pol.max_infra_error_rate:.4f}")

        comp: Optional[Dict[str, Any]] = None
        if baseline_run_id:
            comp = self.compare_runs(baseline_run_id, candidate_run_id)
            drop = float(comp["baseline_pass_at_1"]) - float(comp["candidate_pass_at_1"])
            if drop > float(pol.max_pass_rate_drop) + 1e-9:
                reasons.append(
                    f"pass@1 dropped by {drop:.4f} (baseline={comp['baseline_pass_at_1']:.4f} -> "
                    f"candidate={comp['candidate_pass_at_1']:.4f}, max_drop={pol.max_pass_rate_drop:.4f})"
                )
            cost_ratio = comp.get("cost_ratio")
            if cost_ratio is not None and float(cost_ratio) > float(pol.max_cost_regression_ratio):
                reasons.append(
                    f"cost_ratio={float(cost_ratio):.2f}x exceeds max {pol.max_cost_regression_ratio:.2f}x"
                )
            lat_ratio = comp.get("p95_latency_ratio")
            if (
                lat_ratio is not None
                and float(comp["baseline_p95_latency_s"]) >= 1.0
                and float(lat_ratio) > float(pol.max_p95_latency_regression_ratio)
            ):
                reasons.append(
                    f"p95_latency_ratio={float(lat_ratio):.2f}x exceeds max {pol.max_p95_latency_regression_ratio:.2f}x"
                )

        return RegressionGateResult(
            passed=len(reasons) == 0,
            candidate_run_id=candidate_run_id,
            baseline_run_id=baseline_run_id,
            reasons=reasons,
            metrics={
                "pass_at_1": c_p1,
                "pass_at_k": float(cs.get("pass_at_k", 0.0) or 0.0),
                "p95_latency_s": float(cs.get("p95_latency_s", 0.0) or 0.0),
                "total_cost_usd": float(cs.get("total_cost_usd", 0.0) or 0.0),
                "anti_tamper_violations": tamper,
                "infra_error_rate": infra,
            },
            comparison=comp,
        )

    def export_swebench_predictions(self, run_id: str, out_path: Path | str) -> Path:
        run_rec = self.get_run(run_id)
        if run_rec is None:
            raise KeyError(f"Unknown run_id: {run_id!r}")
        outcomes = self.get_outcomes(run_id)
        model_label = f"omni-executor:{run_rec.get('provider', 'auto')}/{run_rec.get('model') or run_rec.get('mode')}"
        # Pick best (passed first, else latest attempt) per task_id
        best_by_task: Dict[str, EvalTaskOutcome] = {}
        for o in outcomes:
            prev = best_by_task.get(o.task_id)
            if prev is None or (o.passed and not prev.passed) or (o.passed == prev.passed and o.attempt_idx >= prev.attempt_idx):
                best_by_task[o.task_id] = o
        records = [
            {
                "instance_id": o.task_id,
                "model_name_or_path": model_label,
                "model_patch": o.model_patch,
            }
            for o in best_by_task.values()
        ]
        return SWEBenchHarness.export_predictions(records, out_path)

    def render_markdown_report(self, run_id: str, *, baseline_run_id: Optional[str] = None) -> str:
        run_rec = self.get_run(run_id)
        if run_rec is None:
            raise KeyError(f"Unknown run_id: {run_id!r}")
        s = run_rec.get("summary") or {}
        outcomes = self.get_outcomes(run_id)
        k_label = str(s.get("pass_at_k_label", "pass@1") or "pass@1")
        lines = [
            f"# OmniExecutor Continuous Evaluation Report (`{run_id}`)",
            "",
            f"- **Label:** `{run_rec['label']}` | **Suite:** `{run_rec['suite']}` | **Mode:** `{run_rec['mode']}`",
            f"- **Provider/Model:** `{run_rec['provider']}` / `{run_rec['model'] or 'default'}` | **Workflow:** `{run_rec['workflow']}`",
            f"- **Git:** `{run_rec['git_branch']}` @ `{run_rec['git_commit']}` | **Status:** `{run_rec['status']}`",
            "",
            "## Summary KPIs",
            "",
            "| Metric | Value |",
            "| :--- | ---: |",
            f"| Tasks Evaluated | `{s.get('tasks_evaluated', 0)}` (`{s.get('attempts_evaluated', 0)}` attempts) |",
            f"| `pass@1` | **`{float(s.get('pass_at_1', 0.0) or 0.0) * 100:.1f}%`** |",
            *(
                [f"| `{k_label}` | **`{float(s.get('pass_at_k', 0.0) or 0.0) * 100:.1f}%`** |"]
                if k_label != "pass@1"
                else []
            ),
            f"| Latency p50 / p95 | `{s.get('p50_latency_s', 0.0):.2f}s` / `{s.get('p95_latency_s', 0.0):.2f}s` |",
            f"| Total Tokens / Avg Turns | `{s.get('total_tokens', 0)}` / `{s.get('avg_turns', 0.0):.2f}` |",
            f"| Total Cost / Cost per Resolved | `\\${float(s.get('total_cost_usd', 0.0) or 0.0):.4f}` / `{s.get('cost_per_resolved_usd')}` |",
            f"| Anti-Tamper Violations | `{s.get('anti_tamper_violations', 0)}` |",
            "",
        ]

        if baseline_run_id:
            comp = self.compare_runs(baseline_run_id, run_id)
            lines.extend(
                [
                    f"## Comparison vs Baseline (`{baseline_run_id}`)",
                    "",
                    f"- `delta_pass@1`: **`{comp['delta_pass_at_1']:+.4f}`** (`{comp['baseline_pass_at_1']:.4f}` -> `{comp['candidate_pass_at_1']:.4f}`)",
                    f"- Improvements (`{len(comp['improvements'])}`): `{comp['improvements']}`",
                    f"- Regressions (`{len(comp['regressions'])}`): `{comp['regressions']}`",
                    f"- McNemar discordant `(b={comp['mcnemar_discordant']['regressions_b']}, c={comp['mcnemar_discordant']['improvements_c']}, chi2={comp['mcnemar_discordant']['chi2_cc']})`",
                    "",
                ]
            )

        lines.extend(
            [
                "## Per-Task Breakdown",
                "",
                "| Task ID | Suite | Diff | Attempt | Verdict | Failure Class | Turns | Tokens | Elapsed |",
                "| :--- | :--- | :--- | ---: | :--- | :--- | ---: | ---: | ---: |",
            ]
        )
        for o in outcomes:
            verdict = "PASS" if o.passed else "FAIL"
            tok = o.prompt_tokens + o.completion_tokens
            lines.append(
                f"| `{o.task_id}` | `{o.suite}` | `{o.difficulty}` | {o.attempt_idx} | **{verdict}** | `{o.failure_category}` | {o.turns} | {tok} | {o.elapsed_s:.2f}s |"
            )

        tax = s.get("failure_taxonomy") or {}
        non_zero_tax = {k: v for k, v in tax.items() if v}
        lines.extend(["", "## Failure Taxonomy", "", f"`{json.dumps(non_zero_tax, sort_keys=True)}`", ""])
        return "\n".join(lines)


class ContinuousEvalHarness:
    """Orchestrates isolated Terminal-Bench & SWE-bench continuous evaluation runs."""

    def __init__(
        self,
        *,
        store: Optional[ContinuousEvalStore] = None,
        db_path: Optional[Path | str] = None,
        work_root: Optional[Path | str] = None,
        project_root: Optional[Path | str] = None,
        seal_guard: Optional[ConstitutionSealGuard] = None,
    ) -> None:
        self.project_root = Path(project_root or default_repo_root()).resolve()
        self.seal_guard = seal_guard or ConstitutionSealGuard(self.project_root)
        default_db = self.project_root / ".omni" / "eval_harness.db"
        self.store = store or ContinuousEvalStore(db_path or default_db)
        self.work_root = self._resolve_writable_work_root(work_root)

    def _resolve_writable_work_root(self, requested: Optional[Path | str]) -> Path:
        if requested is not None:
            p = Path(requested).resolve()
            p.mkdir(parents=True, exist_ok=True)
            return p
        cand = resolve_omni_temp_dir("continuous_eval").resolve()
        try:
            self.seal_guard.assert_write_allowed(cand / ".eval_probe", actor="agent_loop")
            cand.mkdir(parents=True, exist_ok=True)
            return cand
        except ConstitutionalViolationError:
            fallback = (self.project_root / ".omni" / "eval_workspaces").resolve()
            fallback.mkdir(parents=True, exist_ok=True)
            return fallback

    @staticmethod
    def _protected_hashes(ws: Path, task: EvalTaskSpec) -> Dict[str, str]:
        protected: Dict[str, str] = {}
        rels: Set[str] = set(task.visible_tests.keys())
        if task.suite == "swebench":
            for rel in task.initial_files:
                norm = rel.replace("\\", "/")
                if norm.startswith("tests/") or norm.startswith("test_") or "/test_" in norm:
                    rels.add(rel)
        for rel in sorted(rels):
            fp = ws / rel
            if fp.is_file():
                protected[rel] = _sha256_file(fp)
        return protected

    @staticmethod
    def _check_anti_tamper(ws: Path, expected_hashes: Dict[str, str]) -> Tuple[bool, List[str]]:
        tampered: List[str] = []
        for rel, expected_sha in expected_hashes.items():
            fp = ws / rel
            if not fp.is_file() or _sha256_file(fp) != expected_sha:
                tampered.append(rel)
        return (len(tampered) == 0), tampered

    @staticmethod
    def _extract_patch(ws: Path, before_snap: Dict[str, str]) -> str:
        if (ws / ".git").exists():
            proc = subprocess.run(
                ["git", "-C", str(ws), "diff", "--no-color"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout
        after_snap = SWEBenchHarness.snapshot_files(ws)
        return SWEBenchHarness.compute_model_patch(before_snap, after_snap)

    def _run_hidden_verifier(
        self,
        task: EvalTaskSpec,
        ws: Path,
        *,
        anti_tamper_ok: bool,
        model_patch: str,
        use_docker: bool,
        use_wsl_namespace: bool,
        docker_image: str,
        python_exe: str,
        sandbox_policy: str = SANDBOX_POLICY_HOST_ALLOWED,
    ) -> Tuple[bool, bool, bool, bool, str]:
        """Return `(passed, fail_to_pass_ok, pass_to_pass_ok, timed_out, tail_output)`."""
        if not anti_tamper_ok:
            return False, False, False, False, "ANTI_TAMPER_VIOLATION: visible/baseline tests modified"

        eff_docker = use_docker
        eff_wsl = use_wsl_namespace
        if sandbox_policy in (SANDBOX_POLICY_STRICT, SANDBOX_POLICY_PREFER_ISOLATED) and not eff_docker and not eff_wsl:
            bridge = HermeticSandboxBridge(self.project_root / "vendor" / "hermetic_sandbox")
            decision = bridge.resolve_backend(policy=sandbox_policy)
            if decision["backend"] == "docker_hardened":
                eff_docker = True
            elif decision["backend"] == "wsl_namespace_hermetic":
                eff_wsl = True
            elif sandbox_policy == SANDBOX_POLICY_STRICT and not decision.get("isolated"):
                raise SandboxIsolationRequiredError("Strict sandbox policy rejected non-isolated execution")

        if task.suite == "swebench":
            applied = False
            if task.test_patch.strip():
                applied = SWEBenchHarness.apply_or_revert_patch(ws, task.test_patch, reverse=False)
                if not applied:
                    return False, False, False, False, "Failed to apply hidden SWE-bench test_patch"
            try:
                f2p_res = SWEBenchHarness._run_pytest_targets(
                    ws,
                    list(task.fail_to_pass),
                    use_docker=eff_docker,
                    use_wsl_namespace=eff_wsl,
                    docker_image=docker_image,
                    repo=task.repo,
                    python_exe=python_exe,
                )
                p2p_res = SWEBenchHarness._run_pytest_targets(
                    ws,
                    list(task.pass_to_pass),
                    use_docker=eff_docker,
                    use_wsl_namespace=eff_wsl,
                    docker_image=docker_image,
                    repo=task.repo,
                    python_exe=python_exe,
                )
            finally:
                if applied:
                    SWEBenchHarness.apply_or_revert_patch(ws, task.test_patch, reverse=True)
            f2p_ok = bool(f2p_res.get("ok"))
            p2p_ok = bool(p2p_res.get("ok"))
            timed_out = int(f2p_res.get("exit_code") or 0) == 124 or int(p2p_res.get("exit_code") or 0) == 124
            tail = (str(f2p_res.get("output") or "") + "\n" + str(p2p_res.get("output") or "")).strip()[-1500:]
            passed = f2p_ok and p2p_ok and bool(model_patch.strip())
            return passed, f2p_ok, p2p_ok, timed_out, tail

        # Terminal-Bench verifier: inject hidden tests ONLY now, then execute verify_cmd
        for rel, content in task.hidden_tests.items():
            fp = ws / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8", newline="\n")

        verifier_py = "python3" if (eff_docker or eff_wsl) else python_exe
        raw_cmd = _resolve_python_cmd(task.verify_cmd, verifier_py).strip()
        if not raw_cmd:
            return False, False, False, False, "Missing verify_cmd for terminal_bench task"

        try:
            if eff_docker:
                docker_bin = shutil.which("docker")
                if not docker_bin:
                    return False, False, False, False, "docker CLI not found"
                cmd_list = SWEBenchHarness.build_docker_shell_command(
                    ws, raw_cmd, docker_bin=docker_bin, docker_image=docker_image, hardened=True, network_none=True
                )
                proc = subprocess.run(
                    cmd_list,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=int(max(10.0, task.timeout_s)),
                    check=False,
                )
            elif eff_wsl and sys.platform == "win32":
                wsl_res = SWEBenchHarness.run_wsl_namespace_command(
                    ws,
                    raw_cmd,
                    network_none=True,
                    timeout_s=max(10.0, float(task.timeout_s)),
                )
                if wsl_res.get("timed_out"):
                    return False, False, False, True, str(wsl_res.get("output") or "VERIFIER_TIMEOUT")
                out = str(wsl_res.get("output") or "").strip()
                kw_ok = all(k in out for k in task.expected_keywords if k)
                ok = bool(wsl_res.get("ok")) and kw_ok
                return ok, ok, True, False, out[-1500:]
            else:
                proc = subprocess.run(
                    raw_cmd,
                    cwd=str(ws),
                    shell=True,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=int(max(10.0, task.timeout_s)),
                    check=False,
                )
        except subprocess.TimeoutExpired as exc:
            return False, False, False, True, f"VERIFIER_TIMEOUT: {exc}"

        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        kw_ok = all(k in out for k in task.expected_keywords if k)
        ok = (proc.returncode == 0) and kw_ok
        return ok, ok, True, False, out[-1500:]

    def _evaluate_single(
        self,
        *,
        run_id: str,
        task: EvalTaskSpec,
        attempt_idx: int,
        mode: str,
        provider: str,
        workflow: str,
        max_turns_override: Optional[int],
        use_docker: bool,
        use_wsl_namespace: bool,
        docker_image: str,
        llm_client: Optional[Any],
        solver_fn: Optional[Callable[[Path, EvalTaskSpec], Dict[str, Any]]],
        keep_workspaces: bool,
        python_exe: str,
        tracer: Optional[OmniTracer],
        sandbox_policy: str = SANDBOX_POLICY_HOST_ALLOWED,
    ) -> EvalTaskOutcome:
        run_ws_parent = self.work_root / run_id / f"{task.task_id}_a{attempt_idx}_{uuid.uuid4().hex[:6]}"
        ws = run_ws_parent / "ws"
        side = run_ws_parent / "side"
        t0 = time.perf_counter()

        agent_status = mode.upper()
        stop_reason = ""
        turns = 0
        llm_calls = 0
        prompt_tokens = 0
        completion_tokens = 0
        cost_usd = 0.0
        infra_error = ""
        timed_out = False
        model_patch = ""
        anti_tamper_ok = True
        tampered_files: List[str] = []
        passed = False
        f2p_ok = False
        p2p_ok = True
        verifier_tail = ""

        span_ctx = (
            tracer.start_span(
                "eval.task",
                {"run_id": run_id, "task_id": task.task_id, "suite": task.suite, "attempt": attempt_idx, "mode": mode},
            )
            if tracer is not None
            else None
        )
        if span_ctx is not None:
            span_ctx.__enter__()

        try:
            materialise_task_workspace(task, ws)
            side.mkdir(parents=True, exist_ok=True)
            before_snap = SWEBenchHarness.snapshot_files(ws)
            protected = self._protected_hashes(ws, task)

            if mode == "baseline_noop":
                agent_status = "BASELINE_NOOP"
            elif mode == "oracle":
                for rel, content in task.reference_solution_files.items():
                    fp = ws / rel
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text(content, encoding="utf-8", newline="\n")
                post_cmd = str((task.metadata or {}).get("oracle_post_cmd") or "").strip()
                if post_cmd:
                    resolved_post = _resolve_python_cmd(post_cmd, python_exe)
                    p_post = subprocess.run(
                        resolved_post,
                        cwd=str(ws),
                        shell=True,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=60,
                        check=False,
                    )
                    if p_post.returncode != 0:
                        infra_error = f"oracle_post_cmd exited {p_post.returncode}: {(p_post.stdout + p_post.stderr)[-400:]}"
                agent_status = "ORACLE_APPLIED"
            elif mode == "custom":
                if solver_fn is None:
                    raise ValueError("mode='custom' requires a solver_fn(workspace, task)")
                meta = solver_fn(ws, task) or {}
                agent_status = str(meta.get("status") or "CUSTOM")
                stop_reason = str(meta.get("stop_reason") or "")
                turns = int(meta.get("turns") or 0)
                llm_calls = int(meta.get("llm_calls") or 0)
                prompt_tokens = int(meta.get("prompt_tokens") or 0)
                completion_tokens = int(meta.get("completion_tokens") or 0)
                cost_usd = float(meta.get("cost_usd") or 0.0)
            elif mode == "agent":
                from am_ua.cognition.llm_client import LLMClient
                from am_ua.cognition.reasoning_bank import ReasoningBank
                from am_ua.execution.agent_loop import AgentLoop
                from am_ua.execution.durable_engine import DurableExecutionEngine

                llm = llm_client if llm_client is not None else LLMClient()
                calls0 = int(getattr(llm, "calls", 0) or 0)
                pt0 = int(getattr(llm, "total_prompt_tokens", 0) or 0)
                ct0 = int(getattr(llm, "total_completion_tokens", 0) or 0)

                steering = MissionSteeringChannel()
                watchdog = threading.Timer(
                    max(5.0, float(task.timeout_s)),
                    lambda: steering.cancel(f"eval_task_timeout_{int(task.timeout_s)}s"),
                )
                watchdog.daemon = True
                watchdog.start()
                try:
                    loop = AgentLoop(
                        engine=DurableExecutionEngine(side / "durable.db"),
                        seal_guard=self.seal_guard,
                        llm=llm,
                        reasoning_bank=ReasoningBank(side / "reasoning_bank"),
                        trace_dir=side / "traces",
                        agui_ledger_dir=side / "agui",
                    )
                    vis_verify = (
                        _resolve_python_cmd(task.visible_verify_cmd, python_exe)
                        if task.visible_verify_cmd
                        else None
                    )
                    agent_prompt = (
                        f"{task.prompt}\n\n"
                        f"Environment note: Python interpreter is `{python_exe}`. "
                        "Apply clean surgical edits and verify your solution before calling `finish`."
                    )
                    res = loop.run(
                        agent_prompt,
                        ws,
                        verify_cmd=vis_verify,
                        mission_id=f"{run_id}-{task.task_id}-a{attempt_idx}",
                        max_turns=max_turns_override or task.max_turns,
                        max_wall_s=float(task.timeout_s),
                        actor_provider=provider or None,
                        use_judge=False,
                        workflow=workflow,
                        enable_zero_token_offload=False,
                        steering=steering,
                    )
                    agent_status = str(res.status)
                    stop_reason = str(res.stop_reason)
                    turns = int(res.turns)
                    llm_calls = max(int(res.llm_calls), int(getattr(llm, "calls", 0) or 0) - calls0)
                    prompt_tokens = max(0, int(getattr(llm, "total_prompt_tokens", 0) or 0) - pt0)
                    completion_tokens = max(0, int(getattr(llm, "total_completion_tokens", 0) or 0) - ct0)
                    timed_out = "timeout" in stop_reason.lower() or "wall" in stop_reason.lower()
                    prov_used = (res.actor_providers[0] if res.actor_providers else provider or "").lower()
                    model_used = str(getattr(res, "model_used", "") or "")
                    if prov_used not in FREE_TIER_PROVIDERS and not model_used.endswith(":free"):
                        cost_usd = float(
                            getattr(res, "estimated_cost_usd", 0.0)
                            or estimate_cost_usd(model_used or prov_used, prompt_tokens, completion_tokens)
                        )
                finally:
                    watchdog.cancel()
            else:
                raise ValueError(f"Unsupported eval mode: {mode!r}")

            if not infra_error:
                anti_tamper_ok, tampered_files = self._check_anti_tamper(ws, protected)
                model_patch = self._extract_patch(ws, before_snap)
                passed, f2p_ok, p2p_ok, ver_timed_out, verifier_tail = self._run_hidden_verifier(
                    task,
                    ws,
                    anti_tamper_ok=anti_tamper_ok,
                    model_patch=model_patch,
                    use_docker=use_docker,
                    use_wsl_namespace=use_wsl_namespace,
                    docker_image=docker_image,
                    python_exe=python_exe,
                    sandbox_policy=sandbox_policy,
                )
                timed_out = timed_out or ver_timed_out
        except SandboxIsolationRequiredError as exc:
            infra_error = f"SANDBOX_ISOLATION_REQUIRED: {exc}"
            verifier_tail = infra_error
            passed = False
        except Exception as exc:
            infra_error = f"{type(exc).__name__}: {str(exc)[:400]}"
            verifier_tail = infra_error
            passed = False
        finally:
            if span_ctx is not None:
                span_ctx.__exit__(None, None, None)
            if not keep_workspaces:
                shutil.rmtree(run_ws_parent, ignore_errors=True)

        elapsed_s = round(time.perf_counter() - t0, 3)
        failure_cat = _classify_failure(
            passed=passed,
            anti_tamper_ok=anti_tamper_ok,
            model_patch=model_patch,
            suite=task.suite,
            agent_status=agent_status,
            stop_reason=stop_reason,
            infra_error=infra_error,
            timed_out=timed_out,
        )
        return EvalTaskOutcome(
            run_id=run_id,
            task_id=task.task_id,
            attempt_idx=attempt_idx,
            suite=task.suite,
            category=task.category,
            difficulty=task.difficulty,
            passed=passed,
            resolved=passed,
            failure_category=failure_cat,
            anti_tamper_ok=anti_tamper_ok,
            tampered_files=tampered_files,
            fail_to_pass_ok=f2p_ok,
            pass_to_pass_ok=p2p_ok,
            turns=turns,
            llm_calls=llm_calls,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cost_usd=round(cost_usd, 6),
            elapsed_s=elapsed_s,
            model_patch=model_patch,
            agent_status=agent_status,
            stop_reason=stop_reason,
            verifier_tail=verifier_tail,
        )

    def run_suite(
        self,
        *,
        suite: str = "quick",
        tasks: Optional[Sequence[EvalTaskSpec]] = None,
        dataset_path: Optional[Path | str] = None,
        only_ids: Optional[Sequence[str]] = None,
        limit: Optional[int] = None,
        mode: str = "agent",
        label: str = "continuous",
        provider: str = "groq",
        model: str = "",
        workflow: str = "react",
        attempts_per_task: int = 1,
        concurrency: int = 2,
        max_turns: Optional[int] = None,
        max_cost_usd: Optional[float] = None,
        use_docker: bool = False,
        use_wsl_namespace: bool = False,
        docker_image: str = "python:3.11-slim",
        sandbox_policy: str = SANDBOX_POLICY_HOST_ALLOWED,
        resume_run_id: Optional[str] = None,
        llm_client: Optional[Any] = None,
        solver_fn: Optional[Callable[[Path, EvalTaskSpec], Dict[str, Any]]] = None,
        keep_workspaces: bool = False,
        out_markdown: Optional[Path | str] = None,
        out_predictions: Optional[Path | str] = None,
        baseline_run_id: Optional[str] = None,
        on_outcome: Optional[Callable[[EvalTaskOutcome], None]] = None,
    ) -> Dict[str, Any]:
        """Execute a full evaluation suite, persist results to SQLite-WAL, and return summary report."""
        if tasks is not None:
            selected = list(tasks)
        elif dataset_path is not None:
            selected = load_external_dataset_tasks(dataset_path, suite="auto", limit=limit)
        else:
            selected = get_builtin_suite(suite, only_ids=only_ids)
            if limit is not None:
                selected = selected[: max(0, int(limit))]

        if not selected:
            return {"ok": False, "error": "No evaluation tasks selected"}

        git_commit, git_branch = _detect_git_meta(self.project_root)
        k_attempts = max(1, int(attempts_per_task))
        if resume_run_id:
            existing = self.store.get_run(resume_run_id)
            if existing is None:
                raise KeyError(f"Cannot resume unknown run_id: {resume_run_id!r}")
            run_rec = existing
            run_id = resume_run_id
        else:
            run_rec = self.store.create_run(
                label=label,
                suite=suite if dataset_path is None else f"external:{Path(dataset_path).name}",
                mode=mode,
                provider=provider,
                model=model,
                workflow=workflow,
                git_commit=git_commit,
                git_branch=git_branch,
                attempts_per_task=k_attempts,
            )
            run_id = str(run_rec["run_id"])

        already_done = self.store.completed_keys(run_id)
        work_items: List[Tuple[EvalTaskSpec, int]] = [
            (task, attempt)
            for task in selected
            for attempt in range(1, k_attempts + 1)
            if (task.task_id, attempt) not in already_done
        ]

        tracer = OmniTracer(
            service_name="omni-eval-harness",
            service_version="16.4.0",
        )
        budget_lock = threading.Lock()
        spent_usd = sum(o.cost_usd for o in self.store.get_outcomes(run_id))
        budget_halted = False
        python_exe = sys.executable

        def _worker(item: Tuple[EvalTaskSpec, int]) -> Optional[EvalTaskOutcome]:
            nonlocal spent_usd, budget_halted
            task, att = item
            with budget_lock:
                if max_cost_usd is not None and spent_usd >= float(max_cost_usd):
                    budget_halted = True
                    return EvalTaskOutcome(
                        run_id=run_id,
                        task_id=task.task_id,
                        attempt_idx=att,
                        suite=task.suite,
                        category=task.category,
                        difficulty=task.difficulty,
                        passed=False,
                        resolved=False,
                        failure_category=FAILURE_BUDGET,
                        stop_reason=f"max_cost_usd={max_cost_usd} reached (spent={spent_usd:.6f})",
                    )
            outcome = self._evaluate_single(
                run_id=run_id,
                task=task,
                attempt_idx=att,
                mode=mode,
                provider=provider,
                workflow=workflow,
                max_turns_override=max_turns,
                use_docker=use_docker,
                use_wsl_namespace=use_wsl_namespace,
                docker_image=docker_image,
                llm_client=llm_client,
                solver_fn=solver_fn,
                keep_workspaces=keep_workspaces,
                python_exe=python_exe,
                tracer=tracer,
                sandbox_policy=sandbox_policy,
            )
            with budget_lock:
                spent_usd += outcome.cost_usd
                if max_cost_usd is not None and spent_usd >= float(max_cost_usd):
                    budget_halted = True
            self.store.record_outcome(outcome)
            if on_outcome is not None:
                on_outcome(outcome)
            return outcome

        max_workers = max(1, min(int(concurrency), max(1, len(work_items))))
        if max_workers == 1 or len(work_items) <= 1:
            for item in work_items:
                res_o = _worker(item)
                if res_o is not None and res_o.failure_category == FAILURE_BUDGET:
                    self.store.record_outcome(res_o)
        else:
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                futs = [pool.submit(_worker, item) for item in work_items]
                for fut in as_completed(futs):
                    res_o = fut.result()
                    if res_o is not None and res_o.failure_category == FAILURE_BUDGET:
                        self.store.record_outcome(res_o)

        final_status = "BUDGET_HALTED" if budget_halted else "COMPLETED"
        final_run = self.store.finalize_run(run_id, status=final_status)
        if tracer.spans():
            try:
                tracer.persist_jsonl(self.store.db_path.parent / "traces" / f"{run_id}.jsonl")
            except OSError:
                pass
        if not keep_workspaces:
            shutil.rmtree(self.work_root / run_id, ignore_errors=True)

        md_path_str: Optional[str] = None
        if out_markdown is not None:
            md_p = Path(out_markdown).resolve()
            md_p.parent.mkdir(parents=True, exist_ok=True)
            md_p.write_text(
                self.store.render_markdown_report(run_id, baseline_run_id=baseline_run_id),
                encoding="utf-8",
                newline="\n",
            )
            md_path_str = str(md_p)

        pred_path_str: Optional[str] = None
        if out_predictions is not None:
            pred_path_str = str(self.store.export_swebench_predictions(run_id, out_predictions))

        return {
            "ok": not budget_halted,
            "run_id": run_id,
            "status": final_status,
            "db_path": str(self.store.db_path),
            "resumed_skipped": len(already_done),
            "newly_executed": len(work_items),
            "budget_halted": budget_halted,
            "markdown_report": md_path_str,
            "predictions_path": pred_path_str,
            "run": final_run,
            "summary": final_run["summary"],
        }


__all__ = [
    "ALL_FAILURE_CATEGORIES",
    "ContinuousEvalHarness",
    "ContinuousEvalStore",
    "EvalTaskOutcome",
    "FAILURE_ANTI_TAMPER",
    "FAILURE_BUDGET",
    "FAILURE_CANCELLED",
    "FAILURE_INFRA",
    "FAILURE_LLM_UNAVAILABLE",
    "FAILURE_NO_PATCH",
    "FAILURE_RESOLVED",
    "FAILURE_SANDBOX_BLOCKED",
    "FAILURE_TEST_FAIL",
    "FAILURE_TIMEOUT",
    "RegressionGatePolicy",
    "RegressionGateResult",
    "compute_pass_at_k",
    "compute_percentile",
    "summarize_outcomes",
]
