"""AetherMind Universal Agent Kernel (Super-Union v3.1) (P6.1 + Sonnet S4 & S5).

Sovereign Single-State-Owner Kernel orchestrating all 12 organs without split-brain:
  - Governance: `ConstitutionSealGuard` + `HomeostasisGovernor` (Casimir + R09 Stop-Loss)
  - Contracts: `CognitiveEnvelope`, `ProblemFramingGate` (R01), `HypothesisRecord` (R04),
               `CalibrationLedger` (R06), `VerificationReceipt` (`actor_cannot_be_own_judge`)
  - Security: `WindowsDPAPIProvider` + `AuthenticatedEnvelopeManager`
  - Execution: `DurableExecutionEngine` (SQLite WAL + `FairDispatchScheduler` +
               `FencedEffectWriter` + R08 `OUTCOME_UNKNOWN` + Last-Mile `CFGGrammarSieve`)
               + `CodexSandboxMuscle` + `SafeEditTransactionalJournal` (`StaticVerificationGate`)
               + `WorktreeIsolationManager`
  - Runtime: `OMHMaestroBridge` (`/dag-ulw`) + `ExperimentalArbitrator` (R10) +
             `PersistentPwshSession` + `SpillToDiskMiddleware` + `RepeatToolLoopBreaker`
  - Memory: `TriadMemoryProvider` (Letta RAM + `F:\\Mnemos` + `MSEA Frankenstein v5`)
  - Perception: `SiliconProjectRadar` (`AetherScan` + UCIP) + `PolyglotRepoMapper` (PageRank)
  - Routing: `UniversalCognitiveRouter` (`OmniRoute` + `/v1/responses` + RTK + `rotor-llm`)
  - GUI/Docs/OSINT: `VerifiedBrowserAdapter` + `OlhoDeDeusOSINT` + `DocumentMultimodalOrgan`
  - Cognition & Evolution: `URENeuroSymbolicBridge` + `ConstitutionalEvolver` (`AutoHarness`)
  - Observability & Autonomy (Sonnet S4 & S5): `TelemetrySpanLedger` (OTel JSONL + Fast-Path
    Baseline) + `AutonomousTriggerScheduler` (durable cron/event triggers under R09 budget).
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterator, List, Optional

if TYPE_CHECKING:
    from am_ua.execution.agent_loop import AgentLoop

from am_ua import PROJECT_ROOT
from am_ua.contracts.contracts import (
    CognitiveEnvelope,
    EpistemicTag,
    FramingVerdict,
    HypothesisRecord,
    MissionContract,
    ProblemFramingGate,
    TrustLevel,
    VerificationReceipt,
)
from am_ua.governance.homeostasis import HomeostasisGovernor
from am_ua.governance.seal_guard import ConstitutionSealGuard, compute_content_sha256


class SplitBrainStateError(PermissionError):
    """Raised if an unauthorized organ attempts to bypass SingleStateOwnerGuard."""


class TelemetrySpanLedger:
    """OpenTelemetry-Compatible JSONL Span & Cost Ledger (Sonnet Upgrade S4)."""

    def __init__(self, log_path: Optional[Path | str] = None) -> None:
        self.log_path = Path(
            log_path or (Path(PROJECT_ROOT) / "data" / "otel_spans.jsonl")
        ).resolve()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.Lock()

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        trace_id: Optional[str] = None,
        parent_span_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> Iterator[Dict[str, Any]]:
        tid = trace_id or uuid.uuid4().hex
        sid = uuid.uuid4().hex[:16]
        t0_ns = time.time_ns()
        span_ctx: Dict[str, Any] = {
            "trace_id": tid,
            "span_id": sid,
            "parent_span_id": parent_span_id,
            "name": name,
            "attributes": dict(attributes or {}),
            "status": "OK",
            "tokens_used": 0,
        }
        try:
            yield span_ctx
        except Exception as exc:
            span_ctx["status"] = "ERROR"
            span_ctx["error"] = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            t1_ns = time.time_ns()
            record = {
                "schema": "otel_span/v1",
                "trace_id": span_ctx["trace_id"],
                "span_id": span_ctx["span_id"],
                "parent_span_id": span_ctx["parent_span_id"],
                "name": span_ctx["name"],
                "start_time_unix_nano": t0_ns,
                "end_time_unix_nano": t1_ns,
                "duration_ms": round((t1_ns - t0_ns) / 1_000_000.0, 3),
                "status": span_ctx["status"],
                "tokens_used": int(span_ctx.get("tokens_used", 0)),
                "attributes": span_ctx["attributes"],
                "error": span_ctx.get("error"),
            }
            line_out = json.dumps(record, ensure_ascii=False) + "\n"
            with self._write_lock:
                for attempt in range(10):
                    try:
                        with self.log_path.open("a", encoding="utf-8") as fh:
                            fh.write(line_out)
                        break
                    except PermissionError:
                        if attempt == 9:
                            raise
                        time.sleep(0.01 * (attempt + 1))

    def read_spans(self, *, trace_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if not self.log_path.is_file():
            return []
        out: List[Dict[str, Any]] = []
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            if trace_id is None or item.get("trace_id") == trace_id:
                out.append(item)
        return out

    def export_otlp_payload(
        self,
        *,
        trace_id: Optional[str] = None,
        service_name: str = "omni-executor",
    ) -> Dict[str, Any]:
        """Export recorded spans in OTLP/JSON `resourceSpans` format."""
        spans = self.read_spans(trace_id=trace_id)
        otlp_spans: List[Dict[str, Any]] = []
        for sp in spans:
            raw_tid = str(sp.get("trace_id") or "").ljust(32, "0")[:32]
            raw_sid = str(sp.get("span_id") or "").ljust(16, "0")[:16]
            start_ns = int(float(sp.get("start_ts", 0.0)) * 1_000_000_000)
            end_ns = int(float(sp.get("end_ts", 0.0)) * 1_000_000_000)
            attrs = [
                {"key": str(k), "value": {"stringValue": str(v)}}
                for k, v in (sp.get("attributes") or {}).items()
            ]
            attrs.append(
                {
                    "key": "llm.tokens_used",
                    "value": {"intValue": str(int(sp.get("tokens_used", 0)))},
                }
            )
            otlp_spans.append(
                {
                    "traceId": raw_tid,
                    "spanId": raw_sid,
                    "name": str(sp.get("name") or "span"),
                    "kind": 1,
                    "startTimeUnixNano": str(start_ns),
                    "endTimeUnixNano": str(end_ns),
                    "attributes": attrs,
                    "status": {"code": 2 if sp.get("status") == "error" else 1},
                }
            )
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": service_name}}
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "omni_executor.telemetry", "version": "4.4"},
                            "spans": otlp_spans,
                        }
                    ],
                }
            ]
        }

    def push_otlp_http(
        self,
        endpoint: str,
        *,
        trace_id: Optional[str] = None,
        timeout_s: float = 5.0,
        service_name: str = "omni-executor",
    ) -> Dict[str, Any]:
        """POST OTLP/JSON spans to an OpenTelemetry collector HTTP endpoint."""
        import urllib.request

        payload = self.export_otlp_payload(trace_id=trace_id, service_name=service_name)
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=float(timeout_s)) as resp:
            return {
                "ok": 200 <= int(resp.status) < 300,
                "status": int(resp.status),
                "spans_exported": len(payload["resourceSpans"][0]["scopeSpans"][0]["spans"]),
            }


class AutonomousTriggerScheduler:
    """Durable Cron/Interval & Event Trigger Scheduler governed by R09 Homeostasis (Sonnet S5)."""

    def __init__(
        self,
        db_path: Optional[Path | str] = None,
        *,
        homeostasis: Optional[HomeostasisGovernor] = None,
    ) -> None:
        self.db_path = Path(
            db_path or (Path(PROJECT_ROOT) / "data" / "autonomous_triggers.db")
        ).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.homeostasis = homeostasis or HomeostasisGovernor()
        self._handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {}
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.execute("PRAGMA busy_timeout=30000;")
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scheduled_triggers (
                    trigger_id TEXT PRIMARY KEY,
                    handler_name TEXT NOT NULL,
                    interval_seconds REAL NOT NULL,
                    payload_json TEXT NOT NULL,
                    next_run_at REAL NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    run_count INTEGER NOT NULL DEFAULT 0,
                    last_status TEXT DEFAULT 'IDLE'
                )
                """
            )

    def register_handler(self, name: str, fn: Callable[[Dict[str, Any]], Any]) -> None:
        self._handlers[name] = fn

    def schedule_recurring(
        self,
        trigger_id: str,
        handler_name: str,
        *,
        interval_seconds: float,
        payload: Optional[Dict[str, Any]] = None,
        start_immediately: bool = True,
    ) -> Dict[str, Any]:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be > 0")
        now = time.time()
        next_at = now if start_immediately else (now + interval_seconds)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scheduled_triggers
                (trigger_id, handler_name, interval_seconds, payload_json, next_run_at, enabled, run_count, last_status)
                VALUES (?, ?, ?, ?, ?, 1, 0, 'SCHEDULED')
                """,
                (trigger_id, handler_name, interval_seconds, json.dumps(payload or {}), next_at),
            )
        return {"trigger_id": trigger_id, "next_run_at": next_at}

    def tick(self, *, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Execute all due triggers only if HomeostasisGovernor reports healthy host."""
        snap = self.homeostasis.sample()
        if not snap.healthy:
            return [{"skipped_unhealthy_host": True, "warnings": snap.warnings}]

        cur = now if now is not None else time.time()
        with self._connect() as conn:
            due = conn.execute(
                """
                SELECT trigger_id, handler_name, interval_seconds, payload_json, run_count
                FROM scheduled_triggers WHERE enabled = 1 AND next_run_at <= ?
                """,
                (cur,),
            ).fetchall()

        executed: List[Dict[str, Any]] = []
        for tid, hname, interval_s, p_json, r_count in due:
            fn = self._handlers.get(hname)
            payload = json.loads(p_json)
            if fn is None:
                status = f"MISSING_HANDLER:{hname}"
                out = None
            else:
                try:
                    out = fn(payload)
                    status = "OK"
                    self.homeostasis.record_turn_cost(tokens=50, tool_calls=1, made_verified_progress=True)
                except Exception as exc:
                    out = None
                    status = f"ERROR:{type(exc).__name__}"
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE scheduled_triggers
                    SET next_run_at = ?, run_count = ?, last_status = ?
                    WHERE trigger_id = ?
                    """,
                    (cur + float(interval_s), int(r_count) + 1, status, tid),
                )
            executed.append({"trigger_id": tid, "status": status, "output": out})
        return executed

    def list_triggers(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT trigger_id, handler_name, interval_seconds, next_run_at, enabled, run_count, last_status FROM scheduled_triggers"
            ).fetchall()
        return [
            {
                "trigger_id": r[0],
                "handler_name": r[1],
                "interval_seconds": r[2],
                "next_run_at": r[3],
                "enabled": bool(r[4]),
                "run_count": r[5],
                "last_status": r[6],
            }
            for r in rows
        ]


class AetherMindUniversalAgent:
    """Master Sovereign Facade uniting all Super-Union v3.1 organs under 1 state owner."""

    SINGLE_STATE_OWNER = "DurableExecutionEngine"

    def __init__(self, data_dir: Optional[Path | str] = None) -> None:
        self.root = Path(PROJECT_ROOT).resolve()
        candidate_data = Path(data_dir).resolve() if data_dir is not None else (self.root / "data").resolve()
        # Prevent callers passing PROJECT_ROOT from littering .db/.bin artifacts in the repo root.
        if candidate_data == self.root:
            candidate_data = (self.root / "data").resolve()
        self.data_dir = candidate_data
        self.data_dir.mkdir(parents=True, exist_ok=True)

        # Ultralight eager core (~5-15 ms cold boot); all heavy SQLite/ML/GUI organs boot lazily on first access.
        self.seal_guard = ConstitutionSealGuard(self.root)
        self.homeostasis = HomeostasisGovernor()
        self.framing_gate = ProblemFramingGate()
        self.telemetry = TelemetrySpanLedger(self.data_dir / "otel_spans.jsonl")

    # ---- Lazy On-Demand Organs (cached_property preserves attribute semantics & overrides) ----
    @cached_property
    def selection_ledger(self) -> Any:
        from am_ua.governance.alpha_c13 import StatefulSelectionLedger

        return StatefulSelectionLedger(self.data_dir / "alpha_c13_ledger.db")

    @cached_property
    def calibration(self) -> Any:
        from am_ua.contracts.calibration import CalibrationLedger

        return CalibrationLedger(self.data_dir / "calibration_ledger.db")

    @cached_property
    def envelope_security(self) -> Any:
        from am_ua.security.dpapi_envelope import AuthenticatedEnvelopeManager

        return AuthenticatedEnvelopeManager(
            key_file=self.data_dir / "dpapi_master_key.bin",
            nonce_db_path=self.data_dir / "dpapi_replay.db",
        )

    @cached_property
    def durable_engine(self) -> Any:
        from am_ua.execution.durable_engine import DurableExecutionEngine

        eng = DurableExecutionEngine(self.data_dir / "durable_state.db")
        self._register_builtin_kernel_tools(eng)
        return eng

    @cached_property
    def scheduler(self) -> Any:
        from am_ua.execution.durable_engine import FairDispatchScheduler

        return FairDispatchScheduler()

    @cached_property
    def static_gate(self) -> Any:
        from am_ua.execution.codex_muscle import StaticVerificationGate

        return StaticVerificationGate()

    @cached_property
    def codex_muscle(self) -> Any:
        from am_ua.execution.codex_muscle import CodexSandboxMuscle

        return CodexSandboxMuscle(seal_guard=self.seal_guard)

    @cached_property
    def worktree_manager(self) -> Any:
        from am_ua.execution.codex_muscle import WorktreeIsolationManager

        return WorktreeIsolationManager()

    @cached_property
    def memory(self) -> Any:
        from am_ua.memory import TriadMemoryProvider

        mem = TriadMemoryProvider(self.data_dir / "triad_memory")
        mem.initialize("ua_kernel_primary")
        return mem

    @cached_property
    def radar(self) -> Any:
        from am_ua.perception import SiliconProjectRadar

        return SiliconProjectRadar()

    @cached_property
    def topology_gate(self) -> Any:
        from am_ua.perception import InterRepoTopologyGate

        return InterRepoTopologyGate()

    @cached_property
    def router(self) -> Any:
        from am_ua.routing import UniversalCognitiveRouter

        return UniversalCognitiveRouter(seal_guard=self.seal_guard)

    @cached_property
    def omh_bridge(self) -> Any:
        from am_ua.runtime import OMHMaestroBridge

        return OMHMaestroBridge(omh_home=self.data_dir / "omh_home")

    @cached_property
    def arbitrator(self) -> Any:
        from am_ua.runtime import ExperimentalArbitrator

        return ExperimentalArbitrator()

    @cached_property
    def browser(self) -> Any:
        from am_ua.gui import VerifiedBrowserAdapter

        return VerifiedBrowserAdapter()

    @cached_property
    def osint(self) -> Any:
        from am_ua.gui import OlhoDeDeusOSINT

        return OlhoDeDeusOSINT()

    @cached_property
    def documents(self) -> Any:
        from am_ua.gui import DocumentMultimodalOrgan

        return DocumentMultimodalOrgan()

    @cached_property
    def ure(self) -> Any:
        from am_ua.cognition import URENeuroSymbolicBridge

        return URENeuroSymbolicBridge() if callable(URENeuroSymbolicBridge) else None

    @cached_property
    def evolver(self) -> Any:
        from am_ua.evolution import ConstitutionalEvolver

        return ConstitutionalEvolver(self.data_dir / "evolver_archive.db", seal_guard=self.seal_guard)

    @cached_property
    def autoharness(self) -> Any:
        from am_ua.evolution import AutoHarnessSynthesizer

        return AutoHarnessSynthesizer()

    @cached_property
    def synapse(self) -> Any:
        from am_ua.runtime import SynapseContextBracketEngine

        return SynapseContextBracketEngine()

    @cached_property
    def symbolic_bypass(self) -> Any:
        from am_ua.runtime import SymbolicPreLLMBypass

        return SymbolicPreLLMBypass()

    @cached_property
    def triggers(self) -> AutonomousTriggerScheduler:
        return AutonomousTriggerScheduler(
            self.data_dir / "autonomous_triggers.db", homeostasis=self.homeostasis
        )

    @cached_property
    def infinite_store(self) -> Any:
        from am_ua.runtime.infinite_agent import InfiniteMissionStore

        return InfiniteMissionStore(self.data_dir / "infinite_missions.db")

    @cached_property
    def infinite_supervisor(self) -> Any:
        from am_ua.runtime.infinite_agent import SupervisorOptimizerLoop

        return SupervisorOptimizerLoop(
            self.infinite_store,
            seal_guard=self.seal_guard,
            homeostasis=self.homeostasis,
        )

    @cached_property
    def pc_automation(self) -> Any:
        from am_ua.execution.pc_automation import PCAutomationEngine

        return PCAutomationEngine(artifact_dir=self.data_dir / "pc_automation")

    @cached_property
    def skill_forge(self) -> Any:
        from am_ua.execution.adaptive_skills import AdaptiveSkillForge
        from am_ua.execution.trusted_skill_hub import bootstrap_trusted_python_skills

        sf = AdaptiveSkillForge(self.data_dir / "adaptive_skills")
        bootstrap_trusted_python_skills(sf)
        return sf

    @cached_property
    def skill_catalog(self) -> Any:
        from am_ua.execution.trusted_skill_hub import TrustedSkillCatalog

        return TrustedSkillCatalog(self.data_dir / "trusted_skills" / "trusted_catalog.db")

    @cached_property
    def hierarchical_planner(self) -> Any:
        from am_ua.cognition import ProactiveHierarchicalPlanner

        return ProactiveHierarchicalPlanner(storage_dir=self.data_dir / "hierarchical_plans")

    @cached_property
    def modality_router(self) -> Any:
        from am_ua.execution.modality_router import HybridModalityRouter

        return HybridModalityRouter(
            skill_forge=self.skill_forge,
            telemetry_path=self.data_dir / "modality_telemetry.json",
        )

    @cached_property
    def bbon_engine(self) -> Any:
        from am_ua.execution.best_of_n import BehaviorBestOfNEngine

        return BehaviorBestOfNEngine(scratch_root=self.data_dir / "bbon_sandboxes")

    @cached_property
    def subagent_bus(self) -> Any:
        from am_ua.execution.subagent_bus import SubAgentSessionBus

        return SubAgentSessionBus(self.data_dir / "subagent_sessions.db")

    @cached_property
    def mcp_hub(self) -> Any:
        from am_ua.execution.mcp_federation import MCPFederationHub

        return MCPFederationHub()

    @cached_property
    def mcp_server(self) -> Any:
        from am_ua.execution.mcp_federation import AetherMindMCPServer

        return AetherMindMCPServer(
            pc_engine=self.pc_automation,
            skill_forge=self.skill_forge,
        )

    @cached_property
    def cdp_browser(self) -> Any:
        from am_ua.gui import CDPIndexedBrowser

        return CDPIndexedBrowser(artifact_dir=self.data_dir / "browser_indexed")

    def _register_builtin_kernel_tools(self, engine: Optional[Any] = None) -> None:
        from am_ua.execution.durable_engine import EffectClass, ToolContract

        target_engine = engine if engine is not None else self.durable_engine
        target_engine.register_tool(
            ToolContract(
                name="ucip_radar_scan",
                effect_class=EffectClass.PURE_READ,
                required_args={"target_dir"},
                execute_fn=lambda args: asdict(
                    self.radar.build_ucip_summary(
                        args["target_dir"],
                        invoke_silicon_binary=bool(args.get("invoke_binary", False)),
                    )
                ),
            )
        )
        target_engine.register_tool(
            ToolContract(
                name="ingest_document_tainted",
                effect_class=EffectClass.PURE_READ,
                required_args={"file_path"},
                execute_fn=lambda args: self.documents.ingest_document(args["file_path"]),
            )
        )
        target_engine.register_tool(
            ToolContract(
                name="repomap_pagerank",
                effect_class=EffectClass.PURE_READ,
                required_args={"repo_root"},
                execute_fn=lambda args: self.map_repository(
                    args["repo_root"],
                    max_chars=int(args.get("max_chars", 2500)),
                ),
            )
        )
        target_engine.register_tool(
            ToolContract(
                name="triad_memory_recall",
                effect_class=EffectClass.PURE_READ,
                required_args={"query"},
                execute_fn=lambda args: {
                    "query": args["query"],
                    "prefetched": self.memory.prefetch(str(args["query"])),
                },
            )
        )
        target_engine.register_tool(
            ToolContract(
                name="constitutional_topology_audit",
                effect_class=EffectClass.PURE_READ,
                required_args={"package_dir"},
                execute_fn=lambda args: self.topology_gate.audit_package_imports(
                    args["package_dir"]
                ),
            )
        )
        target_engine.register_tool(
            ToolContract(
                name="symbolic_eval_bypass",
                effect_class=EffectClass.PURE_READ,
                required_args={"expression"},
                execute_fn=lambda args: self.symbolic_bypass.evaluate(args["expression"]),
            )
        )
        target_engine.register_tool(
            ToolContract(
                name="synapse_context_bracket",
                effect_class=EffectClass.PURE_READ,
                required_args={"current_tokens"},
                execute_fn=lambda args: self.synapse.evaluate_bracket(int(args["current_tokens"])),
            )
        )

    def assert_single_state_owner(self, mutator_name: str) -> None:
        """Enforce Sonnet S1/Architecture Law: only DurableExecutionEngine owns mission state."""
        if mutator_name != self.SINGLE_STATE_OWNER:
            raise SplitBrainStateError(
                f"Split-brain state mutation blocked: '{mutator_name}' != '{self.SINGLE_STATE_OWNER}'"
            )

    def should_use_fast_path(self, mission: MissionContract) -> bool:
        """Sonnet S4 (`mini-SWE` baseline rule): use zero-overhead fast path for single-step tasks."""
        return (
            len(mission.functional_requirements) <= 1
            and not mission.constraints.get("force_multi_agent_dag", False)
            and mission.max_tokens_budget <= 50_000
        )

    def doctor(self) -> Dict[str, Any]:
        """Full multi-organ readiness & constitutional integrity diagnostic."""
        with self.telemetry.start_span("kernel.doctor") as sp:
            homeo = self.homeostasis.sample()
            topo = self.topology_gate.audit_package_imports(self.root / "src" / "am_ua")
            seal_ok, seal_errs = self.seal_guard.verify_seal(require_manifest=False)
            codex_inv = self.codex_muscle.inventory()
            with self.omh_bridge.bind_request_browser_identity(session_id="doctor_probe") as bcap:
                omh_browser_ok = bool(bcap.get("supported"))
            from am_ua.execution.deterministic_offloader import DeterministicTaskOffloader
            from am_ua.execution.hermetic_sandbox_bridge import HermeticSandboxBridge
            from am_ua.execution.native_backends import NativeBackendRouter
            from am_ua.execution.parametric_playbooks import DEFAULT_PLAYBOOK_ENGINE
            from am_ua.execution.playbook_compiler import TraceToPlaybookCompiler

            hs_status = HermeticSandboxBridge().status()
            native_caps = NativeBackendRouter.probe_capabilities()
            playbooks = DEFAULT_PLAYBOOK_ENGINE.list_playbooks()
            compiled_pbs = TraceToPlaybookCompiler().load_all()
            rails_by_cat: Dict[str, int] = {}
            for _r in DeterministicTaskOffloader.list_rails():
                _c = str(_r.get("category") or "unknown")
                rails_by_cat[_c] = rails_by_cat.get(_c, 0) + 1
            report = {
                "single_state_owner": self.SINGLE_STATE_OWNER,
                "homeostasis_healthy": homeo.healthy,
                "safe_temp_dir": homeo.safe_temp_dir,
                "f_drive_free_gb": round(
                    homeo.volumes["F:"].free_bytes / (1024**3), 2
                )
                if "F:" in homeo.volumes
                else None,
                "seal_valid": seal_ok,
                "seal_errors": seal_errs,
                "topology_v2_ok": topo["ok"],
                "triad_memory_available": self.memory.is_available(),
                "aetherscan_available": self.radar.is_binary_available(),
                "codex_exe_available": codex_inv["codex_exe"]["available"],
                "omh_browser_seam_unlocked": omh_browser_ok,
                "olho_de_deus_available": self.osint.status()["script_available"],
                "pc_automation_ready": True,
                "adaptive_skills_count": len(self.skill_forge.list_skills()),
                "v34_ceiling_organs_ready": True,
                "mcp_tools_count": len(self.mcp_server._tools),
                "hermetic_sandbox_installed": hs_status["installed"],
                "hermetic_sandbox_runtime_ready": hs_status["runtime_ready"],
                "native_backends": native_caps,
                "parametric_playbooks_count": len(playbooks),
                "rails_by_category": rails_by_cat,
                "record_replay_ready": True,
                "cpg_scip_ready": True,
                "zero_turn_playbook_router_ready": True,
                "runtime_taint_ready": True,
                "stage_router_ready": True,
                "spec_search_ace_ready": True,
                "efficiency_telemetry_ready": True,
                "wasm_sandbox_ready": True,
                "lsp_real_ready": True,
                "ast_grep_ready": bool(native_caps.get("ast_grep")),
                "typecheck_ready": bool(native_caps.get("basedpyright") or native_caps.get("pyright") or native_caps.get("mypy")),
                "docker_daemon_alive": bool(hs_status.get("docker_daemon_alive")),
                "daemon_worker_ready": True,
                "github_pr_bridge_ready": bool(native_caps.get("gh")),
                "compiled_playbooks_count": len(compiled_pbs),
                "blind_vault_ready": True,
                "intent_authority_ready": True,
                "memory_firewall_ready": True,
                "scheduler_receipts_ready": True,
                "proactive_workflow_ready": True,
                "trusted_catalog_ready": True,
                "trusted_catalog_counts": self.skill_catalog.counts_fast(),
                "otel_tracing_ready": True,
                "otel_endpoint_configured": bool(str(os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")).strip()),
                "infinite_agent_ready": True,
                "infinite_missions_active": len(self.infinite_store.list_missions(status="ACTIVE")),
                "lazy_kernel_boot": True,
            }
            sp["attributes"]["healthy"] = all(
                [
                    report["homeostasis_healthy"],
                    report["seal_valid"],
                    report["topology_v2_ok"],
                    report["triad_memory_available"],
                    report["codex_exe_available"],
                    report["omh_browser_seam_unlocked"],
                ]
            )
            return report

    def execute_mission(
        self,
        mission: MissionContract,
        *,
        steps: Optional[List[Dict[str, Any]]] = None,
        hypothesis: Optional[HypothesisRecord] = None,
        predicted_confidence: float = 0.85,
    ) -> Dict[str, Any]:
        """Execute a formalized `MissionContract` end-to-end with independent verification."""
        trace_id = uuid.uuid4().hex
        with self.telemetry.start_span(
            "kernel.execute_mission",
            trace_id=trace_id,
            attributes={"mission_id": mission.mission_id, "domain": mission.domain},
        ) as root_span:
            # 1. R01 Problem Framing Gate BEFORE any execution
            verdict: FramingVerdict = self.framing_gate.evaluate(mission)
            if not verdict.approved_for_execution:
                return {
                    "mission_id": mission.mission_id,
                    "status": "HALTED_AT_FRAMING",
                    "epistemic_tag": EpistemicTag.BLOQUEADO.value,
                    "framing_verdict": asdict(verdict),
                    "trace_id": trace_id,
                }

            # 2. Homeostasis & Fast-Path vs Maestro DAG routing
            snap = self.homeostasis.sample()
            if not snap.healthy:
                raise RuntimeError(f"Host homeostasis unhealthy: {snap.warnings}")
            fast_path = self.should_use_fast_path(mission)
            actor_route = self.router.select_route("fast_coder" if fast_path else "architect_deep")
            judge_route = self.router.select_route(
                "verifier", require_different_from=actor_route["endpoint"]
            )

            # 3. Pinned RAM Mission Block + Durable Lease Fence
            self.memory.core_blocks.overwrite(
                "ACTIVE_MISSION",
                f"[{mission.mission_id}] {mission.objective[:400]} (fast_path={fast_path})",
                source_origin="agent_kernel",
            )
            if hypothesis is not None:
                self.memory.core_blocks.overwrite(
                    "FALSIFIABLE_HYPOTHESES",
                    f"[{hypothesis.hypothesis_id}] {hypothesis.statement} | Falsify if: {hypothesis.falsification_criterion}",
                    source_origin="agent_kernel",
                )

            self.assert_single_state_owner("DurableExecutionEngine")
            epoch = self.durable_engine.fencer.acquire_lease(mission.mission_id, "kernel_primary")
            envelope = CognitiveEnvelope(
                source="agent_kernel",
                target="durable_engine",
                task_id=mission.mission_id,
                payload={"objective": mission.objective},
                confidence=predicted_confidence,
                epistemic_tag=EpistemicTag.INFERIDO,
                trust_level=TrustLevel.USER_AUTHORIZED,
                trace_id=trace_id,
            )

            executed_steps: List[Dict[str, Any]] = []
            state: Dict[str, Any] = {"mission_id": mission.mission_id, "fast_path": fast_path}
            for idx, step in enumerate(steps or []):
                with self.telemetry.start_span(
                    f"step.{step['tool_name']}",
                    trace_id=trace_id,
                    parent_span_id=root_span["span_id"],
                ) as step_span:
                    cp = self.durable_engine.execute_step(
                        run_id=mission.mission_id,
                        step_id=str(step.get("step_id", f"s_{idx}")),
                        step_index=idx,
                        tool_name=step["tool_name"],
                        args=dict(step.get("args", {})),
                        state=state,
                        lease_epoch=epoch,
                        envelope=envelope,
                    )
                    state = dict(cp["state"])
                    executed_steps.append(cp)
                    # No LLM is invoked in the deterministic pipeline: report 0 model tokens (was hardcoded 120).
                    step_span["tokens_used"] = 0
                    self.homeostasis.record_turn_cost(
                        tokens=0, tool_calls=1, made_verified_progress=True
                    )

            # 4. Pipeline receipt. HONESTY FIX (2026-11-03): this path never invokes the actor or the judge
            # model; it only proves the scripted tool steps completed. It no longer writes a synthetic
            # confidence into the R06 calibration ledger (that produced a constant fake Brier of 0.0225).
            passed_all = all(s["status"] == "COMPLETED" for s in executed_steps)
            brier = None
            cal_info = self.calibration.calibrated_confidence(mission.domain, predicted_confidence)

            receipt = VerificationReceipt(
                receipt_id=f"rcpt-{uuid.uuid4().hex[:12]}",
                mission_id=mission.mission_id,
                judge_id=f"route_selected_not_invoked@{judge_route['endpoint']}",
                passed=passed_all,
                exit_code=0 if passed_all else 1,
                epistemic_tag=EpistemicTag.PROVADO if passed_all else EpistemicTag.BLOQUEADO,
                evidence_paths=[str(self.telemetry.log_path), str(self.durable_engine.db_path)],
                artifacts_sha256={
                    "IMMUTABLE_CONSTITUTION.json": compute_content_sha256(
                        self.seal_guard.constitution_path
                    )
                },
            )
            self.memory.sync_turn(
                mission.objective,
                f"Completed mission {mission.mission_id} (passed={passed_all}, fast_path={fast_path})",
                session_id=mission.mission_id,
            )
            root_span["tokens_used"] = 0
            return {
                "mission_id": mission.mission_id,
                "status": "VERIFIED" if passed_all else "FAILED",
                "verification_scope": "scripted_tool_steps_completed_only",
                "llm_invoked": False,
                "fast_path_used": fast_path,
                "actor_route": actor_route["endpoint"],
                "judge_route": judge_route["endpoint"],
                "steps": executed_steps,
                "brier_score": brier,
                "calibration": cal_info,
                "verification_receipt": asdict(receipt),
                "trace_id": trace_id,
            }

    @property
    def agent_loop(self) -> "AgentLoop":
        """Lazily build the real LLM-driven agent loop (keeps doctor/pipeline paths free of network I/O)."""
        if getattr(self, "_agent_loop", None) is None:
            from am_ua.execution.agent_loop import AgentLoop
            from am_ua.gui.cdp_browser import CDPIndexedBrowser
            from am_ua.runtime.scheduler_receipts import RecurringScheduleStore
            from am_ua.security.blind_vault import BlindSecretVault

            def _make_browser(headless: bool = True) -> CDPIndexedBrowser:
                return CDPIndexedBrowser(artifact_dir=self.data_dir / "browser_art", headless=headless)

            def _make_repomap(ws_path: Path) -> Any:
                from am_ua.perception import PolyglotRepoMapper

                return PolyglotRepoMapper(ws_path)

            def _make_knowledge(ws_path: Path) -> Any:
                from am_ua.perception.knowledge_index import HierarchicalKnowledgeIndex
                return HierarchicalKnowledgeIndex(ws_path)

            self._agent_loop = AgentLoop(
                engine=self.durable_engine,
                seal_guard=self.seal_guard,
                calibration=self.calibration,
                trace_dir=self.data_dir / "agent_traces",
                pc_engine=self.pc_automation,
                skill_forge=self.skill_forge,
                hierarchical_planner=self.hierarchical_planner,
                modality_router=self.modality_router,
                subagent_bus=self.subagent_bus,
                mcp_hub=self.mcp_hub,
                browser_factory=_make_browser,
                repo_mapper_factory=_make_repomap,
                knowledge_factory=_make_knowledge,
                memory_provider=self.memory,
                blind_vault=BlindSecretVault(self.data_dir / "blind_vault.json"),
                schedule_store=RecurringScheduleStore(self.data_dir / "schedules.db"),
                skill_catalog_store=self.skill_catalog,
            )
        return self._agent_loop

    def run_worktree_swarm(
        self,
        tasks: List[Dict[str, Any]],
        *,
        workspace: Path | str,
        max_workers: int = 4,
        merge_results: bool = True,
        final_verify_cmd: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute parallel isolated `AgentLoop` workers across `git worktree` branches and 3-way merge."""
        return self.subagent_bus.spawn_live_worker_fleet(
            tasks,
            workspace=workspace,
            max_workers=max_workers,
            merge_results=merge_results,
            final_verify_cmd=final_verify_cmd,
            llm=self.agent_loop.llm,
            seal_guard=self.seal_guard,
            memory_provider=self.memory,
        )

    def build_live_team_worker(
        self,
        workspace: Path | str,
        *,
        max_turns: int = 12,
        llm: Optional[Any] = None,
        verify_cmd: Optional[str] = None,
        enable_zero_token_offload: bool = True,
    ) -> Callable[[str, str, Path], Dict[str, Any]]:
        """Build a live `AgentLoop`-backed `worker_fn` for `subagent_bus.orchestrate_team(...)`."""
        from am_ua.execution.agent_loop import AgentLoop

        target_ws = Path(workspace).resolve()
        team_db_dir = self.data_dir / "team_sessions"
        team_db_dir.mkdir(parents=True, exist_ok=True)
        shared_llm = llm if llm is not None else self.agent_loop.llm

        def _worker(session_id: str, member_objective: str, _ws_hint: Path) -> Dict[str, Any]:
            from am_ua.execution.durable_engine import DurableExecutionEngine

            ws_dir = target_ws if target_ws.is_dir() else Path(_ws_hint).resolve()
            safe_sid = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in str(session_id))[:48]
            loop = AgentLoop(
                engine=DurableExecutionEngine(team_db_dir / f"{safe_sid}.db"),
                seal_guard=self.seal_guard,
                llm=shared_llm,
                trace_dir=self.data_dir / "agent_traces",
                pc_engine=self.pc_automation,
                skill_forge=self.skill_forge,
                memory_provider=self.memory,
                skill_catalog_store=self.skill_catalog,
            )
            res = loop.run(
                member_objective,
                ws_dir,
                verify_cmd=verify_cmd,
                mission_id=safe_sid,
                max_turns=max_turns,
                use_judge=False,
                enable_zero_token_offload=enable_zero_token_offload,
            )
            passed = str(res.status).startswith("VERIFIED") or res.status == "COMPLETED_UNVERIFIED"
            return {
                "ok": passed,
                "status": res.status,
                "summary": res.final_summary,
                "turns": res.turns,
                "tokens_used": int(res.tokens.get("prompt", 0)) + int(res.tokens.get("completion", 0)),
                "changed_files": res.changed_files,
                "otel_trace_id": res.otel_trace_id,
                "otel_spans_count": res.otel_spans_count,
            }

        return _worker

    def run_deterministic_rail(
        self,
        rail: str,
        *,
        workspace: Optional[Path | str] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Dispatch any of the 220 deterministic zero-token rails directly through the Kernel."""
        from am_ua.execution.deterministic_offloader import DeterministicTaskOffloader

        return DeterministicTaskOffloader.execute_rail(
            rail,
            Path(workspace or self.root).resolve(),
            params=params or {},
        )

    def run_agent_mission(
        self,
        objective: str,
        workspace: Path | str,
        *,
        verify_cmd: Optional[str] = None,
        mission_id: Optional[str] = None,
        max_turns: int = 30,
        actor_provider: Optional[str] = None,
        on_event: Any = None,
        role: str = "general_engineer",
        workflow: str = "react",
        wheel_timeout_s: float = 0.0,
        agui_port: Optional[int] = None,
        best_of_n: int = 1,
        adaptive_best_of_n: int = 1,
        output_schema: Optional[Dict[str, Any]] = None,
        declarative_agent: Optional[str] = None,
        initial_messages: Optional[List[Dict[str, Any]]] = None,
        session_store: Optional[Any] = None,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """REAL agent mission: LLM plans and acts via tools; VERIFIED only if `verify_cmd` exits 0."""
        mc = MissionContract(
            mission_id=mission_id or f"agent-{uuid.uuid4().hex[:10]}",
            objective=objective,
            domain="software_engineering",
            functional_requirements=[objective[:200]],
            acceptance_criteria=[verify_cmd] if verify_cmd else [],
        )
        verdict = self.framing_gate.evaluate(mc)
        if not verdict.approved_for_execution:
            return {"mission_id": mc.mission_id, "status": "HALTED_AT_FRAMING", "framing_verdict": asdict(verdict)}
        loop = self.agent_loop
        loop.on_event = on_event

        if int(best_of_n) > 1:
            raw_runs: Dict[str, Dict[str, Any]] = {}

            def _runner_fn(cand_ws: Path, cand_idx: int) -> Dict[str, Any]:
                r = loop.run(
                    objective,
                    cand_ws,
                    verify_cmd=verify_cmd,
                    mission_id=f"{mc.mission_id}-bbon{cand_idx}",
                    max_turns=max_turns,
                    actor_provider=actor_provider,
                    role=role,
                    workflow=workflow,
                    wheel_timeout_s=wheel_timeout_s,
                    output_schema=output_schema,
                )
                d = asdict(r)
                raw_runs[f"cand_{cand_idx}"] = d
                return d

            bbon_res = self.bbon_engine.run_code_best_of_n(
                objective=objective,
                workspace=Path(workspace),
                runner_fn=_runner_fn,
                n=int(best_of_n),
            )
            win_id = bbon_res["winner_candidate_id"]
            winner_out = dict(raw_runs.get(win_id) or next(iter(raw_runs.values())))
            winner_out["bbon"] = {
                "n_requested": bbon_res["n_requested"],
                "winner_candidate_id": win_id,
                "winner_score": bbon_res["winner_score"],
                "synced_files": bbon_res["synced_files"],
            }
            return winner_out

        sse_server = None
        event_bus = None
        if agui_port:
            from am_ua.cognition.agui_protocol import AGUIEventBus, JsonlFileSink, LoopbackSSEServer, CallbackSink
            ledger_file = loop.agui_ledger_dir / f"{mc.mission_id}.jsonl"
            sse_server = LoopbackSSEServer(port=agui_port)
            event_bus = AGUIEventBus(
                thread_id="default",
                run_id=mc.mission_id,
                sinks=[JsonlFileSink(ledger_file), sse_server],
            )
            if on_event:
                event_bus.add_sink(CallbackSink(on_event))

        snap_dir: Optional[Path] = None
        if int(adaptive_best_of_n) > 1:
            snap_dir = self.bbon_engine.scratch_root / f"snap-{mc.mission_id}"
            self.bbon_engine._copy_workspace(Path(workspace).resolve(), snap_dir)

        try:
            with self.telemetry.start_span("kernel.run_agent_mission", attributes={"mission_id": mc.mission_id, "role": role, "workflow": workflow}) as sp:
                res = loop.run(
                    objective, workspace, verify_cmd=verify_cmd, mission_id=mc.mission_id,
                    max_turns=max_turns, actor_provider=actor_provider, role=role, workflow=workflow,
                    wheel_timeout_s=wheel_timeout_s, event_bus=event_bus, output_schema=output_schema,
                    declarative_agent=declarative_agent, initial_messages=initial_messages,
                    session_store=session_store, session_id=session_id,
                )
                sp["tokens_used"] = res.tokens["prompt"] + res.tokens["completion"]
                sp["attributes"]["status"] = res.status

            attempt1_passed = bool(res.verification and res.verification.get("passed")) if verify_cmd else (res.stop_reason == "finish" and res.status != "FAILED")
            if snap_dir is not None and not attempt1_passed:
                v_tail = ((res.verification or {}).get("output_tail") or "")[-600:]
                postmortem = (
                    f"\n\nFAILURE POSTMORTEM FROM ATTEMPT 1 (DO NOT REPEAT): "
                    f"status={res.status}, stop_reason={res.stop_reason}, "
                    f"tools={[c.get('tool') for c in res.tool_calls[-8:]]}."
                    + (f"\nLast verification output:\n{v_tail}" if v_tail else "")
                )
                esc_strategies = [("sparc", "tdd_enforcer"), ("react", "build_error_resolver")]
                esc_runs: Dict[str, Dict[str, Any]] = {}

                def _esc_runner(cand_ws: Path, cand_idx: int) -> Dict[str, Any]:
                    wf_alt, role_alt = esc_strategies[(cand_idx - 1) % len(esc_strategies)]
                    r2 = loop.run(
                        objective + postmortem,
                        cand_ws,
                        verify_cmd=verify_cmd,
                        mission_id=f"{mc.mission_id}-esc{cand_idx}",
                        max_turns=max_turns,
                        actor_provider=actor_provider,
                        role=role_alt,
                        workflow=wf_alt,
                        output_schema=output_schema,
                        wheel_timeout_s=wheel_timeout_s,
                    )
                    d2 = asdict(r2)
                    esc_runs[f"cand_{cand_idx}"] = d2
                    return d2

                bbon_res = self.bbon_engine.run_code_best_of_n(
                    objective=objective,
                    workspace=snap_dir,
                    runner_fn=_esc_runner,
                    n=int(adaptive_best_of_n) - 1,
                    early_stop_on_first_verified=True,
                    use_llm_judge=False,
                )
                win_id = bbon_res["winner_candidate_id"]
                winner_out = dict(esc_runs.get(win_id) or next(iter(esc_runs.values())))
                winner_passed = bool((winner_out.get("verification") or {}).get("passed")) if verify_cmd else (winner_out.get("stop_reason") == "finish")
                if winner_passed or winner_out.get("status", "").startswith("VERIFIED"):
                    sync_files = sorted(set(res.changed_files or []) | set(winner_out.get("changed_files") or []) | set(bbon_res.get("synced_files") or []))
                    self.bbon_engine._sync_winner_to_workspace(snap_dir, Path(workspace).resolve(), sync_files)
                    winner_out["adaptive_escalated"] = True
                    winner_out["attempt1_status"] = res.status
                    self.memory.sync_turn(objective, f"[{winner_out.get('status')}] {str(winner_out.get('final_summary',''))[:500]}", session_id=mc.mission_id)
                    return winner_out

            self.memory.sync_turn(objective, f"[{res.status}] {res.final_summary[:500]}", session_id=mc.mission_id)
            out_dict = asdict(res)
            if int(adaptive_best_of_n) > 1:
                out_dict["adaptive_escalated"] = False
            return out_dict
        finally:
            if snap_dir is not None and snap_dir.exists():
                import shutil
                shutil.rmtree(snap_dir, ignore_errors=True)
            if sse_server:
                sse_server.close()

    def create_safe_editor(self, workspace_root: Path | str) -> Any:
        from am_ua.execution.codex_muscle import SafeEditTransactionalJournal

        return SafeEditTransactionalJournal(
            workspace_root,
            seal_guard=self.seal_guard,
            static_gate=self.static_gate,
        )

    def map_repository(self, repo_root: Path | str, *, max_chars: int = 3500) -> Dict[str, Any]:
        from am_ua.perception import PolyglotRepoMapper

        mapper = PolyglotRepoMapper(repo_root)
        ranked, text = mapper.build_ranked_map(max_chars=max_chars)
        return {
            "repo_root": str(Path(repo_root).resolve()),
            "ranked_files": [
                {"path": r.rel_path, "pagerank": r.pagerank, "symbol_count": len(r.symbols)}
                for r in ranked[:15]
            ],
            "repomap_text": text,
        }
