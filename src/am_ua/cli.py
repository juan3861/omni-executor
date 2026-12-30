#!/usr/bin/env python3
"""CLI Entrypoint for AetherMind Universal Agent (`aether-ua.cmd`) (P6.1)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from am_ua.agent_kernel import AetherMindUniversalAgent
from am_ua.cli_parser import CLI_SUBACTION_MAP, build_cli_parser
from am_ua.contracts.contracts import MissionContract
from am_ua.lifecycle.handoff_exporter import HandoffPackExporter
from am_ua.runtime.agentic_cli_io import (
    CLIExitCode,
    CLI_ERROR_CATALOG,
    HistoryRefError,
    TaskHistoryLedger,
    detect_caller_agent,
    emit_cli_result,
    exit_code_for_error,
    load_omni_context,
    log_cli_stderr,
    read_piped_stdin,
    slugify_label,
)
from am_ua.runtime.batch_manifest import BatchManifestRunner
from am_ua.runtime.chain_and_watch import (
    ChainStepRegistry,
    ChainValidationError,
    build_unified_plan_card,
    generate_shell_completion,
    resolve_proxy_env,
    supports_inline_images,
)


def fix_mangled_string(s: str) -> str:
    """Restore UTF-8 strings mangled by Windows PowerShell cp1252/cp850 codepages."""
    for enc in ("cp1252", "cp850", "cp437", "iso-8859-1"):
        try:
            return s.encode(enc).decode("utf-8")
        except UnicodeError:
            continue
    return s


def main(argv: list[str] | None = None) -> int:
    parser, sub = build_cli_parser(ROOT)

    args = parser.parse_args(argv)
    ndjson_mode = bool(getattr(args, "ndjson", False))

    # Short-circuit upstream broken UNIX pipes immediately (never waste turns/credits)
    piped = read_piped_stdin() if args.cmd in ("det", "batch", "history") else None
    if piped and piped.get("kind") == "piped_error":
        code = int(piped.get("exit_code") or CLIExitCode.TASK_FAILED)
        emit_cli_result(
            {"ok": False, "error": piped["error"], "exit_code": code, "propagated_from_pipe": True},
            compact_ndjson=True if ndjson_mode else None,
        )
        return code

    if args.cmd == "completion":
        script_txt = generate_shell_completion(args.shell, list(sub.choices.keys()), CLI_SUBACTION_MAP)
        sys.stdout.write(script_txt)
        sys.stdout.flush()
        return 0

    if args.cmd == "spec":
        from am_ua.execution.project_instructions import SpecDrivenWorkflow

        ws_sp = Path(args.workspace).resolve()
        if args.action == "list":
            spec_list = SpecDrivenWorkflow.list_specs(ws_sp)
            emit_cli_result({"ok": True, "count": len(spec_list), "specs": spec_list}, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "init":
            slug = args.slug or "feature"
            res = SpecDrivenWorkflow.init_spec(
                ws_sp,
                slug,
                title=fix_mangled_string(args.title or slug),
                objective=fix_mangled_string(args.objective or args.title or slug),
                overwrite=bool(args.overwrite),
            )
            emit_cli_result(res, compact_ndjson=True if ndjson_mode else None)
            return 0 if res.get("ok") else 1
        if args.action == "show":
            res = SpecDrivenWorkflow.load_spec(ws_sp, args.slug)
            emit_cli_result(res, compact_ndjson=True if ndjson_mode else None)
            return 0 if res.get("ok") else 1
        if args.action == "done":
            res = SpecDrivenWorkflow.mark_task(ws_sp, args.slug, args.task_id or "T01", done=True)
            emit_cli_result(res, compact_ndjson=True if ndjson_mode else None)
            return 0 if res.get("ok") else 1

    if args.cmd == "agents":
        from am_ua.execution.declarative_agents import DeclarativeAgentRegistry

        agent_reg = DeclarativeAgentRegistry(Path(args.workspace).resolve())
        if args.action == "list":
            agent_items = agent_reg.list_agents()
            emit_cli_result({"ok": True, "count": len(agent_items), "agents": agent_items}, compact_ndjson=True if ndjson_mode else None)
            return 0
        agent_spec = agent_reg.get(args.name)
        if agent_spec is None:
            emit_cli_result({"ok": False, "error": f"Declarative agent '{args.name}' not found"}, compact_ndjson=True if ndjson_mode else None)
            return 1
        emit_cli_result({"ok": True, "agent": agent_spec.to_dict()}, compact_ndjson=True if ndjson_mode else None)
        return 0

    if args.cmd == "session":
        from am_ua.runtime.session_store import SessionConversationStore

        ws_se = Path(args.workspace).resolve()
        s_db = Path(args.db).resolve() if args.db else (ws_se / ".omni" / "sessions.db")
        sess_conv_store = SessionConversationStore(s_db)
        if args.action == "list":
            sess_items = sess_conv_store.list_sessions(limit=args.limit)
            emit_cli_result({"ok": True, "db": str(s_db), "count": len(sess_items), "sessions": sess_items}, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "show":
            sess_rec = sess_conv_store.load_session(args.session_id)
            if sess_rec is None:
                emit_cli_result({"ok": False, "error": f"Session '{args.session_id}' not found"}, compact_ndjson=True if ndjson_mode else None)
                return 1
            emit_cli_result({"ok": True, "session": sess_rec}, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "fork":
            try:
                forked = sess_conv_store.fork_session(args.session_id, new_session_id=args.new_id)
                emit_cli_result(forked, compact_ndjson=True if ndjson_mode else None)
                return 0
            except KeyError as exc:
                emit_cli_result({"ok": False, "error": str(exc)}, compact_ndjson=True if ndjson_mode else None)
                return 1

    if args.cmd == "sandbox":
        from am_ua.execution.hermetic_sandbox_bridge import HermeticSandboxBridge
        from am_ua.execution.os_kernel_sandbox import (
            KernelSandboxSpec,
            OSKernelSandbox,
            build_bwrap_command,
            build_seatbelt_profile,
        )
        from am_ua.security.egress_proxy import EgressNetworkPolicy

        ws_sb = Path(args.workspace).resolve()
        if args.action == "probe":
            sb_probe = HermeticSandboxBridge().probe_isolation_backends()
            emit_cli_result({"ok": True, "sandbox": sb_probe}, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "preview":
            plat_prev = sys.platform if args.platform == "auto" else args.platform
            sb_spec = KernelSandboxSpec(
                workspace=ws_sb,
                allow_network=bool(args.allow_network),
                memory_mb=int(args.memory_mb),
                timeout_s=float(args.timeout),
            )
            sample_cmd = args.target or "echo sandbox-ok"
            out_prev: Dict[str, Any] = {
                "ok": True,
                "platform": plat_prev,
                "linux_bwrap_argv": build_bwrap_command(sb_spec, sample_cmd),
                "macos_seatbelt_profile": build_seatbelt_profile(sb_spec),
            }
            emit_cli_result(out_prev, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "proxy-check":
            epol = (
                EgressNetworkPolicy(
                    allowed_domains=tuple(args.allow_domain or ()),
                    blocked_domains=tuple(args.block_domain or ()),
                    resolve_dns_ssrf=False,
                )
                if (args.allow_domain or args.block_domain)
                else (EgressNetworkPolicy.load_from_workspace(ws_sb) or EgressNetworkPolicy(resolve_dns_ssrf=False))
            )
            raw_t = (args.target or "").strip()
            t_host, t_port = (raw_t.rsplit(":", 1)[0], int(raw_t.rsplit(":", 1)[1])) if ":" in raw_t and raw_t.rsplit(":", 1)[1].isdigit() else (raw_t, 443)
            ok_eg, why_eg = epol.evaluate(t_host, t_port, resolve_dns=False)
            emit_cli_result(
                {"ok": True, "host": t_host, "port": t_port, "allowed": ok_eg, "reason": why_eg, "policy": epol.to_dict()},
                compact_ndjson=True if ndjson_mode else None,
            )
            return 0
        if args.action == "run":
            if not (args.target or "").strip():
                emit_cli_result({"ok": False, "error": "Command target required for `sandbox run`"}, compact_ndjson=True if ndjson_mode else None)
                return 1
            run_pol: EgressNetworkPolicy | None = None
            if args.allow_domain or args.block_domain:
                run_pol = EgressNetworkPolicy(
                    allowed_domains=tuple(args.allow_domain or ()),
                    blocked_domains=tuple(args.block_domain or ()),
                )
            sb_res = OSKernelSandbox.run(
                args.target,
                workspace=ws_sb,
                allow_network=bool(args.allow_network),
                network_policy=run_pol,
                memory_mb=int(args.memory_mb),
                timeout_s=float(args.timeout),
            )
            emit_cli_result(sb_res, compact_ndjson=True if ndjson_mode else None)
            return 0 if sb_res.get("ok") else 1

    if args.cmd == "app-server":
        from am_ua.runtime.app_server import OmniAppServer

        ws_as = Path(args.workspace).resolve()
        app_srv = OmniAppServer(
            ws_as,
            host=str(args.host),
            port=int(args.port),
            auth_token=(str(args.token).strip() or None),
        )
        info_as = app_srv.start()
        emit_cli_result(
            {
                "ok": True,
                "service": "omni-app-server",
                "version": "18.0.0",
                "ws_url": info_as["ws_url"],
                "health_url": info_as["health_url"],
                "port": info_as["port"],
                "token": app_srv.auth_token,
                "workspace": str(ws_as),
            },
            compact_ndjson=True if ndjson_mode else None,
        )
        if args.no_block:
            app_srv.stop()
            return 0
        try:
            import time as _t

            while app_srv.is_running:
                _t.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            app_srv.stop()
        return 0

    if args.cmd == "telemetry":
        from am_ua.execution.otel_tracing import OmniTracer, summarize_trace_dir

        ws_tel = Path(args.workspace).resolve()
        t_dir = Path(args.trace_dir).resolve() if args.trace_dir else (ws_tel / ".omni" / "traces")
        if args.action == "status":
            summary = summarize_trace_dir(t_dir, limit=args.limit)
            emit_cli_result(summary, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "export":
            summary = summarize_trace_dir(t_dir, limit=args.limit)
            tracer = OmniTracer(service_name="omni-executor", service_version="16.0.0")
            with tracer.start_span("cli.telemetry.export", {"trace_dir": str(t_dir), "spans_found": summary["span_count"]}):
                pass
            flush_res = tracer.flush_otlp()
            emit_cli_result(
                {
                    "ok": True,
                    "action": "export",
                    "trace_dir": str(t_dir),
                    "spans_found": summary["span_count"],
                    "otlp_payload": tracer.to_otlp_payload(),
                    "flush": flush_res,
                },
                compact_ndjson=True if ndjson_mode else None,
            )
            return 0

    if args.cmd == "infinite":
        from am_ua.governance.seal_guard import ConstitutionSealGuard
        from am_ua.runtime.infinite_agent import (
            InfiniteMissionStore,
            MetricHierarchy,
            MetricSpec,
            SupervisorOptimizerLoop,
            build_llm_strategist,
        )

        ws_inf = Path(args.workspace).resolve()
        db_path = Path(args.db).resolve() if args.db else (ws_inf / ".omni" / "infinite_missions.db")
        store = InfiniteMissionStore(db_path)
        sup = SupervisorOptimizerLoop(store, seal_guard=ConstitutionSealGuard(ROOT))

        def _maybe_strategist() -> Any:
            if not getattr(args, "llm", False):
                return None
            from am_ua.cognition.llm_client import LLMClient

            return build_llm_strategist(
                LLMClient(),
                prefer_provider=(args.provider or None),
            )

        if args.action == "create":
            raw_grs = json.loads(args.guardrails or "[]")
            specs = tuple(MetricSpec.from_dict(g) for g in raw_grs)
            hier = MetricHierarchy(
                primary_metric=args.metric,
                direction=args.direction,
                target_value=args.target,
                guardrails=specs,
            )
            mission = store.create_mission(
                name=fix_mangled_string(args.name),
                objective=fix_mangled_string(args.objective or args.name),
                hierarchy=hier,
                budget_usd_cap=args.budget_cap,
                min_interval_s=args.min_interval,
                max_interval_s=args.max_interval,
            )
            emit_cli_result({"ok": True, "mission": mission}, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "list":
            missions = store.list_missions()
            emit_cli_result({"ok": True, "count": len(missions), "missions": missions}, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "record":
            if not args.id:
                emit_cli_result({"ok": False, "error": "--id is required for 'infinite record'"}, compact_ndjson=True if ndjson_mode else None)
                return 2
            metrics_dict = json.loads(args.metrics or "{}")
            rec = store.record_fast_path_outcome(
                args.id,
                variant_id=args.variant,
                metrics=metrics_dict,
                cost_usd=args.cost_usd,
            )
            emit_cli_result(rec, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "bet":
            if not args.id:
                emit_cli_result({"ok": False, "error": "--id is required for 'infinite bet'"}, compact_ndjson=True if ndjson_mode else None)
                return 2
            bet = store.propose_bet(
                args.id,
                hypothesis=fix_mangled_string(args.hypothesis or f"Test variant {args.variant}"),
                variant_id=args.variant,
                mutation_spec=json.loads(args.mutation or "{}"),
                allocated_budget_usd=args.bet_budget,
                min_samples=args.min_samples,
                promote_threshold=args.promote_threshold,
            )
            emit_cli_result({"ok": True, "bet": bet}, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "cycle":
            strat_fn = _maybe_strategist()
            out_cyc = sup.run_cycle(args.id, strategist_fn=strat_fn) if args.id else sup.run_due_cycles(strategist_fn=strat_fn)
            emit_cli_result(out_cyc, compact_ndjson=True if ndjson_mode else None)
            return 0 if out_cyc.get("ok") else 1
        if args.action == "serve":
            strat_fn = _maybe_strategist()
            out_srv = sup.serve(
                poll_interval_s=args.poll_interval,
                max_cycles=args.max_cycles,
                strategist_fn=strat_fn,
            )
            emit_cli_result(out_srv, compact_ndjson=True if ndjson_mode else None)
            return 0 if out_srv.get("ok") else 1
        if args.action == "wake":
            if not args.id:
                emit_cli_result({"ok": False, "error": "--id is required for 'infinite wake'"}, compact_ndjson=True if ndjson_mode else None)
                return 2
            w_res = store.schedule_next_wake(args.id, delay_s=args.delay_s, reason=fix_mangled_string(args.reason))
            emit_cli_result(w_res, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "report":
            if not args.id:
                emit_cli_result({"ok": False, "error": "--id is required for 'infinite report'"}, compact_ndjson=True if ndjson_mode else None)
                return 2
            rep = store.mission_report(args.id)
            emit_cli_result(rep, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action in ("pause", "resume"):
            if not args.id:
                emit_cli_result({"ok": False, "error": f"--id is required for 'infinite {args.action}'"}, compact_ndjson=True if ndjson_mode else None)
                return 2
            updated = store.set_mission_status(args.id, "PAUSED" if args.action == "pause" else "ACTIVE")
            emit_cli_result({"ok": True, "mission": updated}, compact_ndjson=True if ndjson_mode else None)
            return 0

    if args.cmd == "eval":
        from am_ua.execution.continuous_eval import (
            ContinuousEvalHarness,
            ContinuousEvalStore,
            RegressionGatePolicy,
        )
        from am_ua.execution.eval_task_packs import get_builtin_suite

        ws_ev = Path(args.workspace).resolve()
        db_ev = Path(args.db).resolve() if args.db else (ws_ev / ".omni" / "eval_harness.db")
        store_ev = ContinuousEvalStore(db_ev)

        if args.action == "list":
            only_ids = [x.strip() for x in (args.only or "").split(",") if x.strip()] or None
            tasks_ev = get_builtin_suite(args.suite, only_ids=only_ids)
            if args.limit is not None:
                tasks_ev = tasks_ev[: max(0, int(args.limit))]
            emit_cli_result(
                {
                    "ok": True,
                    "suite": args.suite,
                    "count": len(tasks_ev),
                    "tasks": [t.to_public_dict() for t in tasks_ev],
                },
                compact_ndjson=True if ndjson_mode else None,
            )
            return 0

        if args.action == "run":
            only_ids = [x.strip() for x in (args.only or "").split(",") if x.strip()] or None
            harness_ev = ContinuousEvalHarness(store=store_ev, project_root=ROOT)
            rep_ev = harness_ev.run_suite(
                suite=args.suite,
                dataset_path=args.dataset,
                only_ids=only_ids,
                limit=args.limit,
                mode=args.mode,
                label=fix_mangled_string(args.label),
                provider=args.provider,
                model=args.model,
                workflow=args.workflow,
                attempts_per_task=args.attempts,
                concurrency=args.concurrency,
                max_turns=args.max_turns,
                max_cost_usd=args.max_cost_usd,
                use_docker=bool(args.docker),
                use_wsl_namespace=bool(args.wsl_namespace),
                docker_image=args.docker_image,
                sandbox_policy=getattr(args, "sandbox_policy", "host_allowed"),
                resume_run_id=args.resume,
                keep_workspaces=bool(args.keep_workspaces),
                out_markdown=args.out_md,
                out_predictions=args.out_predictions,
                baseline_run_id=args.baseline,
            )
            emit_cli_result(rep_ev, compact_ndjson=True if ndjson_mode else None)
            return 0 if rep_ev.get("ok") else 1

        if args.action == "leaderboard":
            suite_filter = None if args.suite == "quick" and "--suite" not in (argv or sys.argv[1:]) else args.suite
            board = store_ev.leaderboard(suite=suite_filter, limit=args.limit or 20)
            emit_cli_result(
                {"ok": True, "db_path": str(db_ev), "count": len(board), "leaderboard": board},
                compact_ndjson=True if ndjson_mode else None,
            )
            return 0

        if args.action == "report":
            rid = args.run_id
            if not rid:
                recent = store_ev.list_runs(limit=1)
                if not recent:
                    emit_cli_result({"ok": False, "error": "No evaluation runs found"}, compact_ndjson=True if ndjson_mode else None)
                    return 1
                rid = str(recent[0]["run_id"])
            if args.format == "markdown":
                md = store_ev.render_markdown_report(rid, baseline_run_id=args.baseline)
                if args.out_md:
                    Path(args.out_md).resolve().write_text(md, encoding="utf-8", newline="\n")
                sys.stdout.write(md + "\n")
                sys.stdout.flush()
                return 0
            run_rec = store_ev.get_run(rid)
            if run_rec is None:
                emit_cli_result({"ok": False, "error": f"Unknown run_id: {rid}"}, compact_ndjson=True if ndjson_mode else None)
                return 1
            outcomes = [o.to_dict() for o in store_ev.get_outcomes(rid)]
            emit_cli_result({"ok": True, "run": run_rec, "outcomes": outcomes}, compact_ndjson=True if ndjson_mode else None)
            return 0

        if args.action == "compare":
            if not args.baseline or not args.candidate:
                emit_cli_result(
                    {"ok": False, "error": "--baseline and --candidate are required for 'eval compare'"},
                    compact_ndjson=True if ndjson_mode else None,
                )
                return 2
            comp = store_ev.compare_runs(args.baseline, args.candidate)
            emit_cli_result({"ok": True, "comparison": comp}, compact_ndjson=True if ndjson_mode else None)
            return 0

        if args.action == "gate":
            cand_id = args.candidate or args.run_id
            if not cand_id:
                recent = store_ev.list_runs(limit=1)
                if not recent:
                    emit_cli_result({"ok": False, "error": "No candidate run found for 'eval gate'"}, compact_ndjson=True if ndjson_mode else None)
                    return 1
                cand_id = str(recent[0]["run_id"])
            pol = RegressionGatePolicy(
                min_pass_at_1=args.min_pass_rate,
                max_pass_rate_drop=args.max_drop,
                max_cost_regression_ratio=args.max_cost_ratio,
                max_p95_latency_regression_ratio=args.max_latency_ratio,
            )
            verdict = store_ev.evaluate_regression_gate(cand_id, baseline_run_id=args.baseline, policy=pol)
            emit_cli_result({"ok": verdict.passed, **verdict.to_dict()}, compact_ndjson=True if ndjson_mode else None)
            return 0 if verdict.passed else 1

        if args.action == "export":
            rid = args.run_id
            if not rid:
                recent = store_ev.list_runs(limit=1)
                if not recent:
                    emit_cli_result({"ok": False, "error": "No evaluation runs found to export"}, compact_ndjson=True if ndjson_mode else None)
                    return 1
                rid = str(recent[0]["run_id"])
            out_p = args.out_predictions or str(ws_ev / ".omni" / f"predictions_{rid}.json")
            exported = store_ev.export_swebench_predictions(rid, out_p)
            emit_cli_result({"ok": True, "run_id": rid, "predictions_path": str(exported)}, compact_ndjson=True if ndjson_mode else None)
            return 0

    if args.cmd == "docs":
        exit_codes_doc = {e.name: int(e) for e in CLIExitCode}
        catalog_doc = [{"code": e.code, "exit_code": int(e.exit_code), "retryable": e.retryable, "message": e.message} for e in CLI_ERROR_CATALOG]
        topics = {
            "overview": {
                "cli": "omni",
                "caller_agent": detect_caller_agent(),
                "exit_codes": exit_codes_doc,
                "pipe_rule": "Non-TTY stdout switches to single-line NDJSON; commentary prints to stderr; downstream commands short-circuit on upstream error.",
                "subcommands": ["doctor", "docs", "history", "batch", "det", "mission", "shield", "fleet", "mcp-serve", "acp-serve"],
            },
            "exit-codes": {"exit_codes": exit_codes_doc, "error_catalog": catalog_doc},
            "playbooks": {
                "usage": "omni det run-playbook <name> --vars '{...}' [--dry-run] [--record-history]",
                "features": ["preflight_playbook static validation + numbered plan_card before Step 1", "gate/passthrough steps (is_gate, gate_halt_when, inject_vars)"],
            },
            "batch": {
                "usage": "omni batch run <manifest.yaml|json> [--concurrency N] [--retries N] [--fresh] [--dry-run]",
                "safety": ["<manifest>.state.json resumable checkpoint", "needs_attention blocks duplicate mutative/paid retry", "CLIExitCode.BUDGET (4) halts queue cleanly"],
            },
            "context": {
                "files": [".omni/context.json (walk-up project defaults)", ".omni/history.jsonl (append-only run ledger)"],
                "refs": ["@last", "@last:any", "@N (1-based reverse index)", "@slug (ambiguity fails with exit code 2)"],
            },
        }
        payload = {"ok": True, "topic": args.topic, "data": topics[args.topic]}
        if args.llm:
            lines = [f"# omni docs ({args.topic})", json.dumps(topics[args.topic], separators=(",", ":"), ensure_ascii=False)]
            sys.stdout.write("\n".join(lines) + "\n")
            return 0
        emit_cli_result(payload, compact_ndjson=True if ndjson_mode else None)
        return 0

    if args.cmd == "history":
        ledger = TaskHistoryLedger(Path(args.workspace).resolve() / ".omni" / "history.jsonl")
        if args.action == "list":
            entries = ledger.read_entries(limit=args.limit)
            emit_cli_result({"ok": True, "count": len(entries), "ledger": str(ledger.path), "entries": entries}, compact_ndjson=True if ndjson_mode else None)
            return 0
        try:
            entry = ledger.resolve_reference(args.ref)
            emit_cli_result({"ok": True, "ref": args.ref, "entry": entry}, compact_ndjson=True if ndjson_mode else None)
            return 0
        except HistoryRefError as exc:
            code = exit_code_for_error(exc=exc)
            emit_cli_result({"ok": False, "code": exc.code, "error": str(exc), "exit_code": code}, compact_ndjson=True if ndjson_mode else None)
            return code

    if args.cmd == "batch":
        from am_ua.execution.parametric_playbooks import DEFAULT_PLAYBOOK_ENGINE
        from am_ua.execution.workspace_tools import WorkspaceTools
        from am_ua.governance.seal_guard import ConstitutionSealGuard
        from am_ua.execution.deterministic_offloader import DeterministicTaskOffloader

        ws_batch = Path(args.workspace).resolve()
        try:
            runner = BatchManifestRunner(args.manifest)
            if args.dry_run:
                def _validate_job(_key: str, spec: Dict[str, Any]) -> Dict[str, Any]:
                    pb = spec.get("playbook")
                    if pb:
                        return DEFAULT_PLAYBOOK_ENGINE.preflight_playbook(str(pb), dict(spec.get("variables") or {}))
                    has_target = bool(spec.get("rail") or spec.get("objective"))
                    return {"valid": has_target, "errors": [] if has_target else ["Missing playbook/rail/objective"]}

                plan = runner.dry_run(_validate_job)
                emit_cli_result(plan, compact_ndjson=True if ndjson_mode else None)
                return 0 if plan.get("valid") else int(CLIExitCode.USAGE)

            seal_guard = ConstitutionSealGuard()

            def _exec_job(key: str, spec: Dict[str, Any], on_task: Any) -> Dict[str, Any]:
                job_ws = Path(spec.get("workspace") or ws_batch).resolve()
                pb = spec.get("playbook")
                if pb:
                    tid = f"pb_{key}_{uuid.uuid4().hex[:8]}"
                    on_task({"task_id": tid, "type": f"playbook:{pb}", "status": "started"})
                    wt = WorkspaceTools(job_ws, seal_guard)
                    res = wt.run_playbook({"playbook": str(pb), "variables": dict(spec.get("variables") or {})})
                    return {"ok": bool(res.get("ok")), "task_id": tid, "output_dir": str(job_ws), "error": res.get("error"), "exit_code": 0 if res.get("ok") else int(CLIExitCode.TASK_FAILED)}
                rail = spec.get("rail")
                if rail:
                    tid = f"rail_{key}_{uuid.uuid4().hex[:8]}"
                    on_task({"task_id": tid, "type": f"rail:{rail}", "status": "started"})
                    res = DeterministicTaskOffloader.execute_rail(str(rail), job_ws, params=dict(spec.get("variables") or spec.get("params") or {}))
                    return {"ok": bool(res.get("ok", True)), "task_id": tid, "output_dir": str(job_ws), "error": res.get("error"), "exit_code": 0 if res.get("ok", True) else int(CLIExitCode.TASK_FAILED)}
                return {"ok": False, "error": f"Job {key!r} has no playbook or rail", "exit_code": int(CLIExitCode.USAGE)}

            summary = runner.run(_exec_job, concurrency=args.concurrency, retries=args.retries, fresh=args.fresh)
            emit_cli_result(summary, compact_ndjson=True if ndjson_mode else None)
            return int(summary.get("exit_code") or 0)
        except Exception as exc:
            code = exit_code_for_error(exc=exc)
            emit_cli_result({"ok": False, "error": str(exc), "exit_code": code}, compact_ndjson=True if ndjson_mode else None)
            return code

    if args.cmd == "route":
        from am_ua.cognition.stage_router import ComplexityQueryAnalyzer, StageSkillHandbook

        comp_res = ComplexityQueryAnalyzer.analyze(args.query, model_name=args.model)
        hb = StageSkillHandbook()
        rec_prov = hb.select_provider(args.stage, ["groq", "cerebras", "gemini", "openrouter", "ollama"])
        print(json.dumps({"complexity": comp_res.to_dict(), "stage": args.stage, "recommended_provider": rec_prov}, indent=2))
        return 0

    if args.cmd == "evolve-ace":
        from am_ua.evolution.spec_search_ace import ACEContextPlaybook

        pb = ACEContextPlaybook(args.playbook)
        print(
            json.dumps(
                {
                    "ok": True,
                    "playbook_path": str(args.playbook),
                    "rules_count": len(pb.rules),
                    "rendered_preview": pb.render_context(top_k=5),
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "ui":
        from am_ua.ui.mission_control_web import MissionControlServer

        srv = MissionControlServer(host=args.host, port=args.port)
        actual_port = srv.start()
        print(json.dumps({"ok": True, "url": f"http://{args.host}:{actual_port}", "port": actual_port}, indent=2))
        if args.no_block:
            srv.close()
            return 0
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            srv.close()
        return 0

    if args.cmd == "chat":
        from am_ua.ui.tui import OmniTUI

        tui = OmniTUI(args.workspace, auto_approve=args.yolo)
        tui.mission_fn = lambda obj: tui.run_with_live_loop(obj)
        return tui.run_repl()
    if args.cmd == "fleet":
        from am_ua.execution.subagent_bus import SubAgentSessionBus
        bus = SubAgentSessionBus()
        if getattr(args, "worktrees", False):
            tasks = [
                {"id": f"wt-{i + 1:02d}", "role": "general_engineer", "objective": args.objective}
                for i in range(max(1, min(16, int(args.count))))
            ]
            res = bus.spawn_live_worker_fleet(
                tasks,
                workspace=args.workspace,
                max_workers=min(8, max(1, int(args.concurrency))),
                final_verify_cmd=args.verify,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if res.get("ok") else 1
        tasks = [
            {"id": f"fleet-{i + 1:04d}", "role": "worker", "objective": args.objective}
            for i in range(max(1, int(args.count)))
        ]
        res = bus.run_hyper_fleet(
            tasks,
            workspace=args.workspace,
            max_concurrency=args.concurrency,
            max_budget_usd=args.max_usd,
            prefer_deterministic=True,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "swebench":
        from am_ua.execution.swebench_harness import SWEBenchHarness

        harness = SWEBenchHarness()
        if args.action == "validate-predictions":
            if not args.predictions_path:
                print(json.dumps({"ok": False, "error": "predictions_path required for validate-predictions"}))
                return 1
            p_file = Path(args.predictions_path).resolve()
            data = json.loads(p_file.read_text(encoding="utf-8"))
            valid = isinstance(data, list) and all(
                isinstance(x, dict) and "instance_id" in x and "model_patch" in x and "model_name_or_path" in x
                for x in data
            )
            print(json.dumps({"ok": valid, "count": len(data) if isinstance(data, list) else 0, "path": str(p_file), "harness": "SWEBenchHarness"}, indent=2))
            return 0 if valid else 1

        if not args.dataset:
            print(json.dumps({"ok": False, "error": "--dataset path or HF dataset name required for 'swebench run'"}))
            return 1
        instances = harness.load_instances(args.dataset, limit=args.limit)
        report = harness.run_dataset(
            instances,
            workspace_root=args.workspace_root,
            provider=args.provider,
            max_cost_usd=args.max_cost_usd,
            use_docker=bool(args.docker),
            docker_image=args.docker_image,
            out_predictions=args.out,
        )
        print(json.dumps(report, indent=2, ensure_ascii=False, default=str))
        return 0 if report.get("ok") else 1

    if args.cmd == "lsp":
        from am_ua.perception.lsp_client import PersistentLSPClient
        lsp = PersistentLSPClient(args.workspace, language=args.language)
        lsp.start(prefer_external=bool(getattr(args, "external", False)))
        try:
            if args.action == "diagnostics":
                res = lsp.get_diagnostics(args.target, include_typecheck=bool(getattr(args, "typecheck", False)))
            elif args.action == "definition":
                res = lsp.goto_definition(args.target)
            elif args.action == "references":
                res = lsp.find_references(args.target)
            else:
                res = lsp.hover_signature(args.target, line=int(getattr(args, "line", 1)))
        finally:
            lsp.shutdown()
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "pr":
        from am_ua.execution.github_pr_bridge import GitHubPRBridge
        bridge = GitHubPRBridge(args.workspace)
        if args.action == "audit":
            res = bridge.audit_before_pr()
        elif args.action == "create":
            res = bridge.create_pr(
                title=args.title or "OmniExecutor automated update",
                body=args.body or "Generated by OmniExecutor v13.0",
                base=args.base,
                dry_run=bool(args.dry_run),
            )
        else:
            if not args.pr:
                print(json.dumps({"ok": False, "error": "--pr number is required for 'pr check'"}))
                return 1
            res = bridge.check_pr_ci(args.pr)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "daemon":
        from am_ua.contracts.contracts import resolve_omni_temp_dir
        from am_ua.runtime.daemon_queue import DurableDaemonQueue
        from am_ua.runtime.daemon_worker import DurableDaemonWorker
        db_p = Path(args.db) if args.db else (resolve_omni_temp_dir("daemon") / "queue.db")
        q = DurableDaemonQueue(db_p)
        if args.action == "enqueue":
            tid = q.enqueue(args.objective or "Scheduled check", args.workspace, priority=args.priority)
            print(json.dumps({"ok": True, "task_id": tid, "db": str(db_p)}, indent=2))
            return 0
        if args.action == "claim":
            task = q.claim_next(args.worker_id)
            print(json.dumps({"ok": task is not None, "task": task}, indent=2, default=str))
            return 0
        if args.action == "run-once":
            res = q.run_worker_once(args.worker_id)
            print(json.dumps(res, indent=2, default=str))
            return 0 if res.get("ok") else 1
        if args.action == "drain":
            worker = DurableDaemonWorker(q, worker_id=args.worker_id)
            res = worker.run_until_empty(max_tasks=int(getattr(args, "max_tasks", 10)))
            print(json.dumps(res, indent=2, default=str))
            return 0 if res.get("ok") else 1
        if args.action == "serve":
            from am_ua.runtime.always_on_gateway import AlwaysOnGatewayService, WebhookOutboundAdapter

            adapters: Dict[str, Any] = {}
            if getattr(args, "webhook_url", ""):
                adapters["webhook"] = WebhookOutboundAdapter(args.webhook_url)
            svc = AlwaysOnGatewayService(db_dir=db_p.parent, worker_id=args.worker_id, adapters=adapters)
            res = svc.serve_forever(
                poll_interval_s=float(getattr(args, "poll_interval", 1.0)),
                max_cycles=getattr(args, "max_cycles", None),
            )
            print(json.dumps(res, indent=2, default=str))
            return 0 if res.get("ok") else 1
        if args.action == "recover":
            rec_cnt = q.recover_stale_leases(stale_after_s=300.0)
            print(json.dumps({"ok": True, "recovered_count": rec_cnt}, indent=2))
            return 0
        print(json.dumps({"ok": True, "db": str(db_p), "stats": q.stats()}, indent=2))
        return 0

    if args.cmd == "a2a-serve":
        from am_ua.execution.a2a_protocol import AgentCard, OmniA2AServer
        a2a_srv = OmniA2AServer(card=AgentCard(url=f"http://{args.host}:{args.port}"))
        if args.card_only:
            print(json.dumps(a2a_srv.get_agent_card(), indent=2, ensure_ascii=False))
            return 0
        tok = args.auth_token or os.environ.get("OMNI_RPC_TOKEN")
        a2a_srv.serve_http(host=args.host, port=args.port, auth_token=tok)
        return 0
    if args.cmd == "mcp-serve":
        from am_ua.execution.acp_adapter import StreamableHTTPJsonRpcServer
        from am_ua.execution.mcp_federation import AetherMindMCPServer
        from am_ua.security.agent_shield import AgentShieldAuditor
        agent = AetherMindUniversalAgent()
        mcp_srv = AetherMindMCPServer(
            pc_engine=agent.pc_automation,
            skill_forge=agent.skill_forge,
            security_auditor=AgentShieldAuditor(),
        )
        if getattr(args, "http_port", None):
            tok = getattr(args, "auth_token", None) or os.environ.get("OMNI_RPC_TOKEN")
            StreamableHTTPJsonRpcServer(mcp_srv.handle_jsonrpc_message, port=args.http_port, auth_token=tok, server_name="omni-mcp").start()
        else:
            mcp_srv.serve_stdio()
        return 0

    if args.cmd == "acp-serve":
        from am_ua.execution.acp_adapter import OmniACPServer, StreamableHTTPJsonRpcServer
        agent = AetherMindUniversalAgent()
        acp = OmniACPServer(agent=agent, default_workspace=str(ROOT))
        if getattr(args, "http_port", None):
            tok = getattr(args, "auth_token", None) or os.environ.get("OMNI_RPC_TOKEN")
            StreamableHTTPJsonRpcServer(acp.handle_request, port=args.http_port, auth_token=tok, server_name="omni-acp").start()
        else:
            acp.serve_stdio()
        return 0

    if args.cmd == "shield":
        from am_ua.security.agent_shield import AgentShieldAuditor
        shield_rep = AgentShieldAuditor().scan_directory(args.target)
        print(json.dumps(shield_rep.to_dict(), indent=2, ensure_ascii=False))
        return 0 if shield_rep.passed else 1

    if args.cmd == "det":
        from am_ua.execution.deterministic_offloader import DeterministicTaskOffloader
        from am_ua.execution.parametric_playbooks import DEFAULT_PLAYBOOK_ENGINE
        from am_ua.execution.workspace_tools import WorkspaceTools
        from am_ua.governance.seal_guard import ConstitutionSealGuard

        if args.action == "list":
            emit_cli_result(DeterministicTaskOffloader.probe_capabilities(), compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "list-playbooks":
            emit_cli_result({"ok": True, "playbooks": DEFAULT_PLAYBOOK_ENGINE.list_playbooks(domain=args.domain)}, compact_ndjson=True if ndjson_mode else None)
            return 0
        if args.action == "parse-chain":
            reg = ChainStepRegistry()
            try:
                parsed = reg.parse_expression(args.rail)
                validated = reg.validate_chain(parsed)
                card = build_unified_plan_card(
                    input_summary=args.rail,
                    steps=validated["steps"],
                    deliverables=[validated["final_artifact"]],
                )
                emit_cli_result({"ok": True, **validated, "plan_card": card}, compact_ndjson=True if ndjson_mode else None)
                return 0
            except ChainValidationError as exc:
                emit_cli_result({"ok": False, "error": str(exc), "exit_code": int(CLIExitCode.USAGE)}, compact_ndjson=True if ndjson_mode else None)
                return int(CLIExitCode.USAGE)
        ws_det = Path(args.workspace).resolve()
        ledger = TaskHistoryLedger(ws_det / ".omni" / "history.jsonl")
        if args.action == "run-playbook":
            pb_name = args.playbook or args.rail
            raw_vars = (args.vars or args.params or "{}").strip()
            resolved_ref_id: str | None = None
            try:
                if raw_vars.startswith("@"):
                    ref_entry = ledger.resolve_reference(raw_vars)
                    resolved_ref_id = str(ref_entry.get("task_id") or "") or None
                    vars_det = dict(ref_entry.get("variables") or {})
                else:
                    vars_det = json.loads(raw_vars)
                if piped and piped.get("kind") == "piped_json":
                    pipe_data = piped["data"]
                    if isinstance(pipe_data.get("variables"), dict):
                        vars_det = {**pipe_data["variables"], **vars_det}
                    if piped.get("task_id") and "upstream_task_id" not in vars_det:
                        vars_det["upstream_task_id"] = piped["task_id"]
            except Exception as exc:
                code = exit_code_for_error(exc=exc)
                emit_cli_result({"ok": False, "error": str(exc), "exit_code": code}, compact_ndjson=True if ndjson_mode else None)
                return code

            if getattr(args, "dry_run", False):
                plan = DEFAULT_PLAYBOOK_ENGINE.preflight_playbook(pb_name, vars_det)
                plan["unified_card"] = build_unified_plan_card(
                    input_summary=raw_vars if raw_vars.startswith("@") else pb_name,
                    resolved_task_id=resolved_ref_id,
                    steps=plan.get("steps") or [],
                    estimated_tokens_saved=int(plan.get("estimated_tokens_saved") or 0),
                    warnings=plan.get("warnings") or [],
                )
                log_cli_stderr(f"[preflight] {pb_name}: valid={plan['valid']}")
                emit_cli_result(plan, compact_ndjson=True if ndjson_mode else None)
                return 0 if plan.get("valid") else int(CLIExitCode.USAGE)

            ws_tools = WorkspaceTools(ws_det, ConstitutionSealGuard())
            res_pb = ws_tools.run_playbook({"playbook": pb_name, "variables": vars_det})
            tid = f"pb_{uuid.uuid4().hex[:10]}"
            res_pb.setdefault("task_id", tid)
            res_pb.setdefault("caller_agent", detect_caller_agent())
            if getattr(args, "record_history", False):
                ledger.append(
                    {
                        "task_id": tid,
                        "type": f"playbook:{pb_name}",
                        "slug": slugify_label(pb_name),
                        "status": "success" if res_pb.get("ok", True) else "failed",
                        "variables": vars_det,
                        "output_dir": str(ws_det),
                    }
                )
            emit_cli_result(res_pb, compact_ndjson=True if ndjson_mode else None)
            if res_pb.get("ok", True):
                return 0
            return int(CLIExitCode.USAGE if res_pb.get("preflight") else CLIExitCode.TASK_FAILED)

        params_det = json.loads(args.params or "{}")
        res_det = DeterministicTaskOffloader.execute_rail(args.rail, ws_det, params=params_det)
        emit_cli_result(res_det, compact_ndjson=True if ndjson_mode else None)
        return 0 if res_det.get("ok", True) else int(CLIExitCode.TASK_FAILED)

    if args.cmd == "vault":
        from am_ua.security.blind_vault import BlindSecretVault
        v = BlindSecretVault(args.vault_path or None)
        if args.action == "list":
            entries = v.list_entries()
            print(json.dumps({"ok": True, "count": len(entries), "entries": entries}, indent=2))
            return 0
        if args.action == "revoke":
            ok = v.revoke_secret(args.alias)
            print(json.dumps({"ok": ok, "alias": args.alias}, indent=2))
            return 0 if ok else 1
        sec_val = os.environ.get(args.secret_env, "") if args.secret_env else ""
        doms = [d.strip() for d in args.domains.split(",") if d.strip()]
        meta = v.store_secret(args.alias, sec_val, allowed_domains=doms, kind=args.kind)
        print(json.dumps({"ok": True, "entry": meta.to_dict()}, indent=2))
        return 0

    if args.cmd == "schedule":
        from am_ua.runtime.scheduler_receipts import RecurringScheduleStore
        st = RecurringScheduleStore(args.db or None)
        if args.action == "list":
            scheds = st.list_schedules()
            print(json.dumps({"ok": True, "count": len(scheds), "schedules": scheds}, indent=2))
            return 0
        if args.action == "pause":
            ok = st.set_status(args.id, "paused")
            print(json.dumps({"ok": ok, "status": "paused"}, indent=2))
            return 0 if ok else 1
        if args.action == "resume":
            ok = st.set_status(args.id, "active")
            print(json.dumps({"ok": ok, "status": "active"}, indent=2))
            return 0 if ok else 1
        if args.action == "tick":
            due = st.pop_due_schedules()
            print(json.dumps({"ok": True, "due_count": len(due), "due": due}, indent=2))
            return 0
        created = st.create_schedule(
            name=args.name,
            objective=args.objective or args.name,
            workspace=args.workspace,
            expression=args.expr,
            provider=args.provider,
        )
        print(json.dumps({"ok": True, "schedule": created}, indent=2))
        return 0

    if args.cmd == "receipt":
        from am_ua.runtime.scheduler_receipts import RecurringScheduleStore
        st = RecurringScheduleStore(args.db or None)
        rcpts = st.list_receipts(limit=args.limit)
        print(json.dumps({"ok": True, "count": len(rcpts), "receipts": rcpts}, indent=2))
        return 0

    if args.cmd == "workflow":
        from am_ua.execution.proactive_and_workflows import WorkflowDraftManager
        mgr = WorkflowDraftManager(args.store or None)
        if args.action == "list":
            drafts = mgr.list_drafts()
            print(json.dumps({"ok": True, "count": len(drafts), "drafts": drafts}, indent=2))
            return 0
        if args.action == "draft":
            res = mgr.create_draft(args.name, objective=args.objective, target_system=args.target_system)
            print(json.dumps({"ok": True, "draft": res}, indent=2))
            return 0
        if args.action == "test":
            res = mgr.test_draft_with_sample(args.id)
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        if args.action == "publish":
            res = mgr.publish_draft(args.id, human_approved=bool(args.approve))
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        res = WorkflowDraftManager.troubleshoot_execution({"error": args.objective or "step failed"})
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "memory":
        from am_ua.memory.triad_provider import TriadMemoryProvider
        mem = TriadMemoryProvider()
        if args.action == "list":
            res = mem.list_memories(query=args.query)
        elif args.action == "delete":
            res = mem.delete_memory(args.id)
        else:
            res = {"ok": True, "firewall_stats": mem.firewall.stats()}
        print(json.dumps(res, indent=2, ensure_ascii=False, default=str))
        return 0 if res.get("ok") else 1

    if args.cmd == "skills":
        from am_ua.execution.adaptive_skills import AdaptiveSkillForge
        from am_ua.execution.trusted_skill_hub import TrustedSkillCatalog, bootstrap_trusted_python_skills

        forge = AdaptiveSkillForge()
        bootstrap_trusted_python_skills(forge)
        catalog = TrustedSkillCatalog()
        if args.action == "list":
            skills = forge.list_skills()
            print(json.dumps({"ok": True, "count": len(skills), "skills": skills}, indent=2, ensure_ascii=False))
            return 0
        if args.action == "bootstrap":
            print(json.dumps(bootstrap_trusted_python_skills(forge), indent=2, ensure_ascii=False))
            return 0
        if args.action == "view":
            if not args.name:
                print(json.dumps({"ok": False, "error": "--name is required for 'skills view'"}, ensure_ascii=False))
                return 1
            res = forge.view_skill(args.name)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if res.get("ok") else 1
        if args.action == "search":
            skills = forge.search_skills(fix_mangled_string(args.query))
            print(json.dumps({"ok": True, "query": args.query, "matches": skills}, indent=2, ensure_ascii=False))
            return 0
        if args.action == "catalog-sync":
            res = catalog.sync_sources()
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.action == "catalog-export":
            res = catalog.export_official_bundle()
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.action == "catalog-stats":
            print(json.dumps(catalog.stats(), indent=2, ensure_ascii=False))
            return 0
        if args.action == "catalog-search":
            matches = catalog.search(fix_mangled_string(args.query), category=args.category, limit=args.limit)
            print(json.dumps({"ok": True, "count": len(matches), "matches": matches}, indent=2, ensure_ascii=False))
            return 0
        if args.action == "commands":
            matches = catalog.search(fix_mangled_string(args.query), kind="command", category=args.category, limit=args.limit)
            print(json.dumps({"ok": True, "count": len(matches), "commands": matches}, indent=2, ensure_ascii=False))
            return 0
        if args.action == "catalog-load":
            if not args.name:
                print(json.dumps({"ok": False, "error": "--name is required for 'skills catalog-load'"}, ensure_ascii=False))
                return 1
            res = catalog.load_item(args.name)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if res.get("ok") else 1
        if args.action == "run":
            if not args.name:
                print(json.dumps({"ok": False, "error": "--name is required for 'skills run'"}, ensure_ascii=False))
                return 1
            kw = json.loads(args.kwargs or "{}")
            res = forge.run_skill(args.name, kwargs=kw)
            print(json.dumps(res, indent=2, ensure_ascii=False, default=str))
            return 0 if res.get("ok") else 1

    agent = AetherMindUniversalAgent()

    if args.cmd == "doctor":
        rep = agent.doctor()
        rep["caller_agent"] = detect_caller_agent()
        ws_ctx = load_omni_context(getattr(args, "workspace", str(ROOT)))
        rep["workspace_context"] = ws_ctx
        rep["proxy_env"] = resolve_proxy_env()
        rep["terminal"] = {
            "tty": bool(sys.stdout.isatty()),
            "inline_images_supported": supports_inline_images(),
        }
        if getattr(args, "llm", False):
            rep["exit_codes"] = {e.name: int(e) for e in CLIExitCode}
            log_cli_stderr(f"[doctor] healthy={rep['homeostasis_healthy']} topology={rep['topology_v2_ok']} caller={rep['caller_agent']}")
        emit_cli_result(rep, compact_ndjson=True if ndjson_mode else None)
        return 0 if rep["homeostasis_healthy"] and rep["topology_v2_ok"] else 1

    if args.cmd == "radar":
        ucip = agent.radar.build_ucip_summary(args.target)
        print(json.dumps(asdict(ucip), indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "repomap":
        res = agent.map_repository(args.target, max_chars=args.max_chars)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    def _execute_pipeline(args: argparse.Namespace) -> int:
        obj = fix_mangled_string(args.objective)
        steps = []
        default_src = str(ROOT / "src" / "am_ua")
        scan_target = args.scan_dir or default_src
        steps.append(
            {
                "step_id": "scan_01",
                "tool_name": "ucip_radar_scan",
                "args": {"target_dir": scan_target, "invoke_binary": False},
            }
        )
        if getattr(args, "repomap_dir", None):
            steps.append(
                {
                    "step_id": "repomap_02",
                    "tool_name": "repomap_pagerank",
                    "args": {"repo_root": args.repomap_dir, "max_chars": 2500},
                }
            )
        if getattr(args, "ingest_doc", None):
            steps.append(
                {
                    "step_id": "doc_03",
                    "tool_name": "ingest_document_tainted",
                    "args": {"file_path": args.ingest_doc},
                }
            )
        steps.append(
            {
                "step_id": "mem_recall_04",
                "tool_name": "triad_memory_recall",
                "args": {"query": obj[:120]},
            }
        )
        steps.append(
            {
                "step_id": "topo_audit_05",
                "tool_name": "constitutional_topology_audit",
                "args": {"package_dir": default_src},
            }
        )
        mid = args.mission_id or f"cli-{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}"
        reqs = [obj]
        if getattr(args, "force_dag", False) or getattr(args, "repomap_dir", None) or getattr(args, "ingest_doc", None):
            reqs.append("Multi-organ topological & epistemic verification")
        contract = MissionContract(
            mission_id=mid,
            objective=obj,
            domain=getattr(args, "domain", "software_engineering"),
            functional_requirements=reqs,
            acceptance_criteria=["All steps complete with independent verification receipt"],
            constraints={"force_multi_agent_dag": bool(getattr(args, "force_dag", False))},
        )
        out = agent.execute_mission(contract, steps=steps)
        print(json.dumps(out, indent=2, ensure_ascii=False, default=str))
        return 0 if out["status"] == "VERIFIED" else 1

    if args.cmd == "mission":
        if args.scan_dir or args.repomap_dir or args.ingest_doc or args.force_dag:
            return _execute_pipeline(args)
        obj = fix_mangled_string(args.objective)
        ws = Path(args.workspace or Path.cwd()).resolve()
        if getattr(args, "spec", None):
            from am_ua.execution.project_instructions import SpecDrivenWorkflow

            obj = SpecDrivenWorkflow.build_execution_prompt(ws, str(args.spec)) + "\n\n" + obj

        from am_ua.runtime.session_store import SessionConversationStore

        sess_store = SessionConversationStore(ws / ".omni" / "sessions.db")
        init_msgs: list[Dict[str, Any]] | None = None
        target_sid: str | None = args.mission_id
        if getattr(args, "resume", None):
            prev = sess_store.load_session(str(args.resume))
            if prev is None:
                print(json.dumps({"status": "ERROR", "error": f"Session '{args.resume}' not found"}, ensure_ascii=False))
                return 1
            init_msgs = list(prev["messages"])
            target_sid = str(args.resume)
        elif getattr(args, "fork", None):
            forked_s = sess_store.fork_session(str(args.fork), new_session_id=args.mission_id)
            loaded_f = sess_store.load_session(forked_s["forked_session_id"])
            init_msgs = list(loaded_f["messages"]) if loaded_f else None
            target_sid = forked_s["forked_session_id"]

        wt_handle = None
        exec_ws = ws
        if getattr(args, "worktree", None):
            from am_ua.execution.project_hooks import run_project_hooks

            wt_handle = agent.worktree_manager.create_lane_worktree(
                ws, mission_id=target_sid or "cli-wt", lane_id=str(args.worktree)
            )
            exec_ws = wt_handle.worktree_path
            run_project_hooks(
                "WorktreeCreate",
                ws,
                {"worktree_path": str(exec_ws), "branch": wt_handle.branch_name},
                matcher_target=str(args.worktree),
            )

        def progress(ev: dict) -> None:
            print(f"[turn {ev.get('turn')}] {ev.get('provider')} -> {ev.get('tool')}: {ev.get('thought', '')}", file=sys.stderr, flush=True)

        parsed_schema = None
        if getattr(args, "output_schema", None):
            raw_schema = str(args.output_schema).strip()
            schema_path = Path(raw_schema)
            if schema_path.is_file():
                parsed_schema = json.loads(schema_path.read_text(encoding="utf-8"))
            else:
                parsed_schema = json.loads(raw_schema)

        try:
            out = agent.run_agent_mission(
                obj, exec_ws, verify_cmd=args.verify, mission_id=target_sid,
                max_turns=args.max_turns, actor_provider=args.provider, on_event=progress,
                role=getattr(args, "role", "general_engineer"),
                workflow=getattr(args, "workflow", "react"),
                wheel_timeout_s=getattr(args, "wheel_timeout", 0.0),
                agui_port=getattr(args, "agui_port", None),
                best_of_n=getattr(args, "best_of_n", 1),
                output_schema=parsed_schema,
                declarative_agent=getattr(args, "agent", None),
                initial_messages=init_msgs,
                session_store=sess_store,
                session_id=target_sid,
            )
        except PermissionError as exc:
            print(json.dumps({"status": "BLOCKED", "error": str(exc)}, ensure_ascii=False))
            return 2
        finally:
            if wt_handle is not None:
                out_diff = agent.worktree_manager.collect_diff(wt_handle)
                if not out_diff.strip():
                    agent.worktree_manager.release_worktree(wt_handle)
        if not args.full_json:
            out = {k: v for k, v in out.items() if k not in ("diff", "tool_calls")}
        print(json.dumps(out, indent=2, ensure_ascii=False, default=str))
        return 0 if str(out.get("status", "")).startswith("VERIFIED") else 1

    if args.cmd == "wheel":
        from am_ua.execution.human_wheel import HumanWheelGate
        if args.action == "status":
            active = HumanWheelGate.list_active_requests()
            print(json.dumps({"active_requests": active, "count": len(active)}, indent=2, ensure_ascii=False))
            return 0
        if not args.mission_id:
            print(json.dumps({"ok": False, "error": "mission_id is required for resume/abort"}, ensure_ascii=False))
            return 1
        if args.action == "resume":
            res = HumanWheelGate.resume(args.mission_id, note=args.note)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if res.get("ok") else 1
        if args.action == "abort":
            res = HumanWheelGate.abort(args.mission_id, note=args.note)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if res.get("ok") else 1

    if args.cmd == "pipeline":
        return _execute_pipeline(args)

    if args.cmd == "ingest-doc":
        ing = agent.documents.ingest_document(args.file_path)
        print(json.dumps(ing, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "handoff":
        exporter = HandoffPackExporter(ROOT)
        res = exporter.export(args.out)
        print(json.dumps({"ok": True, "output_dir": res["output_dir"], "files": res["files"]}, indent=2))
        return 0

    if args.cmd == "pc":
        pc = agent.pc_automation
        if args.action == "probe":
            res = pc.probe_capabilities()
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.action == "windows":
            wins = pc.window_organ.list_windows(title_filter=args.filter or "")
            print(json.dumps({"ok": True, "count": len(wins), "windows": wins[:50]}, indent=2, ensure_ascii=False))
            return 0
        if args.action == "observe":
            res = pc.observe_desktop(include_ocr=not args.no_ocr)
            if args.locator:
                loc = fix_mangled_string(args.locator)
                res["matched_elements"] = pc.find_elements(loc, refresh=False)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if res.get("ok") else 1
        if args.action == "find":
            if not args.locator:
                print(json.dumps({"ok": False, "error": "--locator is required for 'pc find'"}, ensure_ascii=False))
                return 1
            loc = fix_mangled_string(args.locator)
            wins = pc.window_organ.find_windows_by_locator(loc)
            els = pc.find_elements(loc, refresh=True)
            print(json.dumps({
                "ok": True,
                "locator": loc,
                "matching_windows": wins,
                "matching_elements": els,
                "som_screenshot_path": pc.last_observation.get("som_screenshot_path") if pc.last_observation else None,
            }, indent=2, ensure_ascii=False))
            return 0
        if args.action == "clipboard":
            if args.text is not None:
                txt = fix_mangled_string(args.text)
                ok = pc.clipboard.set_text(txt)
                print(json.dumps({"ok": ok, "action": "set", "length": len(txt)}, indent=2, ensure_ascii=False))
                return 0 if ok else 1
            val = pc.clipboard.get_text()
            print(json.dumps({"ok": True, "action": "get", "text": val}, indent=2, ensure_ascii=False))
            return 0
        if args.action == "processes":
            procs = pc.window_organ.list_processes(name_filter=args.filter)
            print(json.dumps({"ok": True, "count": len(procs), "processes": procs}, indent=2, ensure_ascii=False))
            return 0
        if args.action == "port":
            if not args.port:
                print(json.dumps({"ok": False, "error": "--port is required for 'pc port'"}, ensure_ascii=False))
                return 1
            res = pc.window_organ.find_port_owner(args.port)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0

    if args.cmd == "bench":
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        if args.action == "report":
            proof_dir = ROOT / ".proof"
            reports = sorted(proof_dir.glob("am_bench_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
            if not reports:
                print(json.dumps({"ok": False, "error": "No AM-Bench reports found in .proof/"}))
                return 1
            data = json.loads(reports[0].read_text(encoding="utf-8"))
            print(json.dumps({"latest_report": str(reports[0]), "summary": {k: v for k, v in data.items() if k != "results"}}, indent=2))
            return 0
        from eval.am_bench.runner import main as bench_main
        bench_argv = ["--label", args.label, "--workflow", args.workflow]
        if args.suite == "quick":
            bench_argv.extend(["--only", "c01_off_by_one,c02_mutable_default,c04_money_rounding"])
        elif args.suite in ("code", "desktop", "browser"):
            bench_argv.extend(["--only", args.suite])
        return int(bench_main(bench_argv))

    if args.cmd == "browser":
        br = agent.cdp_browser
        try:
            obs = br.observe(url=args.url)
            if args.action == "observe":
                print(json.dumps(obs, indent=2, ensure_ascii=False))
                return 0 if obs.get("ok") else 1
            if args.action == "act":
                res = br.act(args.act_type, idx=args.index, target=args.selector, text=args.value)
                print(json.dumps(res, indent=2, ensure_ascii=False))
                return 0 if res.get("ok") else 1
            if args.action == "extract":
                res = br.extract(selector=args.selector or "body")
                print(json.dumps(res, indent=2, ensure_ascii=False))
                return 0 if res.get("ok") else 1
        finally:
            br.close()

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
