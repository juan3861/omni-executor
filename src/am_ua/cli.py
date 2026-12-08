#!/usr/bin/env python3
"""CLI Entrypoint for AetherMind Universal Agent (`aether-ua.cmd`) (P6.1)."""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from am_ua.agent_kernel import AetherMindUniversalAgent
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
    parser = argparse.ArgumentParser(
        prog="aether-ua",
        description="OmniExecutor Agent CLI: autonomous coding, browser and desktop automation harness",
    )
    parser.add_argument("--ndjson", action="store_true", help="Emit single-line compact JSON on stdout (auto-enabled when piped)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_doc_cmd = sub.add_parser("doctor", help="Run full multi-organ & constitutional readiness check")
    p_doc_cmd.add_argument("--llm", action="store_true", help="Emit compact agent-oriented diagnostics + caller & context summary")
    p_doc_cmd.add_argument("--workspace", default=str(ROOT), help="Workspace directory for walk-up .omni/context.json check")

    p_docs = sub.add_parser("docs", help="Offline agent-first reference card (exit codes, playbooks, batch, context)")
    p_docs.add_argument("--topic", default="overview", choices=["overview", "exit-codes", "playbooks", "batch", "context"], help="Reference topic")
    p_docs.add_argument("--llm", action="store_true", help="Print compact LLM-optimized reference sheet instead of JSON")

    p_comp = sub.add_parser("completion", help="Print static shell completion script (bash|zsh|fish|pwsh)")
    p_comp.add_argument("shell", choices=["bash", "zsh", "fish", "pwsh"], help="Target shell")

    p_hist = sub.add_parser("history", help="Inspect JSONL run history & resolve @last / @N / @slug references")
    p_hist.add_argument("action", choices=["list", "resolve"], help="History action")
    p_hist.add_argument("ref", nargs="?", default="@last", help="Reference token (@last, @last:any, @2, @slug)")
    p_hist.add_argument("--workspace", default=str(ROOT), help="Workspace containing .omni/history.jsonl")
    p_hist.add_argument("--limit", type=int, default=20, help="Max entries for list")

    p_batch = sub.add_parser("batch", help="Resumable concurrent YAML/JSON manifest batch runner (with paid/mutative guard)")
    p_batch.add_argument("action", choices=["run"], help="Batch action")
    p_batch.add_argument("manifest", help="Path to YAML or JSON batch manifest")
    p_batch.add_argument("--concurrency", type=int, default=None, help="Max parallel workers (defaults to manifest or 2)")
    p_batch.add_argument("--retries", type=int, default=1, help="Safe retries per failed job (only when no partial task left behind)")
    p_batch.add_argument("--fresh", action="store_true", help="Ignore prior .state.json and run all jobs cleanly")
    p_batch.add_argument("--dry-run", action="store_true", help="Validate all manifest jobs statically with zero execution")
    p_batch.add_argument("--workspace", default=str(ROOT), help="Workspace directory for jobs")

    p_radar = sub.add_parser("radar", help="Run AetherScan + UCIP topological compression")
    p_radar.add_argument("target", nargs="?", default=str(ROOT / "src"))

    p_map = sub.add_parser("repomap", help="Build polyglot PageRank RepoMap")
    p_map.add_argument("target", nargs="?", default=str(ROOT / "src"))
    p_map.add_argument("--max-chars", type=int, default=3000)

    p_mission = sub.add_parser(
        "mission",
        help="REAL agent: LLM plans and edits/runs code in a workspace; VERIFIED only if --verify exits 0 (or multi-organ diagnostic pipeline if --scan-dir is set)",
    )
    p_mission.add_argument("objective", help="Mission objective statement")
    p_mission.add_argument("--workspace", default=None, help="Workspace dir (default: current dir; must be inside the project or F:\\AetherMind_Temp)")
    p_mission.add_argument("--verify", default=None, help="Acceptance command (PowerShell) run in the workspace; exit 0 = PASS")
    p_mission.add_argument("--max-turns", type=int, default=30)
    p_mission.add_argument("--provider", default=None, help="Preferred actor provider (groq|openrouter|openai|omniroute)")
    p_mission.add_argument("--mission-id", default=None, help="Explicit mission ID")
    p_mission.add_argument("--full-json", action="store_true", help="Print the full result including diff")
    # Pipeline & diagnostic compatibility flags
    p_mission.add_argument("--role", default="general_engineer", help="Specialized persona contract (general_engineer|systems_architect|strict_auditor|security_reverse_engineer|performance_sre)")
    p_mission.add_argument("--workflow", default="react", choices=["react", "sparc", "hierarchical"], help="Execution workflow methodology (react|sparc|hierarchical)")
    p_mission.add_argument("--best-of-n", type=int, default=1, help="Behavior Best-of-N parallel candidate rollouts (Agent-S3 bBoN)")
    p_mission.add_argument("--wheel-timeout", type=float, default=0.0, help="Human intervention timeout in seconds (0 = disabled/autonomous)")
    p_mission.add_argument("--agui-port", type=int, default=None, help="Local loopback port to serve live AG-UI SSE stream (127.0.0.1)")
    p_mission.add_argument("--output-schema", default=None, help="JSON Schema string or .json file path for typed structured output")
    p_mission.add_argument("--domain", default="software_engineering")
    p_mission.add_argument("--scan-dir", default=None)
    p_mission.add_argument("--repomap-dir", default=None)
    p_mission.add_argument("--ingest-doc", default=None)
    p_mission.add_argument("--force-dag", action="store_true")

    p_pipe = sub.add_parser("pipeline", help="LEGACY deterministic tool pipeline (no LLM; diagnostics only)")
    p_pipe.add_argument("objective", help="Mission objective statement")
    p_pipe.add_argument("--mission-id", default=None, help="Explicit mission ID (for resume/replay)")
    p_pipe.add_argument("--domain", default="software_engineering")
    p_pipe.add_argument("--scan-dir", default=None)
    p_pipe.add_argument("--repomap-dir", default=None)
    p_pipe.add_argument("--ingest-doc", default=None)
    p_pipe.add_argument("--force-dag", action="store_true")

    p_doc = sub.add_parser("ingest-doc", help="Ingest document (.docx/.xlsx/.csv/.pdf/.md) with R16 tainting")
    p_doc.add_argument("file_path")

    p_handoff = sub.add_parser("handoff", help="Export Cold-Team R18 HANDOFF_PACK")
    p_handoff.add_argument("--out", default=str(ROOT / "HANDOFF_PACK"))

    p_wheel = sub.add_parser("wheel", help="Take the Wheel: inspect or control human-in-the-loop intervention")
    p_wheel.add_argument("action", choices=["status", "resume", "abort"], help="Wheel action")
    p_wheel.add_argument("mission_id", nargs="?", default=None, help="Target mission ID for resume/abort")
    p_wheel.add_argument("--note", default="Operator intervention acknowledged", help="Message or instructions for the agent upon resumption/abort")

    p_pc = sub.add_parser("pc", help="Complete PC Desktop/OS Automation (SoM Grounding, Robocorp Locators, Window/Process/Clipboard)")
    p_pc.add_argument("action", choices=["probe", "windows", "observe", "find", "clipboard", "processes", "port"], help="PC automation sub-action")
    p_pc.add_argument("--locator", default=None, help="Robocorp locator query (e.g. 'name:\"Edit\" and type:EditControl')")
    p_pc.add_argument("--filter", default=None, help="Text filter for windows or processes")
    p_pc.add_argument("--text", default=None, help="Text to write to clipboard")
    p_pc.add_argument("--port", type=int, default=None, help="Port number to inspect")
    p_pc.add_argument("--no-ocr", action="store_true", help="Disable OCR fallback during observe")

    p_skills = sub.add_parser("skills", help="Adaptive Skill Forge & Trusted Skill/Command Catalog")
    p_skills.add_argument(
        "action",
        choices=["list", "search", "run", "view", "bootstrap", "catalog-sync", "catalog-export", "catalog-stats", "catalog-search", "catalog-load", "commands"],
        help="Skills action",
    )
    p_skills.add_argument("--query", default="", help="Search query for skills/commands")
    p_skills.add_argument("--name", default=None, help="Skill/command name or slug")
    p_skills.add_argument("--category", default=None, help="Optional category filter")
    p_skills.add_argument("--limit", type=int, default=15, help="Max search results")
    p_skills.add_argument("--kwargs", default="{}", help="JSON kwargs for skill execution")

    p_mcp = sub.add_parser("mcp-serve", help="Start the OmniExecutor MCP server over stdio or Streamable HTTP (JSON-RPC 2.0)")
    p_mcp.add_argument("--http-port", type=int, default=None, help="Serve Streamable HTTP/SSE on 127.0.0.1:<port> instead of stdio")
    p_mcp.add_argument("--auth-token", default=None, help="Bearer token for Streamable HTTP mode (or OMNI_RPC_TOKEN env)")
    p_acp = sub.add_parser("acp-serve", help="Start the OmniExecutor ACP server over stdio or Streamable HTTP (JSON-RPC 2.0)")
    p_acp.add_argument("--http-port", type=int, default=None, help="Serve Streamable HTTP/SSE on 127.0.0.1:<port> instead of stdio")
    p_acp.add_argument("--auth-token", default=None, help="Bearer token for Streamable HTTP mode (or OMNI_RPC_TOKEN env)")

    p_bench = sub.add_parser("bench", help="Real-LLM Benchmark (AM-Bench) runner & comparison")
    p_bench.add_argument("action", choices=["run", "report"], help="Benchmark action")
    p_bench.add_argument("--suite", default="quick", choices=["code", "desktop", "all", "quick"], help="Benchmark suite")
    p_bench.add_argument("--label", default="v3.4", help="Label for benchmark report")
    p_bench.add_argument("--workflow", default="react", choices=["react", "sparc", "hierarchical"])
    p_bench.add_argument("--max-turns", type=int, default=12)

    p_browser = sub.add_parser("browser", help="CDP Interactive DOM-Indexed Browser (browser-use / Stagehand observe/act/extract)")
    p_browser.add_argument("action", choices=["observe", "act", "extract"], help="Browser action")
    p_browser.add_argument("--url", required=True, help="Target URL to open in isolated browser context")
    p_browser.add_argument("--index", type=int, default=None, help="DOM index [1..N] for 'act'")
    p_browser.add_argument("--selector", default=None, help="CSS selector for 'act' or 'extract'")
    p_browser.add_argument("--act-type", default="click", choices=["click", "fill", "press"], help="Interaction type for 'act'")
    p_browser.add_argument("--value", default="", help="Text or key value for 'act'")

    p_shield = sub.add_parser("shield", help="Run AgentShield static security audit over a directory")
    p_shield.add_argument("target", nargs="?", default=str(ROOT))

    p_det = sub.add_parser("det", help="Programmable Deterministic Command Hub (rails & parametric playbooks)")
    p_det.add_argument("action", choices=["list", "run", "list-playbooks", "run-playbook", "parse-chain"], help="List or execute deterministic rails, playbooks, or typed chain DSL")
    p_det.add_argument("rail", nargs="?", default="list_capabilities", help="Deterministic rail, playbook name, or compact chain expr")
    p_det.add_argument("--workspace", default=str(ROOT), help="Target workspace directory")
    p_det.add_argument("--params", default="{}", help="JSON params/variables object")
    p_det.add_argument("--playbook", default=None, help="Playbook name (optional alias for positional arg)")
    p_det.add_argument("--domain", default=None, help="Filter playbooks by domain (code|windows|browser)")
    p_det.add_argument("--vars", default=None, help="JSON runtime variables object (or @last / @N history ref) for run-playbook")
    p_det.add_argument("--dry-run", action="store_true", help="Run offline static preflight plan validation without executing side effects")
    p_det.add_argument("--record-history", action="store_true", help="Append run record to workspace .omni/history.jsonl")

    p_a2a = sub.add_parser("a2a-serve", help="Run Agent2Agent (A2A) interoperability server or emit AgentCard JSON")
    p_a2a.add_argument("--host", default="127.0.0.1")
    p_a2a.add_argument("--port", type=int, default=8788)
    p_a2a.add_argument("--auth-token", default=None)
    p_a2a.add_argument("--card-only", action="store_true", help="Print /.well-known/agent.json AgentCard and exit")

    p_lsp = sub.add_parser("lsp", help="Persistent LSP diagnostics, definition, references & hover (v13.0)")
    p_lsp.add_argument("action", choices=["diagnostics", "definition", "references", "hover"], help="LSP action")
    p_lsp.add_argument("target", help="File path (for diagnostics/hover) or symbol name (for definition/references)")
    p_lsp.add_argument("--workspace", default=str(ROOT), help="Target workspace directory")
    p_lsp.add_argument("--language", default="python")
    p_lsp.add_argument("--line", type=int, default=1, help="1-based line number (for hover)")
    p_lsp.add_argument("--typecheck", action="store_true", help="Include basedpyright/pyright/mypy typecheck diagnostics")
    p_lsp.add_argument("--external", action="store_true", help="Prefer external stdio LSP server handshake")

    p_daemon = sub.add_parser("daemon", help="Always-on durable SQLite WAL task, webhook queue & worker (v15.0)")
    p_daemon.add_argument("action", choices=["enqueue", "stats", "claim", "run-once", "recover", "drain", "serve"], help="Daemon queue action")
    p_daemon.add_argument("--objective", default="", help="Objective for enqueue")
    p_daemon.add_argument("--workspace", default=str(ROOT), help="Workspace path")
    p_daemon.add_argument("--priority", type=int, default=50)
    p_daemon.add_argument("--worker-id", default="cli-worker")
    p_daemon.add_argument("--db", default="", help="Optional custom SQLite DB path")
    p_daemon.add_argument("--max-tasks", type=int, default=10, help="Max tasks for 'drain'")
    p_daemon.add_argument("--poll-interval", type=float, default=1.0, help="Poll interval in seconds for 'serve'")
    p_daemon.add_argument("--max-cycles", type=int, default=None, help="Optional cycle limit for 'serve'")
    p_daemon.add_argument("--webhook-url", default="", help="Optional outbound webhook URL for 'serve'")

    p_pr = sub.add_parser("pr", help="Governed GitHub PR & CI bridge via gh CLI (v13.0)")
    p_pr.add_argument("action", choices=["audit", "create", "check"], help="PR bridge action")
    p_pr.add_argument("--workspace", default=str(ROOT), help="Git repository root")
    p_pr.add_argument("--title", default="", help="PR title (for create)")
    p_pr.add_argument("--body", default="", help="PR body (for create)")
    p_pr.add_argument("--base", default="master", help="Base branch (for create)")
    p_pr.add_argument("--pr", default="", help="PR number (for check)")
    p_pr.add_argument("--dry-run", action="store_true", help="Audit and print gh command without calling GitHub")

    p_swe = sub.add_parser("swebench", help="SWE-bench real-world harness, dataset runner, & predictions validator")
    p_swe.add_argument("action", choices=["validate-predictions", "run"], help="SWE-bench action")
    p_swe.add_argument("predictions_path", nargs="?", default=None, help="Path to predictions.json (for validate-predictions)")
    p_swe.add_argument("--dataset", default=None, help="Local JSON/JSONL file or HF dataset name (for run)")
    p_swe.add_argument("--limit", type=int, default=5, help="Max instances to evaluate (default 5)")
    p_swe.add_argument("--provider", default="groq", help="LLM provider prioritizing free tier (groq|openrouter|ollama)")
    p_swe.add_argument("--workspace-root", default=None, help="Directory containing checked-out repo workspaces")
    p_swe.add_argument("--max-cost-usd", type=float, default=None, help="Optional hard USD spending cap (unset = no ceiling)")
    p_swe.add_argument("--docker", action="store_true", help="Evaluate SWE-bench tests inside --network=none Docker container")
    p_swe.add_argument("--docker-image", default="python:3.11-slim", help="Docker evaluation image (default python:3.11-slim)")
    p_swe.add_argument("--out", default=None, help="Optional path to write predictions.json")

    p_fleet = sub.add_parser("fleet", help="Run v5.4 HyperFleet or v8.1 parallel git worktree swarm")
    p_fleet.add_argument("--count", type=int, default=500, help="Number of concurrent agents to run (default 500)")
    p_fleet.add_argument("--max-usd", type=float, default=10.0, help="Hard USD budget cap (default $10.0)")
    p_fleet.add_argument("--concurrency", type=int, default=128, help="In-process worker concurrency")
    p_fleet.add_argument("--objective", default="syntax check python files", help="Base objective or deterministic rail task")
    p_fleet.add_argument("--workspace", default=str(ROOT), help="Target workspace directory")
    p_fleet.add_argument("--worktrees", action="store_true", help="Execute workers in real isolated git worktrees with 3-way merge")
    p_fleet.add_argument("--verify", default=None, help="Final verification command after worktree merge")

    p_ui = sub.add_parser("ui", help="Launch local Web Mission Control dashboard (SSE telemetry + live budget toggle)")
    p_ui.add_argument("--port", type=int, default=8765, help="Loopback HTTP port (default 8765)")
    p_ui.add_argument("--host", default="127.0.0.1", help="Loopback host (default 127.0.0.1)")
    p_ui.add_argument("--no-block", action="store_true", help="Print server URL JSON and return (for test harnesses)")

    p_chat = sub.add_parser("chat", help="Launch interactive streaming TUI console with slash commands and diff approval")
    p_chat.add_argument("--workspace", default=str(ROOT), help="Target workspace directory")
    p_chat.add_argument("--yolo", action="store_true", help="Auto-approve diff edits without prompt")

    p_route = sub.add_parser("route", help="Analyze objective complexity and SkillOrchestra stage routing (v12.0)")
    p_route.add_argument("--query", required=True, help="Task or objective description")
    p_route.add_argument("--model", default="", help="Optional target model name (for thinking headroom)")
    p_route.add_argument("--stage", default="reason", choices=["locate", "reason", "verify"], help="Execution stage")

    p_ace = sub.add_parser("evolve-ace", help="Inspect ACE Context Playbook & SpecSearch self-evolution status (v12.0)")
    p_ace.add_argument("--playbook", default=str(ROOT / "data" / "ace_playbook.json"), help="Path to ACE playbook JSON")
    p_ace.add_argument("--status", action="store_true", help="Print playbook rule count and top strategies")

    p_vault = sub.add_parser("vault", help="Manage host-only encrypted BlindSecretVault entries (v14.0)")
    p_vault.add_argument("action", choices=["add", "list", "revoke"], help="Vault action")
    p_vault.add_argument("--alias", default="", help="Secret alias")
    p_vault.add_argument("--secret-env", default="", help="Environment variable holding the secret to import securely")
    p_vault.add_argument("--domains", default="", help="Comma-separated allowed domains (e.g. portal.example.com)")
    p_vault.add_argument("--kind", default="password", choices=["login", "username", "password", "card", "token", "generic"])
    p_vault.add_argument("--vault-path", default="", help="Optional custom vault JSON path")

    p_sched = sub.add_parser("schedule", help="Manage natural-language recurring schedules & wake catch-up (v14.0)")
    p_sched.add_argument("action", choices=["add", "list", "pause", "resume", "tick"], help="Schedule action")
    p_sched.add_argument("--name", default="Recurring Task")
    p_sched.add_argument("--objective", default="")
    p_sched.add_argument("--workspace", default=str(ROOT))
    p_sched.add_argument("--expr", default="every day at 08:00", help="Natural-language or 5-field cron schedule")
    p_sched.add_argument("--provider", default="groq")
    p_sched.add_argument("--id", default="", help="Schedule ID (for pause/resume)")
    p_sched.add_argument("--db", default="", help="Optional schedules SQLite DB path")

    p_mem = sub.add_parser("memory", help="Inspect or manage Triad Memory & Poison Firewall stats (v14.0)")
    p_mem.add_argument("action", choices=["list", "delete", "firewall-stats"], help="Memory action")
    p_mem.add_argument("--query", default="")
    p_mem.add_argument("--id", default="")

    p_rcpt = sub.add_parser("receipt", help="Inspect signed TaskAuditReceipts and monthly budget ledger (v14.0)")
    p_rcpt.add_argument("action", choices=["list"], help="Receipt action")
    p_rcpt.add_argument("--limit", type=int, default=20)
    p_rcpt.add_argument("--db", default="", help="Optional schedules SQLite DB path")

    p_wf = sub.add_parser("workflow", help="Manage Draft -> Sample-Test -> Publish Gate workflows (v14.0)")
    p_wf.add_argument("action", choices=["draft", "test", "publish", "list", "troubleshoot"], help="Workflow action")
    p_wf.add_argument("--name", default="automation_draft")
    p_wf.add_argument("--objective", default="Automated task")
    p_wf.add_argument("--id", default="", help="Draft ID")
    p_wf.add_argument("--approve", action="store_true", help="Explicit human publish approval")
    p_wf.add_argument("--target-system", default="omni", choices=["omni", "n8n"])
    p_wf.add_argument("--store", default="", help="Optional workflow drafts JSON path")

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
        subaction_map = {
            "det": ["list", "run", "list-playbooks", "run-playbook", "parse-chain"],
            "batch": ["run"],
            "history": ["list", "resolve"],
            "skills": ["list", "search", "run", "view", "bootstrap", "catalog-sync", "catalog-stats", "catalog-search", "catalog-load", "commands"],
            "daemon": ["enqueue", "stats", "claim", "run-once", "recover", "drain", "serve"],
            "lsp": ["diagnostics", "definition", "references", "hover"],
            "pr": ["audit", "create", "check"],
            "browser": ["observe", "act", "extract"],
            "pc": ["probe", "windows", "observe", "find", "clipboard", "processes", "port"],
            "workflow": ["draft", "test", "publish", "list", "troubleshoot"],
            "vault": ["add", "list", "revoke"],
            "schedule": ["add", "list", "pause", "resume", "tick"],
            "memory": ["list", "delete", "firewall-stats"],
        }
        script_txt = generate_shell_completion(args.shell, list(sub.choices.keys()), subaction_map)
        sys.stdout.write(script_txt)
        sys.stdout.flush()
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

        comp = ComplexityQueryAnalyzer.analyze(args.query, model_name=args.model)
        hb = StageSkillHandbook()
        rec_prov = hb.select_provider(args.stage, ["groq", "cerebras", "gemini", "openrouter", "ollama"])
        print(json.dumps({"complexity": comp.to_dict(), "stage": args.stage, "recommended_provider": rec_prov}, indent=2))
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

            adapters = {}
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
        srv = OmniA2AServer(card=AgentCard(url=f"http://{args.host}:{args.port}"))
        if args.card_only:
            print(json.dumps(srv.get_agent_card(), indent=2, ensure_ascii=False))
            return 0
        tok = args.auth_token or os.environ.get("OMNI_RPC_TOKEN")
        srv.serve_http(host=args.host, port=args.port, auth_token=tok)
        return 0
    if args.cmd == "mcp-serve":
        from am_ua.execution.acp_adapter import StreamableHTTPJsonRpcServer
        from am_ua.execution.mcp_federation import AetherMindMCPServer
        from am_ua.security.agent_shield import AgentShieldAuditor
        agent = AetherMindUniversalAgent()
        srv = AetherMindMCPServer(
            pc_engine=agent.pc_automation,
            skill_forge=agent.skill_forge,
            security_auditor=AgentShieldAuditor(),
        )
        if getattr(args, "http_port", None):
            tok = getattr(args, "auth_token", None) or os.environ.get("OMNI_RPC_TOKEN")
            StreamableHTTPJsonRpcServer(srv.handle_jsonrpc_message, port=args.http_port, auth_token=tok, server_name="omni-mcp").start()
        else:
            srv.serve_stdio()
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
        rep = AgentShieldAuditor().scan_directory(args.target)
        print(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False))
        return 0 if rep.passed else 1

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

    def _execute_pipeline(args) -> int:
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
                obj, ws, verify_cmd=args.verify, mission_id=args.mission_id,
                max_turns=args.max_turns, actor_provider=args.provider, on_event=progress,
                role=getattr(args, "role", "general_engineer"),
                workflow=getattr(args, "workflow", "react"),
                wheel_timeout_s=getattr(args, "wheel_timeout", 0.0),
                agui_port=getattr(args, "agui_port", None),
                best_of_n=getattr(args, "best_of_n", 1),
                output_schema=parsed_schema,
            )
        except PermissionError as exc:
            print(json.dumps({"status": "BLOCKED", "error": str(exc)}, ensure_ascii=False))
            return 2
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
