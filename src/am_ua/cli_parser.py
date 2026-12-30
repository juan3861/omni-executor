"""Argument parser builder for OmniExecutor CLI (extracted from `cli.py` in v16.0.0).

Defines all 35 CLI subcommands and their completion subaction map cleanly in one module.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Dict, List, Tuple

CLI_SUBACTION_MAP: Dict[str, List[str]] = {
    "det": ["list", "run", "list-playbooks", "run-playbook", "parse-chain"],
    "batch": ["run"],
    "history": ["list", "resolve"],
    "skills": [
        "list", "search", "run", "view", "bootstrap",
        "catalog-sync", "catalog-export", "catalog-stats", "catalog-search", "catalog-load", "commands",
    ],
    "daemon": ["enqueue", "stats", "claim", "run-once", "recover", "drain", "serve"],
    "lsp": ["diagnostics", "definition", "references", "hover"],
    "pr": ["audit", "create", "check"],
    "browser": ["observe", "act", "extract"],
    "pc": ["probe", "windows", "observe", "find", "clipboard", "processes", "port"],
    "workflow": ["draft", "test", "publish", "list", "troubleshoot"],
    "vault": ["add", "list", "revoke"],
    "schedule": ["add", "list", "pause", "resume", "tick"],
    "memory": ["list", "delete", "firewall-stats"],
    "telemetry": ["status", "export"],
    "infinite": ["create", "list", "record", "bet", "cycle", "serve", "wake", "report", "pause", "resume"],
    "eval": ["list", "run", "report", "compare", "gate", "leaderboard", "export"],
    "spec": ["init", "list", "show", "done"],
    "agents": ["list", "show"],
    "session": ["list", "show", "fork"],
    "sandbox": ["probe", "run", "preview", "proxy-check"],
}


def build_cli_parser(root: Path) -> Tuple[argparse.ArgumentParser, Any]:
    """Construct and return `(ArgumentParser, subparsers)` for the OmniExecutor CLI."""
    parser = argparse.ArgumentParser(
        prog="aether-ua",
        description="OmniExecutor Agent CLI: autonomous coding, browser and desktop automation harness",
    )
    parser.add_argument(
        "--ndjson",
        action="store_true",
        help="Emit single-line compact JSON on stdout (auto-enabled when piped)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_doc_cmd = sub.add_parser("doctor", help="Run full multi-organ & constitutional readiness check")
    p_doc_cmd.add_argument("--llm", action="store_true", help="Emit compact agent-oriented diagnostics + caller & context summary")
    p_doc_cmd.add_argument("--workspace", default=str(root), help="Workspace directory for walk-up .omni/context.json check")

    p_docs = sub.add_parser("docs", help="Offline agent-first reference card (exit codes, playbooks, batch, context)")
    p_docs.add_argument("--topic", default="overview", choices=["overview", "exit-codes", "playbooks", "batch", "context"], help="Reference topic")
    p_docs.add_argument("--llm", action="store_true", help="Print compact LLM-optimized reference sheet instead of JSON")

    p_comp = sub.add_parser("completion", help="Print static shell completion script (bash|zsh|fish|pwsh)")
    p_comp.add_argument("shell", choices=["bash", "zsh", "fish", "pwsh"], help="Target shell")

    p_hist = sub.add_parser("history", help="Inspect JSONL run history & resolve @last / @N / @slug references")
    p_hist.add_argument("action", choices=["list", "resolve"], help="History action")
    p_hist.add_argument("ref", nargs="?", default="@last", help="Reference token (@last, @last:any, @2, @slug)")
    p_hist.add_argument("--workspace", default=str(root), help="Workspace containing .omni/history.jsonl")
    p_hist.add_argument("--limit", type=int, default=20, help="Max entries for list")

    p_batch = sub.add_parser("batch", help="Resumable concurrent YAML/JSON manifest batch runner (with paid/mutative guard)")
    p_batch.add_argument("action", choices=["run"], help="Batch action")
    p_batch.add_argument("manifest", help="Path to YAML or JSON batch manifest")
    p_batch.add_argument("--concurrency", type=int, default=None, help="Max parallel workers (defaults to manifest or 2)")
    p_batch.add_argument("--retries", type=int, default=1, help="Safe retries per failed job (only when no partial task left behind)")
    p_batch.add_argument("--fresh", action="store_true", help="Ignore prior .state.json and run all jobs cleanly")
    p_batch.add_argument("--dry-run", action="store_true", help="Validate all manifest jobs statically with zero execution")
    p_batch.add_argument("--workspace", default=str(root), help="Workspace directory for jobs")

    p_radar = sub.add_parser("radar", help="Run AetherScan + UCIP topological compression")
    p_radar.add_argument("target", nargs="?", default=str(root / "src"))

    p_map = sub.add_parser("repomap", help="Build polyglot PageRank RepoMap")
    p_map.add_argument("target", nargs="?", default=str(root / "src"))
    p_map.add_argument("--max-chars", type=int, default=3000)

    p_mission = sub.add_parser(
        "mission",
        help="REAL agent: LLM plans and edits/runs code in a workspace; VERIFIED only if --verify exits 0 (or multi-organ diagnostic pipeline if --scan-dir is set)",
    )
    p_mission.add_argument("objective", help="Mission objective statement")
    p_mission.add_argument("--workspace", default=None, help="Workspace dir (default: current dir; must be inside project or safe temp root)")
    p_mission.add_argument("--verify", default=None, help="Acceptance command run in the workspace; exit 0 = PASS")
    p_mission.add_argument("--max-turns", type=int, default=30)
    p_mission.add_argument("--provider", default=None, help="Preferred actor provider (groq|openrouter|openai|omniroute)")
    p_mission.add_argument("--mission-id", default=None, help="Explicit mission ID")
    p_mission.add_argument("--full-json", action="store_true", help="Print the full result including diff")
    p_mission.add_argument("--role", default="general_engineer", help="Specialized persona contract")
    p_mission.add_argument("--workflow", default="react", choices=["react", "sparc", "hierarchical"], help="Execution workflow methodology")
    p_mission.add_argument("--best-of-n", type=int, default=1, help="Behavior Best-of-N parallel candidate rollouts")
    p_mission.add_argument("--wheel-timeout", type=float, default=0.0, help="Human intervention timeout in seconds (0 = autonomous)")
    p_mission.add_argument("--agui-port", type=int, default=None, help="Local loopback port to serve live AG-UI SSE stream (127.0.0.1)")
    p_mission.add_argument("--output-schema", default=None, help="JSON Schema string or .json file path for typed structured output")
    p_mission.add_argument("--domain", default="software_engineering")
    p_mission.add_argument("--scan-dir", default=None)
    p_mission.add_argument("--repomap-dir", default=None)
    p_mission.add_argument("--ingest-doc", default=None)
    p_mission.add_argument("--force-dag", action="store_true")
    p_mission.add_argument("--agent", default=None, help="Declarative agent profile name from .omni/agents/*.md")
    p_mission.add_argument("--spec", default=None, help="Spec slug from .omni/specs/<slug> for Spec-Driven execution")
    p_mission.add_argument("--resume", default=None, help="Resume an existing conversation session_id from .omni/sessions.db")
    p_mission.add_argument("--fork", default=None, help="Fork a prior conversation session_id into a new session")
    p_mission.add_argument("--worktree", default=None, help="Run mission inside an isolated git worktree lane")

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
    p_handoff.add_argument("--out", default=str(root / "HANDOFF_PACK"))

    p_wheel = sub.add_parser("wheel", help="Take the Wheel: inspect or control human-in-the-loop intervention")
    p_wheel.add_argument("action", choices=["status", "resume", "abort"], help="Wheel action")
    p_wheel.add_argument("mission_id", nargs="?", default=None, help="Target mission ID for resume/abort")
    p_wheel.add_argument("--note", default="Operator intervention acknowledged", help="Message or instructions upon resumption/abort")

    p_pc = sub.add_parser("pc", help="Complete PC Desktop/OS Automation (SoM Grounding, Robocorp Locators, Window/Process/Clipboard)")
    p_pc.add_argument("action", choices=["probe", "windows", "observe", "find", "clipboard", "processes", "port"], help="PC automation sub-action")
    p_pc.add_argument("--locator", default=None, help="Robocorp locator query")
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
    p_bench.add_argument("--label", default="v16.0", help="Label for benchmark report")
    p_bench.add_argument("--workflow", default="react", choices=["react", "sparc", "hierarchical"])
    p_bench.add_argument("--max-turns", type=int, default=12)

    p_browser = sub.add_parser("browser", help="CDP Interactive DOM-Indexed Browser (observe/act/extract)")
    p_browser.add_argument("action", choices=["observe", "act", "extract"], help="Browser action")
    p_browser.add_argument("--url", required=True, help="Target URL to open in isolated browser context")
    p_browser.add_argument("--index", type=int, default=None, help="DOM index [1..N] for 'act'")
    p_browser.add_argument("--selector", default=None, help="CSS selector for 'act' or 'extract'")
    p_browser.add_argument("--act-type", default="click", choices=["click", "fill", "press"], help="Interaction type for 'act'")
    p_browser.add_argument("--value", default="", help="Text or key value for 'act'")

    p_shield = sub.add_parser("shield", help="Run AgentShield static security audit over a directory")
    p_shield.add_argument("target", nargs="?", default=str(root))

    p_det = sub.add_parser("det", help="Programmable Deterministic Command Hub (rails & parametric playbooks)")
    p_det.add_argument("action", choices=["list", "run", "list-playbooks", "run-playbook", "parse-chain"], help="Deterministic hub action")
    p_det.add_argument("rail", nargs="?", default="list_capabilities", help="Deterministic rail, playbook name, or compact chain expr")
    p_det.add_argument("--workspace", default=str(root), help="Target workspace directory")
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
    p_lsp.add_argument("--workspace", default=str(root), help="Target workspace directory")
    p_lsp.add_argument("--language", default="python")
    p_lsp.add_argument("--line", type=int, default=1, help="1-based line number (for hover)")
    p_lsp.add_argument("--typecheck", action="store_true", help="Include basedpyright/pyright/mypy typecheck diagnostics")
    p_lsp.add_argument("--external", action="store_true", help="Prefer external stdio LSP server handshake")

    p_daemon = sub.add_parser("daemon", help="Always-on durable SQLite WAL task, webhook queue & worker (v15.0)")
    p_daemon.add_argument("action", choices=["enqueue", "stats", "claim", "run-once", "recover", "drain", "serve"], help="Daemon queue action")
    p_daemon.add_argument("--objective", default="", help="Objective for enqueue")
    p_daemon.add_argument("--workspace", default=str(root), help="Workspace path")
    p_daemon.add_argument("--priority", type=int, default=50)
    p_daemon.add_argument("--worker-id", default="cli-worker")
    p_daemon.add_argument("--db", default="", help="Optional custom SQLite DB path")
    p_daemon.add_argument("--max-tasks", type=int, default=10, help="Max tasks for 'drain'")
    p_daemon.add_argument("--poll-interval", type=float, default=1.0, help="Poll interval in seconds for 'serve'")
    p_daemon.add_argument("--max-cycles", type=int, default=None, help="Optional cycle limit for 'serve'")
    p_daemon.add_argument("--webhook-url", default="", help="Optional outbound webhook URL for 'serve'")

    p_pr = sub.add_parser("pr", help="Governed GitHub PR & CI bridge via gh CLI (v13.0)")
    p_pr.add_argument("action", choices=["audit", "create", "check"], help="PR bridge action")
    p_pr.add_argument("--workspace", default=str(root), help="Git repository root")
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
    p_swe.add_argument("--max-cost-usd", type=float, default=None, help="Optional hard USD spending cap")
    p_swe.add_argument("--docker", action="store_true", help="Evaluate SWE-bench tests inside --network=none Docker container")
    p_swe.add_argument("--docker-image", default="python:3.11-slim", help="Docker evaluation image")
    p_swe.add_argument("--out", default=None, help="Optional path to write predictions.json")

    p_fleet = sub.add_parser("fleet", help="Run HyperFleet or parallel git worktree swarm")
    p_fleet.add_argument("--count", type=int, default=500, help="Number of concurrent agents to run (default 500)")
    p_fleet.add_argument("--max-usd", type=float, default=10.0, help="Hard USD budget cap (default $10.0)")
    p_fleet.add_argument("--concurrency", type=int, default=128, help="In-process worker concurrency")
    p_fleet.add_argument("--objective", default="syntax check python files", help="Base objective or deterministic rail task")
    p_fleet.add_argument("--workspace", default=str(root), help="Target workspace directory")
    p_fleet.add_argument("--worktrees", action="store_true", help="Execute workers in real isolated git worktrees with 3-way merge")
    p_fleet.add_argument("--verify", default=None, help="Final verification command after worktree merge")

    p_ui = sub.add_parser("ui", help="Launch local Web Mission Control dashboard (SSE telemetry + live budget toggle)")
    p_ui.add_argument("--port", type=int, default=8765, help="Loopback HTTP port (default 8765)")
    p_ui.add_argument("--host", default="127.0.0.1", help="Loopback host (default 127.0.0.1)")
    p_ui.add_argument("--no-block", action="store_true", help="Print server URL JSON and return (for test harnesses)")

    p_chat = sub.add_parser("chat", help="Launch interactive streaming TUI console with slash commands and diff approval")
    p_chat.add_argument("--workspace", default=str(root), help="Target workspace directory")
    p_chat.add_argument("--yolo", action="store_true", help="Auto-approve diff edits without prompt")

    p_route = sub.add_parser("route", help="Analyze objective complexity and SkillOrchestra stage routing (v12.0)")
    p_route.add_argument("--query", required=True, help="Task or objective description")
    p_route.add_argument("--model", default="", help="Optional target model name (for thinking headroom)")
    p_route.add_argument("--stage", default="reason", choices=["locate", "reason", "verify"], help="Execution stage")

    p_ace = sub.add_parser("evolve-ace", help="Inspect ACE Context Playbook & SpecSearch self-evolution status (v12.0)")
    p_ace.add_argument("--playbook", default=str(root / "data" / "ace_playbook.json"), help="Path to ACE playbook JSON")
    p_ace.add_argument("--status", action="store_true", help="Print playbook rule count and top strategies")

    p_vault = sub.add_parser("vault", help="Manage host-only encrypted BlindSecretVault entries (v14.0)")
    p_vault.add_argument("action", choices=["add", "list", "revoke"], help="Vault action")
    p_vault.add_argument("--alias", default="", help="Secret alias")
    p_vault.add_argument("--secret-env", default="", help="Environment variable holding the secret to import securely")
    p_vault.add_argument("--domains", default="", help="Comma-separated allowed domains")
    p_vault.add_argument("--kind", default="password", choices=["login", "username", "password", "card", "token", "generic"])
    p_vault.add_argument("--vault-path", default="", help="Optional custom vault JSON path")

    p_sched = sub.add_parser("schedule", help="Manage natural-language recurring schedules & wake catch-up (v14.0)")
    p_sched.add_argument("action", choices=["add", "list", "pause", "resume", "tick"], help="Schedule action")
    p_sched.add_argument("--name", default="Recurring Task")
    p_sched.add_argument("--objective", default="")
    p_sched.add_argument("--workspace", default=str(root))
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

    p_tel = sub.add_parser("telemetry", help="Inspect OpenTelemetry OTLP traces, p50/p95 latencies, and structured logs (v16.0)")
    p_tel.add_argument("action", choices=["status", "export"], help="Telemetry action")
    p_tel.add_argument("--trace-dir", default="", help="Directory containing JSONL trace spans (default: .omni/traces)")
    p_tel.add_argument("--workspace", default=str(root), help="Workspace directory")
    p_tel.add_argument("--limit", type=int, default=50, help="Max spans to inspect/export")

    p_inf = sub.add_parser("infinite", help="Infinite Agent Engine: self-scheduled wakeup, Bet Ledger, Canary Rollback & Two-Speed Supervisor (v16.2)")
    p_inf.add_argument("action", choices=["create", "list", "record", "bet", "cycle", "serve", "wake", "report", "pause", "resume"], help="Infinite agent action")
    p_inf.add_argument("--db", default="", help="Optional custom SQLite DB path (default: <workspace>/.omni/infinite_missions.db)")
    p_inf.add_argument("--workspace", default=str(root), help="Workspace directory")
    p_inf.add_argument("--id", default="", help="Infinite mission ID")
    p_inf.add_argument("--name", default="Infinite Optimization Mission", help="Mission name (for create)")
    p_inf.add_argument("--objective", default="", help="Mission objective (for create)")
    p_inf.add_argument("--metric", default="conversion_rate", help="Primary metric name (for create)")
    p_inf.add_argument("--direction", default="maximize", choices=["maximize", "minimize"], help="Optimization direction")
    p_inf.add_argument("--target", type=float, default=1.0, help="Target metric value (for create)")
    p_inf.add_argument("--guardrails", default="[]", help="JSON list of {metric, op, threshold} guardrails (for create)")
    p_inf.add_argument("--budget-cap", type=float, default=10.0, help="Hard USD budget cap (for create)")
    p_inf.add_argument("--min-interval", type=float, default=60.0, help="Minimum wakeup interval seconds (for create)")
    p_inf.add_argument("--max-interval", type=float, default=86400.0, help="Maximum wakeup interval seconds (for create)")
    p_inf.add_argument("--variant", default="baseline", help="Variant ID (for record / bet)")
    p_inf.add_argument("--metrics", default="{}", help="JSON dict of observed metrics (for record)")
    p_inf.add_argument("--cost-usd", type=float, default=0.0, help="Observed USD cost (for record)")
    p_inf.add_argument("--hypothesis", default="", help="Bet hypothesis statement (for bet)")
    p_inf.add_argument("--min-samples", type=int, default=3, help="Minimum samples before bet verdict (for bet)")
    p_inf.add_argument("--promote-threshold", type=float, default=0.05, help="Minimum relative lift to promote bet (for bet)")
    p_inf.add_argument("--bet-budget", type=float, default=1.0, help="Allocated USD budget for bet (for bet)")
    p_inf.add_argument("--mutation", default="{}", help="JSON strategy patch / mutation spec (for bet)")
    p_inf.add_argument("--delay-s", type=float, default=300.0, help="Self-scheduled wakeup delay seconds (for wake)")
    p_inf.add_argument("--reason", default="cli_self_scheduled", help="Wakeup reason (for wake)")
    p_inf.add_argument("--llm", action="store_true", help="Attach live LLMClient Slow-Path strategist during cycle/serve")
    p_inf.add_argument("--provider", default="", help="Preferred LLM provider for --llm strategist")
    p_inf.add_argument("--poll-interval", type=float, default=5.0, help="Polling interval seconds (for serve)")
    p_inf.add_argument("--max-cycles", type=int, default=None, help="Optional max polling cycles (for serve)")

    p_eval = sub.add_parser(
        "eval",
        help="Continuous Evaluation Harness for Terminal-Bench & SWE-bench (pass@k, SQLite-WAL leaderboard, regression gate) (v16.4)",
    )
    p_eval.add_argument(
        "action",
        choices=["list", "run", "report", "compare", "gate", "leaderboard", "export"],
        help="Continuous eval action",
    )
    p_eval.add_argument("--suite", default="quick", help="Built-in suite (quick|terminal_bench|swebench|all)")
    p_eval.add_argument("--dataset", default=None, help="Optional external SWE-bench or Terminal-Bench JSON/JSONL dataset path")
    p_eval.add_argument("--only", default="", help="Comma-separated task IDs filter")
    p_eval.add_argument("--limit", type=int, default=None, help="Optional max tasks to evaluate")
    p_eval.add_argument("--mode", default="agent", choices=["agent", "oracle", "baseline_noop"], help="Evaluation execution mode")
    p_eval.add_argument("--label", default="continuous", help="Run label for leaderboard & history")
    p_eval.add_argument("--provider", default="groq", help="Preferred LLM provider (for mode=agent)")
    p_eval.add_argument("--model", default="", help="Optional model tag recorded in leaderboard")
    p_eval.add_argument("--workflow", default="react", choices=["react", "sparc", "hierarchical"])
    p_eval.add_argument("--attempts", type=int, default=1, help="Attempts per task for unbiased pass@k")
    p_eval.add_argument("--concurrency", type=int, default=2, help="Parallel worker threads")
    p_eval.add_argument("--max-turns", type=int, default=None, help="Override max turns per task")
    p_eval.add_argument("--max-cost-usd", type=float, default=None, help="Hard USD budget cap across the run")
    p_eval.add_argument("--docker", action="store_true", help="Run verifiers inside --network=none hardened Docker container")
    p_eval.add_argument("--wsl-namespace", action="store_true", help="Run verifiers inside WSL2 isolated Linux namespaces (Windows)")
    p_eval.add_argument("--docker-image", default="python:3.11-slim", help="Docker image for verifier containers")
    p_eval.add_argument(
        "--sandbox-policy",
        default="host_allowed",
        choices=["strict", "prefer_isolated", "host_allowed"],
        help="Sandbox isolation policy (strict fails closed with zero silent host fallback)",
    )
    p_eval.add_argument("--resume", default=None, help="Resume an existing run_id skipping completed (task_id, attempt) pairs")
    p_eval.add_argument("--run-id", default=None, help="Target run_id (for report/export; defaults to latest run)")
    p_eval.add_argument("--baseline", default=None, help="Baseline run_id (for compare/gate/report)")
    p_eval.add_argument("--candidate", default=None, help="Candidate run_id (for compare/gate; defaults to latest run)")
    p_eval.add_argument("--min-pass-rate", type=float, default=None, help="Minimum pass@1 threshold for gate")
    p_eval.add_argument("--max-drop", type=float, default=0.05, help="Max allowed pass@1 drop vs baseline for gate")
    p_eval.add_argument("--max-cost-ratio", type=float, default=1.5, help="Max allowed candidate/baseline cost ratio for gate")
    p_eval.add_argument("--max-latency-ratio", type=float, default=2.0, help="Max allowed p95 latency ratio vs baseline for gate")
    p_eval.add_argument("--format", default="json", choices=["json", "markdown"], help="Output format for report")
    p_eval.add_argument("--out-md", default=None, help="Optional file path to write Markdown evaluation scorecard")
    p_eval.add_argument("--out-predictions", default=None, help="Optional file path to export official SWE-bench predictions.json")
    p_eval.add_argument("--db", default="", help="Optional SQLite-WAL eval store path (default: <workspace>/.omni/eval_harness.db)")
    p_eval.add_argument("--workspace", default=str(root), help="Workspace root directory")
    p_eval.add_argument("--keep-workspaces", action="store_true", help="Retain temporary per-task workspaces after run")

    p_spec = sub.add_parser("spec", help="Kiro-style Spec-Driven Development (.omni/specs/<slug>/{requirements,design,tasks}.md) (v17.2)")
    p_spec.add_argument("action", choices=["init", "list", "show", "done"], help="Spec action")
    p_spec.add_argument("slug", nargs="?", default="", help="Spec slug")
    p_spec.add_argument("--title", default="", help="Spec title (for init)")
    p_spec.add_argument("--objective", default="", help="Objective statement (for init)")
    p_spec.add_argument("--task-id", default="", help="Task ID like T01 (for done)")
    p_spec.add_argument("--workspace", default=str(root), help="Workspace directory")
    p_spec.add_argument("--overwrite", action="store_true", help="Overwrite existing spec (for init)")

    p_agents = sub.add_parser("agents", help="Discover declarative Markdown subagents (.omni/agents/*.md & .claude/agents/*.md) (v17.2)")
    p_agents.add_argument("action", choices=["list", "show"], help="Agents action")
    p_agents.add_argument("name", nargs="?", default="", help="Declarative agent name (for show)")
    p_agents.add_argument("--workspace", default=str(root), help="Workspace directory")

    p_sess = sub.add_parser("session", help="Inspect or fork persistent SQLite-WAL agent conversation sessions (v17.2)")
    p_sess.add_argument("action", choices=["list", "show", "fork"], help="Session action")
    p_sess.add_argument("session_id", nargs="?", default="", help="Target session_id (for show/fork)")
    p_sess.add_argument("--new-id", default=None, help="Explicit new session_id (for fork)")
    p_sess.add_argument("--limit", type=int, default=20, help="Max sessions (for list)")
    p_sess.add_argument("--workspace", default=str(root), help="Workspace directory")
    p_sess.add_argument("--db", default="", help="Optional custom sessions.db path")

    p_sb = sub.add_parser("sandbox", help="Cross-OS native kernel sandbox (bwrap/Landlock, Seatbelt, Win32 Job+Token) & domain egress proxy (v17.3)")
    p_sb.add_argument("action", choices=["probe", "run", "preview", "proxy-check"], help="Sandbox action")
    p_sb.add_argument("target", nargs="?", default="", help="Command (for run) or host[:port] (for proxy-check)")
    p_sb.add_argument("--workspace", default=str(root), help="Workspace directory")
    p_sb.add_argument("--platform", default="auto", choices=["auto", "linux", "macos", "win32"], help="Target platform (for preview)")
    p_sb.add_argument("--allow-network", action="store_true", help="Permit unrestricted outbound network inside sandbox")
    p_sb.add_argument("--allow-domain", action="append", default=[], help="Allowlisted egress domain via local loopback proxy (repeatable)")
    p_sb.add_argument("--block-domain", action="append", default=[], help="Explicitly blocked egress domain (repeatable)")
    p_sb.add_argument("--memory-mb", type=int, default=512, help="Memory cap in MB (default 512)")
    p_sb.add_argument("--timeout", type=float, default=60.0, help="Execution timeout in seconds")

    p_app = sub.add_parser("app-server", help="Start pure-stdlib RFC 6455 WebSocket JSON-RPC 2.0 multi-surface control plane (v18.0)")
    p_app.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default 127.0.0.1)")
    p_app.add_argument("--port", type=int, default=8777, help="Port to bind (0 for ephemeral)")
    p_app.add_argument("--token", default="", help="Optional explicit Bearer auth token (auto-generated if omitted)")
    p_app.add_argument("--workspace", default=str(root), help="Workspace directory")
    p_app.add_argument("--no-block", action="store_true", help="Start, print connection metadata JSON, stop, and exit (for smoke tests)")

    return parser, sub


__all__ = ["CLI_SUBACTION_MAP", "build_cli_parser"]
