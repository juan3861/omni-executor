# Changelog

All notable changes to **OmniExecutor Agent** (`omni-executor`) are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [16.1.0] - 2026-12-28

### Added
- **Infinite Agent Engine** (`src/am_ua/runtime/infinite_agent.py`):
  - `AdaptiveWakePolicy`: Self-scheduled dynamic wakeup interval controller clamping next execution delays within `[min_interval_s, max_interval_s]` based on guardrail alerts, open bet maturation windows, strategist requests, and steady-state exponential backoff.
  - `InfiniteMissionStore` (SQLite-WAL + `BEGIN IMMEDIATE`): Durable ledger for hierarchical mission metrics (`MetricHierarchy`, `MetricSpec`), secret-scrubbed Fast-Path outcomes (`record_fast_path_outcome`), and Autonomous Bets (`propose_bet`, `evaluate_bet` issuing `PROMOTED`, `DOUBLE_DOWN`, `KILLED`, or `EXTEND` verdicts).
  - `SupervisorOptimizerLoop` (Two-Speed Architecture): Asynchronous Slow-Path Meta-Supervisor auditing Fast-Path outcomes, promoting verified strategy variants with `ConstitutionSealGuard` write-boundary protection, emitting live OpenTelemetry spans (`OmniTracer`), enforcing USD budget caps, and self-scheduling the next cycle.
  - Wired into `OmniExecutorAgent` (`infinite_store`, `infinite_supervisor`, `doctor()` flags) and exposed via the new `omni infinite create|list|record|bet|cycle|wake|report|pause|resume` CLI subcommand (35 total CLI subcommands).

## [16.0.0] - 2026-12-19

### Added
- **Live OpenTelemetry Tracing & Structured JSON Logging** (`src/am_ua/execution/otel_tracing.py`):
  - W3C hex `trace_id`/`span_id` nested span tracking (`OmniTracer`, `OmniSpan`) wired directly into `AgentLoop` (`agent.llm.chat`, `agent.tool.<name>`, `agent.verify`, `agent.turn0_playbook`, `agent.turn0_rail`) with automatic `GlobalSecretRedactor` scrubbing, `p50`/`p95` latency summaries, JSONL persistence, and OTLP/HTTP JSON (`resourceSpans`) export via `OTLPLiveExporter`.
  - Thread-safe `StructuredJsonLogger` with trace/span correlation and automatic secret redaction.
  - New `omni telemetry status|export` CLI subcommand (34 total CLI subcommands) and `doctor()` observability readiness flags (`otel_tracing_ready`, `otel_endpoint_configured`).
- **Live Multi-Agent Team Worker Wiring** (`OmniExecutorAgent.build_live_team_worker`):
  - Connects `AgentLoop` directly into `SubAgentSessionBus.orchestrate_team(..., worker_fn=...)` with per-session SQLite-WAL durability and OpenTelemetry trace IDs.
- **PEP 561 Typing & Release Engineering**:
  - Added `src/am_ua/py.typed` marker and setuptools `package-data` packaging.
  - Added tag-driven release pipeline (`.github/workflows/release.yml`) building wheel + sdist, generating `SHA256SUMS.txt`, and smoke-testing installation inside an isolated virtual environment.
  - Enforced `ruff` bug-class gate (`E9,F821,F822,F811,F823,B023`), `mypy` strict check on typed modules, and `python -m build --wheel` packaging validation in GitHub Actions CI.

### Changed
- **Monolith Modularization (Zero Breaking Changes)**:
  - Split `cognition/llm_client.py` into `cognition/llm_pricing_and_specs.py`, `cognition/llm_protocols.py`, and thin facade `cognition/llm_client.py`.
  - Split `execution/workspace_tools.py` shell, SSRF web fetch, AST code sandbox, and post-edit diagnostics into `execution/workspace_shell.py`.
  - Split `execution/agent_loop.py` prompt composition, context compaction, self-healing nudges, judge, and Best-of-N orchestrators into `execution/loop_recovery_and_bon.py`.
  - Split `cli.py` argument parser and completion subaction table into `cli_parser.py`.
- **Unified Canonical Package Version**:
  - Synchronized `am_ua.__version__` dynamically with `pyproject.toml` / `importlib.metadata` (`16.0.0`), eliminating version drift.

### Fixed
- Eliminated all 56 latent static issues (`E9,F821,F822,F811,F823,B023`) across 15 core modules, including missing `os` imports in CLI branches, duplicate definitions in `durable_engine.py`, loop-variable late-binding closures (`B023`), and undefined `__all__` exports.

## [15.4.0] - 2026-12-19

### Added
- `gui/browser_enhancements.py`: Worker/OOPIF-aware `SmartNetworkIdleTracker`, `wait_for_document_root`, `BrowserTabDownloadCoordinator`, and `DomRecoveryDetector`.
- `execution/agent_events.py`: `AgentRuntimeEventBus`, `ExecutionBudgetWatchdog`, and SSRF-guarded `OTLPLiveExporter`.
- `security/secret_redactor.py`: Cross-organ `GlobalSecretRedactor` wired into gateway DLQ, MCP responses, and runtime traces.

## [15.3.0] - 2026-12-19

### Added
- `execution/file_state_and_shadow.py`: `FileStateLedger` (stale-edit & read-before-edit guard) and `ShadowGitCheckpointEngine` (`refs/omni-checkpoints/*`).
- `runtime/chain_and_watch.py`: Typed chain DSL (`parse-chain`), unified plan cards, proxy normalization, and static shell completions (`bash`, `zsh`, `fish`, `pwsh`).
- Persistent MCP session pooling (`resources`, `prompts`, auto-reconnect, per-server circuit breaker), `Retry-After` LLM rate-limit backoff, two-stage stale-read microcompaction, and Slack/Discord gateway adapters with SQLite-WAL Dead-Letter Queue.

## [15.2.0] - 2026-12-18

### Added
- `runtime/agentic_cli_io.py`: Semantic exit codes (`0..9`), structured error catalog, auto-NDJSON piped stdout, walk-up `.omni/context.json`, and `.omni/history.jsonl` (`@last`, `@N`, `@slug`).
- `runtime/batch_manifest.py`: Resumable concurrent YAML/JSON batch manifest runner with mutative retry guard (`needs_attention`) and offline `--dry-run`.

## [15.1.0] - 2026-12-17

### Added
- SQLite `BEGIN IMMEDIATE` concurrency locking, `OutboundIdempotencyLedger` (exactly-once delivery across crashes), strict post-solver SWE-bench `test_patch` apply/revert evaluation, portable POSIX heredoc translation on Windows, and hardened Docker/WSL2 runtime routing.
