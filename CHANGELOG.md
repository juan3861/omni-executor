# Changelog

All notable changes to **OmniExecutor Agent** (`omni-executor`) are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [18.0.0] - 2026-12-30

### Added
- **Full MCP 2025/2026 Bidirectional Protocol & OAuth 2.1 PKCE** (`src/am_ua/execution/mcp_protocol_2026.py`, `src/am_ua/execution/mcp_federation.py`):
  - Implemented governed **`sampling/createMessage`** (`MCPSamplingHandler` with per-call token cap, USD budget enforcement, approval hook, and secret redaction) and **`elicitation/create`** (`MCPElicitationHandler` with strict zero-dep JSON Schema validation and `accept`/`decline`/`cancel` outcomes).
  - Implemented **OAuth 2.1 + PKCE (`S256`)** (`OAuth21PKCEClient`: RFC 7636 verifier/challenge, SSRF-guarded HTTPS enforcement, RFC 9728 `/.well-known/oauth-protected-resource` discovery, code exchange, refresh rotation, and encrypted storage inside `BlindSecretVault` with automatic token refresh in `MCPFederationHub.get_oauth_authorization_header()`).
  - Upgraded the built-in MCP stdio server `initialize` response to `protocolVersion: "2025-06-18"` advertising `sampling` and `elicitation` capabilities.
- **Pure-Stdlib RFC 6455 WebSocket App-Server (`omni app-server`)** (`src/am_ua/runtime/app_server.py`, `src/am_ua/cli.py`):
  - Loopback (`127.0.0.1`) RFC 6455 WebSocket + JSON-RPC 2.0 multi-surface control plane with constant-time Bearer token auth, HTTP `/health`, `PING`/`PONG`/`CLOSE` framing, multi-client event broadcasting (`omni/event`), and unified RPC methods (`initialize`, `session/create|list|get|fork`, `approval/request|respond|list`, `elicitation/request|respond`, `events/broadcast`, `spec/list`, `agents/list`, `sandbox/probe`).
  - Added CLI subcommand `omni app-server [--host] [--port] [--token] [--no-block]` (**41** CLI subcommands total).
- **Thin-Client IDE Extension Scaffold** (`editors/vscode/`):
  - VS Code / Cursor / Windsurf thin-client extension (`package.json`, `src/extension.js`, `media/omni.svg`, `README.md`) connecting over WebSocket JSON-RPC 2.0 to `omni app-server` with sidebar session panel, diff Approve/Reject buttons, and `/spec`, `/worktree`, `/eval` commands.
- **Test Suite & Static Gates** (`tests/test_v180_mcp_2026_app_server_and_ide_bridge.py`): live WebSocket + OAuth 2.1 + MCP bidirectional + Node.js extension smoke tests; strict `mypy` gate covers **149** source files (`win32` + `linux`).

## [17.3.0] - 2026-12-30

### Added
- **Cross-OS Native Kernel Sandbox Without Docker** (`src/am_ua/execution/os_kernel_sandbox.py`):
  - **Linux:** Native Bubblewrap (`bwrap`) and `unshare` namespace wrappers (`--ro-bind / /`, writable strictly inside the workspace, `--unshare-net` by default, `--die-with-parent`, `--new-session`) + Linux kernel Landlock LSM ABI probe (`probe_linux_landlock_abi`).
  - **macOS:** Dynamic Apple Seatbelt (`.sb`) deny-default profile synthesizer (`build_seatbelt_profile`) and `/usr/bin/sandbox-exec -p` execution scoping writes to the workspace and pinning outbound network strictly to the local loopback egress proxy when configured.
  - **Windows (pure Python `ctypes`, zero external binaries):** Win32 Kernel Job Object (`CreateJobObjectW` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, memory limit, active process limit, automatic process-tree termination on timeout/close) paired with `CreateRestrictedToken(..., DISABLE_MAX_PRIVILEGE)` verification.
  - Integrated into `HermeticSandboxBridge.probe_isolation_backends()`, `resolve_backend(prefer_native_kernel=...)`, and `run_governed_command()` while keeping fail-closed `policy="strict"` 100% intact.
- **Local Domain-Allowlist HTTP/HTTPS Egress Proxy** (`src/am_ua/security/egress_proxy.py`):
  - Pure-stdlib loopback (`127.0.0.1:<ephemeral>`) proxy supporting HTTPS `CONNECT` tunneling and plain HTTP forwarding with `<workspace>/.omni/network.json` policy loading (`EgressNetworkPolicy`), wildcard domain allowlists/denylists, strict `SSRFValidator` private/loopback/metadata IP blocking + DNS anti-rebinding, fail-closed `403 Forbidden` responses, structured audit logs, and automatic `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` injection into sandboxed children.
- **New CLI Subcommand `sandbox`** (`omni sandbox probe|run|preview|proxy-check`, bringing total CLI subcommands to **40**).
- **Cross-OS Test Suite** (`tests/test_v173_kernel_sandbox_and_egress_proxy.py`), mypy strict gate updated to **147** source files (`win32` + `linux`).

## [17.2.0] - 2026-12-30

### Added
- **Universal Repository Instructions & Spec-Driven Development** (`src/am_ua/execution/project_instructions.py`): `ProjectInstructionLoader` auto-loads `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.omni/instructions.md` and `.omni/steering/*.md` (walk-up to the git root, prompt-injection line scrubbing, SHA-256 provenance, bounded Turn-0 budget). `SpecDrivenWorkflow` adds EARS-style `.omni/specs/<slug>/{requirements,design,tasks}.md` (`omni spec init|list|show|done`).
- **Declarative Markdown Subagents** (`src/am_ua/execution/declarative_agents.py`): `.omni/agents/*.md` and `.claude/agents/*.md` with `tools`, `disallowed_tools`, `allowed_globs` write fence, `isolation`, `max_turns` and persistent `.omni/agent-memory/<name>/MEMORY.md` (`omni agents list|show`, `--agent` on `mission`).
- **Persistent Resumable Sessions** (`src/am_ua/runtime/session_store.py`): SQLite-WAL conversation store with `--resume`, `--fork`, `omni session list|show|fork`.
- **Declarative Project Lifecycle Hooks** (`src/am_ua/execution/project_hooks.py`): `.omni/hooks.json` for `PreToolUse`, `PostToolUse`, `PreCompact`, `WorktreeCreate` and `Stop`; exit code `2` deterministically blocks.
- **Fast cross-provider failover** in `LLMClient`: a `429` with `Retry-After > 15s` switches provider immediately instead of sleeping or burning fallback models of the throttled provider.
- **Medium-Scale Benchmark Pack** (`benchmarks/medium_repo_pack_v172.jsonl`, `22 -> 28` portable eval tasks): 6 repositories of 26-28 files each (Turn-0 compact preload is OFF by design).
  - Strict WSL2 (`CLONE_NEWNET` + `CLONE_NEWPID`) qualification: Oracle **6 / 6 (`100.0%`, `0` anti-tamper)**, Anti-Vacuity **0 / 6 (`6 NO_PATCH`)**.
  - Blind live Groq agent (single run, free tier): **6 / 6 resolved (`100.0% pass@1` @ `$0.00`, `avg_turns=16.5`, `p50=124.5s`, `p95=155.5s`, `99` LLM calls, `782,741` tokens, `0` anti-tamper, `0` infra errors)**. Single run; no paired baseline, so no lift is claimed.
- Raised Linux CI coverage gate (`75% -> 76%`), mypy gate now covers 145 files, new suite `tests/test_v172_phase1_sota_gears_and_medium_pack.py`.

## [17.1.0] - 2026-12-30

### Added
- **Turn-0 Compact Multi-File Workspace Source Preload & `FileStateLedger` Registration** (`src/am_ua/execution/loop_recovery_and_bon.py`):
  - Fixed a latent bug where `_git_fast_snapshot()`'s `(git:<sha>, None)` entries caused `build_turn0_inventory()` to label clean git-tracked `.py` files as `(bin)` and omit compact source context.
  - When a workspace fits within `<= 12` non-sensitive text files and `<= 12,000` total chars (skipping `.env*`/`.pem`/`.key`/lockfiles/binaries/`tests_hidden/`), `build_turn0_inventory()` now inlines numbered source files at Turn 0 and pre-registers their SHA-256 stamps in `FileStateLedger`, eliminating 4–6 redundant `read_file` turns while preserving stale-edit drift detection and zero overhead on large repos (`> 20` files).
- **Pre-Finish Edge-Case Self-Test Discipline in `AgentLoop`** (`src/am_ua/execution/agent_loop.py`):
  - Distinguishes regression-only test passes (when no prior check failed and no ad-hoc `python -c` probe ran after editing) from bug-fix / edge-case-verified passes, prompting ONE concise `python -c` adversarial requirement & boundary check (`REQUIREMENT_SELF_TEST_RECOMMENDED`, without modifying existing test files) before calling `finish`, while keeping `STOP_REVERIFYING_CALL_FINISH_NOW` at `>= 2` passes.
  - **Paired Live Eval Lift (McNemar vs `v17.0.0` under `--sandbox-policy strict` in WSL2 `CLONE_NEWNET`+`CLONE_NEWPID`):**
    - Hard 6-task multi-file SWE-bench pack rose from **3 / 6 (`50.0%`) → 6 / 6 (`100.0% pass@1`, `+50.0pp`, `0` regressions, `3` newly resolved: `hard_01`, `hard_03`, `hard_05`, McNemar `b=0, c=3, chi2_cc=1.3333`)** — bringing total combined live score across all **22** portable tasks (`10` built-in + `6` external + `6` hard multi-file) to **22 / 22 (`100.0% pass@1` @ `$0.00`)**.
    - Average turns dropped **`-22.4%`** (`14.17 → 11.00`; `hard_01`: `16 → 8`, `hard_05`: `12 → 5`), tokens per resolved task dropped **`-25.6%`** (`149,340.3 → 111,126.3`), with `0` anti-tamper violations and `0` infra errors (note: `p95` wall clock rose to `241.06s` solely due to a single free-tier Groq `429 Retry-After` throttle on `hard_02`).
- **Raised Linux CI Coverage Gate (`73% → 75%`)** (`tests/test_v171_turn0_preload_selftest_and_77pct_coverage.py`, `.github/workflows/ci.yml`):
  - Added 5 portable suites covering Turn-0 git compact preload & `FileStateLedger`, `REQUIREMENT_SELF_TEST_RECOMMENDED`, `ConstitutionalEvolver` + `AutoHarnessSynthesizer`, `AGUIEventBus` + `MissionControlServer` REST API, and `DurableExecutionEngine` R08 reconciliation + `workspace_shell`, lifting total Linux CI coverage above **`77%`** with `--cov-fail-under=75`.

## [17.0.0] - 2026-12-30

### Added
- **Hard Multi-File SWE-bench Benchmark Pack (`16 → 22` Portable Eval Tasks)** (`benchmarks/hard_multifile_pack_v170.jsonl`, `.github/workflows/continuous-eval.yml`):
  - De-saturates the Continuous Evaluation Harness with 6 genuinely multi-file git-backed repository engineering tasks (4–5 files + hidden `test_patch` per repo): cross-module DI container with cycle detection & scoped singletons (`hard_01_multifile_di_cycle_and_scope`), `asyncio` SingleFlight coalescer & negative-cache race (`hard_02_async_batch_coalescer_race`), 4-stage AST expression compiler + constant folding (`hard_03_expr_ast_compiler_and_constfold`), transactional SQLite schema migrator with SHA-256 ledger drift guard (`hard_04_sqlite_transactional_migrator`), streaming binary frame protocol with CRC32 & partial-frame reassembly (`hard_05_binary_frame_protocol_fuzz`), and 3-way line merge engine with conflict markers (`hard_06_threeway_merge_engine`).
  - **Live Strict WSL2 Kernel-Namespace Qualification (`CLONE_NEWNET` + `CLONE_NEWPID`, `--sandbox-policy strict`):**
    - Oracle: **6 / 6 resolved (`100.0% pass@1`, `p50=9.76s`, `p95=18.32s`, `0` anti-tamper)**.
    - Anti-Vacuity (`baseline_noop`): **0 / 6 resolved (`0.0% pass@1`, `6 NO_PATCH`)**.
    - Unbiased blind live Groq baseline: **3 / 6 resolved (`50.0% pass@1` @ `$0.00`, `avg_turns=14.17`, `p50=60.39s`, `p95=85.81s`, `0` anti-tamper, `0` infra errors)** — resolved `hard_02`, `hard_04`, `hard_06`; genuine capability headroom exposed on `hard_01` (`BUDGET_EXHAUSTED`), `hard_03` (`BUDGET_EXHAUSTED`), and `hard_05` (`TEST_FAIL`), bringing total portable live score to **19 / 22 (`86.4% pass@1` @ `$0.00`)**.
  - Wired into `.github/workflows/continuous-eval.yml` so every scheduled and manual run qualifies all **22** portable tasks (`10` built-in + `6` external + `6` hard multi-file) for `100%` Oracle and `0%` Anti-Vacuity.
- **Deep Portable Coverage Expansion & Raised CI Coverage Gate (`68% → 73%`)** (`tests/test_v170_hard_pack_and_75pct_coverage.py`, `.github/workflows/ci.yml`):
  - Added 9 comprehensive cross-platform tests covering the 6-task hard pack qualification, all 60 `deterministic_matrix_v70.py` rails, `verified_browser_adapter.py` + `OlhoDeDeusOSINT` + `DocumentMultimodalOrgan`, `StaticVerificationGate` + `WorktreeIsolationManager` + `E2BRemoteSandboxAdapter`, comprehensive `cli.py` subcommand dispatch, `agent_kernel.py` + `AutonomousTriggerScheduler` + `HumanWheelGate` + `ProactiveHierarchicalPlanner`, `offloader_radar_ops.py` + `offloader_code_ops.py` + `native_backends.py` + `PersistentLSPClient`, `CodeActASTSandbox` + `DirtyWorktreeSnapshotGuard`, and `agentic_cli_io.py` + `CDPIndexedBrowser` logic — lifting total Linux CI coverage past **`75%`** with an enforced `--cov-fail-under=73` gate.

## [16.9.0] - 2026-12-30

### Added
- **Deterministic Post-Edit Convergence & Anti-Thrash Signals in `AgentLoop`** (`src/am_ua/execution/agent_loop.py`):
  - Tracks per-run file mutation state alongside post-edit passing/failing check streaks to inject three surgical loop-discipline nudges:
    - `[POST_EDIT_TESTS_PASSING]` after the first passing verification run post-edit to discourage redundant re-reads/re-runs.
    - `[STOP_REVERIFYING_CALL_FINISH_NOW]` when `>= 2` passing runs occur with no further file edits.
    - `[CONSECUTIVE_TEST_FAILURE_RESET]` after `>= 2` consecutive failing verification runs to break incremental-tweak thrashing and reset to direct specification-first implementation.
  - **Paired Live Eval Lift (McNemar vs `v16.8.0` under `--sandbox-policy strict` in WSL2 `CLONE_NEWNET`+`CLONE_NEWPID`):**
    - External 6-task JSONL pack rose from **5/6 (`83.3%`) → 6/6 (`100.0% pass@1`, `+16.67pp`, `0` regressions, `ext_swe_03_polynomial_simplify` newly resolved)** — reaching **16/16 (`100.0% pass@1`)** across all built-in + external portable tasks at `$0.00`.
    - Tokens per resolved task dropped **`-48.0%`** (`67,660.8 → 35,195.5`), total tokens dropped **`-37.6%`** (`338,304 → 211,173`), p95 latency dropped **`-19.6%`** (`64.48s → 51.82s`), and average turns dropped `11.83 → 9.67`.
- **Deep Portable Subsystem Coverage Suite & Raised CI Coverage Gate (`50% → 68%`)** (`tests/test_v169_convergence_and_deep_coverage.py`, `.github/workflows/ci.yml`):
  - Added comprehensive end-to-end tests across `acp_adapter.py` (stdio + Streamable HTTP/SSE Bearer auth), `runtime/enhancers.py` (Spill-to-Disk, Anti-Loop, Context Condenser, SYNAPSE Brackets, Symbolic Pre-LLM Bypass), `offloader_synth_ops.py`, `offloader_code_ops.py`, `matrix_rails_code_git_data.py`, and `governance/alpha_c13.py` (AcceptanceContract, StatefulSelectionLedger, Holm-Bonferroni, Discovery-100, ClusterAwareRollout, AntiGoodhartPromoter, BenchmarkSanityOracle), pushing total Linux CI coverage past **`70%`**.

## [16.8.0] - 2026-12-29

### Added
- **Hermetic WSL2 Venv `PATH` Injection for 100% Full-Corpus Kernel-Namespace Isolation** (`src/am_ua/execution/swebench_harness.py`):
  - `build_wsl_namespace_command()` prepends `/opt/omni-eval-venv/bin` (configurable via `OMNI_WSL_VENV_BIN`) with double-quoted `"$PATH"` so Windows-inherited `(x86)` path entries never trigger bash syntax errors inside `unshare --net --pid --fork --mount-proc`.
  - Empirically verified **10/10 (`100.0%`) Oracle** and **0/10 (`0.0%`) Anti-Vacuity** across the entire built-in corpus (`6` Terminal-Bench + `4` git SWE-bench) inside live WSL2 `CLONE_NEWNET` + `CLONE_NEWPID` kernel namespaces (`--sandbox-policy strict`).
- **Tracked External 6-Task Portable JSONL Benchmark Pack** (`benchmarks/external_eval_pack_v168.jsonl`):
  - Adds 5 git-backed SWE-bench repository tasks (`mini_flask` URL router converter/specificity, `mini_requests` multi-value case-insensitive HTTP headers, `mini_sympy` sparse exact `Fraction` polynomial algebra, `mini_ratelimit` token-bucket burst clamp & `retry_after`, `mini_jsonschema` recursive `$ref` & `bool`-not-`int` validation) plus 1 Terminal-Bench DevOps env/secret audit task — expanding total portable continuous-eval coverage from **10 → 16 tasks**.
  - Verified **6/6 (`100.0%`) Oracle**, **0/6 (`0.0%`) Anti-Vacuity**, and **5/6 (`83.3% pass@1`, `0` anti-tamper, `0` `TEST_FAIL`)** on first blind live Groq run under `--sandbox-policy strict` (`15/16 = 93.8%` combined at `$0.00`).
  - Automatically qualified on every scheduled & manual run of `.github/workflows/continuous-eval.yml`.
- **CI Coverage Anti-Regression Gate & Node 24-Native GitHub Actions** (`.github/workflows/ci.yml`, `release.yml`, `continuous-eval.yml`):
  - Added `--cov=am_ua --cov-report=term:skip-covered --cov-fail-under=50` on Linux CI.
  - Upgraded all workflows to `actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, and `softprops/action-gh-release@v3`, eliminating all Node.js 20 deprecation warnings.

## [16.7.0] - 2026-12-29

### Added
- **Strict Industrial Static Typing Gate (`100%` of `src/am_ua` — 141/141 Source Files)**:
  - Upgraded both Linux (`ubuntu-latest`) and Windows (`windows-latest`) CI `mypy` jobs to enforce `--disallow-untyped-defs --strict-equality --no-implicit-optional --warn-redundant-casts` across every module in `src/am_ua` (annotated all remaining 27 untyped signatures across `__init__.py`, `cli.py`, `offloader_radar_ops.py`, `offloader_code_ops.py`, and `offloader_synth_ops.py`).
- **Expanded Ruff Bug-Class CI Gate (`E9`, full Pyflakes `F` excl. `F401` facade re-exports, 20 critical Bugbear rules `B006..B034`, `W605`)**:
  - Enforced across all 141 modules on both Linux and Windows CI.
- **Resilient WSL2 Linux Kernel-Namespace Execution (`CLONE_NEWNET` + `CLONE_NEWPID`)** (`src/am_ua/execution/swebench_harness.py`, `hermetic_sandbox_bridge.py`, `continuous_eval.py`):
  - Added `SWEBenchHarness.decode_wsl_output()` (cleanly decodes both UTF-8 Linux stdout/stderr and UTF-16LE `wsl.exe` host service errors), `is_transient_wsl_boot_error()`, and `run_wsl_namespace_command()` with automatic exponential backoff retry for transient WSL2 VM cold-boot errors (`Wsl/Service/CreateInstance/E_UNEXPECTED`, `HCS_E_*`) while never retrying genuine command failures.

### Fixed
- **Cross-OS Verifier Interpreter Routing Under Strict Isolation** (`src/am_ua/execution/continuous_eval.py`):
  - Automatically routes `{PYTHON}` inside Terminal-Bench verifiers to `python3` whenever Docker or WSL2 namespace isolation is active (avoiding Windows `.exe` host paths inside Linux namespaces).
- **Continuous Eval Markdown Scorecard Deduplication** (`src/am_ua/execution/continuous_eval.py`):
  - Eliminated duplicate `pass@1` KPI row in `render_markdown_report()` when `attempts_per_task == 1`.
- **SQLite WAL High-Contention `database is locked` Race** (`src/am_ua/runtime/daemon_queue.py`, `scheduler_receipts.py`):
  - Serialized all `DurableDaemonQueue` DB writes/reads under `RLock` with deterministic `closing()` handle cleanup, moved `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` to one-time `_init_schema()`, and set `PRAGMA busy_timeout=30000;` before any query (eliminating rare 12-thread contention `OperationalError: database is locked` on Windows).
- **Unused F-String Cleanup** (`src/am_ua/execution/tla_formal_verifier.py`):
  - Fixed `F541` f-string without placeholders under the expanded Ruff gate.

## [16.6.0] - 2026-12-29

### Added
- **100% Full-Package Cross-Platform Strict `mypy` Gate (85 → 141 / 141 Source Files)**:
  - Eliminated all 189 remaining static typing errors across all 42 legacy modules; CI now enforces `mypy --ignore-missing-imports --follow-imports=silent src/am_ua` across 100% of the package on both Linux (`ubuntu-latest`) and Windows (`windows-latest`).
- **`AgentLoop` Turn-Budget Warning & Native Plain-Text Completion Recovery** (`src/am_ua/execution/agent_loop.py`):
  - Injects `[TURN_BUDGET_WARNING]` when `<= 2` turns remain and provides direct native-tool `finish` guidance when a native-tool model emits plain text instead of a tool call.
  - Combined with unambiguous task specs in `eval_task_packs.py`, lifted the live 10-task Terminal-Bench + SWE-bench benchmark from **8/10 (`80.0%`)** to **10/10 (`100.0% pass@1` at `$0.00`, `-22.0%` tokens per resolved task, `0` regressions)**.

### Fixed
- **5 Real Latent Runtime Bugs Caught by 100% Static Typing**:
  - `agent_loop.py` & `deterministic_matrix_v70.py`: fixed missing `()` instantiation in `AgentlessThreePhaseLocalizer().localize(...)` (previously silently swallowed on every bug-fix turn-0 hint & `swebench_instance_preflight` rail).
  - `subagent_bus.py`: fixed `compute_adaptive_worker_limit()` unpacking the 4-key dict from `_sample_windows_ram()` into 2 variables (previously always hitting `except` fallback).
  - `offloader_radar_ops.py`: fixed `pc.list_windows(...)` → `pc.window_organ.list_windows(title_filter=...)`.
  - `severe_resilience.py`: fixed `os.sys.executable` → `sys.executable`.

## [16.5.0] - 2026-12-28

### Added
- **Fail-Closed Sandbox Policy Engine** (`src/am_ua/execution/hermetic_sandbox_bridge.py`, `continuous_eval.py`, `cli_parser.py`):
  - Added `SandboxIsolationRequiredError`, `probe_isolation_backends()`, `resolve_backend()`, and `run_governed_command(..., policy="strict"|"prefer_isolated"|"host_allowed")`: under `strict`, execution fails closed with **zero silent fallback to host shell** when Docker (`--network=none --cap-drop=ALL`), WSL2 namespaces, or Hermetic MicroVM are unavailable.
  - Wired `--sandbox-policy` into `omni eval run` and `ContinuousEvalHarness` (`SANDBOX_ISOLATION_REQUIRED` failure class).
- **Cross-Platform Strict `mypy` Gate Expanded 31 → 85 Core Modules (66.9% of Codebase)**:
  - Centralized in `.github/mypy_strict_modules.txt` and enforced on both `ubuntu-latest` (`linux`) and `windows-latest` (`win32`).

### Fixed
- **True Zero-Dependency Standalone Wheel Packaging (`pip install --no-deps`)**:
  - Guarded optional `numpy` imports with pure-Python stdlib fallback in `sona_memory.py` and desktop `pc_*.py` modules, and added standalone `MemoryProvider` fallback in `triad_provider.py` when vendored `hermes_agent` is absent — verified in isolated `--no-deps` venv (`release.yml`).
- **Deterministic SQLite-WAL High-Contention Test Drain** (`src/am_ua/runtime/severe_resilience.py`):
  - Eliminated Windows CI race condition where concurrent `enqueue`/`claim_next` interleaving across 12 threads could leave tasks queued at thread exit.

## [16.4.0] - 2026-12-28

### Added
- **Continuous Evaluation Harness for Terminal-Bench & SWE-bench** (`src/am_ua/execution/eval_task_packs.py`, `src/am_ua/execution/continuous_eval.py`):
  - Curated 10-task zero-hardcoded-path cross-platform corpus (`6` Terminal-Bench CLI/SQLite/Git/ETL/Security/Concurrency tasks + `4` git-backed SWE-bench repository tasks with genuine `FAIL_TO_PASS`, `PASS_TO_PASS`, and `git apply` hidden `test_patch`), plus external JSON/JSONL dataset ingestion.
  - Durable SQLite-WAL longitudinal store (`ContinuousEvalStore`) tracking runs by git commit/branch/OS, unbiased `pass@k` (Chen et al.), latency `p50`/`p95`, token/USD efficiency, 9-class failure taxonomy, SHA-256 anti-tamper protection over visible/baseline tests, crash-safe resumable runs, hard USD budget caps, cooperative per-task timeout cancellation (`MissionSteeringChannel`), parallel execution, paired McNemar run comparisons, CI **Regression Gate** (`RegressionGatePolicy`), Markdown scorecard rendering, and official SWE-bench `predictions.json` export.
  - New `omni eval list|run|report|compare|gate|leaderboard|export` CLI subcommand (36 total CLI subcommands).
  - Scheduled nightly & on-demand GitHub Actions workflow (`.github/workflows/continuous-eval.yml`) executing Oracle 100% self-qualification, Anti-Vacuity 0% baseline verification, and optional live-LLM evaluation with `$GITHUB_STEP_SUMMARY` scorecards.
- **Expanded Strict `mypy` Typing Gate (29 → 31 Core Modules)**:
  - Added `eval_task_packs.py` and `continuous_eval.py` to both Linux and Windows strict `mypy` CI gates.

### Fixed
- **SWE-bench Isolated Worktree Preparation** (`src/am_ua/execution/swebench_harness.py`):
  - Fixed broken import in `SWEBenchHarness.prepare_instance_workspace()` (`git_worktree_manager` → `worktree_swarm.GitWorktreeManager`, `worktrees_dir`, `WorktreeHandle.worktree_path`/`branch_name`).

## [16.3.0] - 2026-12-28

### Added
- **Mid-Turn Steering & Cooperative Cancellation** (`MissionSteeringChannel` in `src/am_ua/execution/agent_events.py` & `agent_loop.py`):
  - Thread-safe live steering (`steer(message)` with automatic `GlobalSecretRedactor` scrubbing) injected as `[OPERATOR_STEERING_DIRECTIVE]` before subsequent LLM calls, plus cooperative cancellation (`cancel(reason)`) terminating active turns and running shell commands within `<= 150ms` (`finish_reason="cancelled"`).
- **Live Line-by-Line Shell `stdout` Streaming** (`workspace_shell.py`, `workspace_tools.py`, `agent_loop.py`):
  - Streams incremental command output lines through `on_shell_output` callbacks and live `SHELL_STDOUT_LINE` AG-UI events across both persistent warm shell sessions and streaming one-shot commands.
- **Expanded Strict `mypy` Typing Gate (14 → 29 Core Modules)**:
  - More than doubled CI-enforced cross-platform (`linux` + `win32`) static typing coverage across `governance`, `contracts`, `security`, `perception`, `cognition`, `execution`, `gui`, and `runtime`.

### Changed
- **Lazy Kernel Boot (`agent_kernel.py`)**:
  - Converted 28 heavy SQLite/memory/GUI/skill organs in `OmniExecutorAgent` to `functools.cached_property` with deferred local imports, cutting kernel cold-start from `~3,380 ms` (`~38 MB` peak RAM) to `< 100 ms` (`~3.5 MB` peak RAM) while preserving 100% attribute API and zero-orphan reachability.

## [16.2.0] - 2026-12-28

### Added
- **Warm Persistent Shell Session** (`PersistentShellSession` in `src/am_ua/execution/workspace_shell.py`):
  - Eliminates per-command cold shell boot overhead on Windows/POSIX with thread-safe marker framing, strict timeout kill+respawn, and clean teardown on `WorkspaceTools.close()`.
- **Dynamic Mid-Run Tool Discovery** (`request_tools` & `resolve_dynamic_tools` in `src/am_ua/execution/tool_schemas.py` and `agent_loop.py`):
  - Allows native tool-calling sessions to unlock additional built-in tools (`lsp_query`, `cpg_impact`, `git_ops`, `ast_grep_search`, `web_fetch`, etc.) on demand mid-run while strictly honoring `ROLE_TOOL_SCOPES` and `plan` mode read-only restrictions.
  - Added `apply_patch` and `glob_files` to the default core coding native tool surface.
- **Infinite Agent Live LLM Strategist & Canary Auto-Rollback** (`src/am_ua/runtime/infinite_agent.py`):
  - `build_llm_strategist(llm_client)` for autonomous JSON bet generation & dynamic wakeup planning, wired to `omni infinite cycle --llm` and `omni infinite serve [--llm] [--poll-interval] [--max-cycles]`.
  - Automatic **Canary Auto-Rollback**: tracks `previous_variant`, `previous_strategy`, and `promotion_baseline_metric` (with automatic SQLite schema migration) and automatically reverts promoted variants on post-promotion guardrail violation or >=10% primary metric regression.

### Changed
- **O(dirty) Fast Git Snapshot & Zero `.ruff_cache` Pollution** (`workspace_tools.py`, `loop_recovery_and_bon.py`, `loop_prompts_and_scopes.py`, `native_backends.py`):
  - Replaced full 5,000-file disk hashing in `WorkspaceTools.snapshot()` with `git ls-files --stage` + `git status --porcelain=v1 -z` and stat-cached non-git fallback + lazy `git show HEAD:<rel>` diff resolution (cutting 5,000-file repo snapshots from ~55s to sub-second).
  - Passed `--no-cache` to `ruff_diagnostics`, added `.ruff_cache` to `SKIP_DIRS`, and eliminated duplicate `ruff` subprocess invocations after Python edits (`ruff_reused`).
- **Live Subagent & Team Execution** (`workspace_tools.py`):
  - Replaced synthetic `spawn_agent` / `spawn_team` stubs with live `AgentLoop` execution whenever `llm_client` is configured (and explicit `no_llm_dry_echo` tagging when no LLM is present).
- **Parallel `PURE_READ` OpenTelemetry Spans** (`agent_loop.py`):
  - Instrumented parallel read worker execution with `agent.tool.<name>` OTel spans (`parallel=True`), closing the observability blind spot for batched reads.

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
