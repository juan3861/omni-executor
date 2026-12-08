"""Tests for OmniExecutor v15.2 Agentic CLI, Preflight Gate Playbooks & Resumable Batch Gears."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict
import uuid

import pytest

from am_ua import PROJECT_ROOT
from am_ua import cli as am_cli
from am_ua.execution.parametric_playbooks import ParametricPlaybookEngine, PlaybookStep
from am_ua.governance.seal_guard import ConstitutionSealGuard
from am_ua.perception.polyglot_repomap import InterRepoTopologyGate
from am_ua.runtime import (
    AdaptiveTaskPoller,
    BatchManifestRunner,
    CLIExitCode,
    ChainStepRegistry,
    ChainValidationError,
    HistoryRefError,
    InputDetectError,
    TaskHistoryLedger,
    build_unified_plan_card,
    classify_cli_inputs,
    detect_caller_agent,
    emit_cli_result,
    exit_code_for_error,
    find_omni_context,
    generate_shell_completion,
    is_retryable_error,
    load_omni_context,
    print_terminal_inline_image,
    probe_endpoints_concurrently,
    read_piped_stdin,
    resolve_proxy_env,
    supports_inline_images,
    update_omni_context,
)
from am_ua.security.agent_shield import AgentShieldAuditor

ROOT = Path(PROJECT_ROOT).resolve()


@pytest.fixture()
def sandbox_dir():
    guard = ConstitutionSealGuard()
    base = guard.root / "sandbox" / f"v152_{uuid.uuid4().hex[:12]}"
    base.mkdir(parents=True, exist_ok=True)
    try:
        yield base, guard
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_semantic_exit_codes_caller_attribution_and_stdin_short_circuit():
    assert exit_code_for_error(http_status=401) == CLIExitCode.AUTH
    assert exit_code_for_error(http_status=402) == CLIExitCode.BUDGET
    assert exit_code_for_error(api_code=2010) == CLIExitCode.BUDGET
    assert exit_code_for_error(http_status=429) == CLIExitCode.RATE_LIMIT
    assert exit_code_for_error(http_status=503) == CLIExitCode.NETWORK
    assert exit_code_for_error(exc=PermissionError("blocked")) == CLIExitCode.POLICY
    assert is_retryable_error(http_status=429) is True
    assert is_retryable_error(http_status=503) is True
    assert is_retryable_error(http_status=401) is False

    assert detect_caller_agent({"ANTIGRAVITY_AGENT": "1"}) == "antigravity"
    assert detect_caller_agent({"CODEX_THREAD_ID": "t-1"}) == "codex"
    assert detect_caller_agent({"HERMES_AGENT": "1"}) == "hermes"
    assert detect_caller_agent({"OMNI_CLIENT_APP": "CustomHarness"}) == "customharness"
    assert detect_caller_agent({}) == "standalone"

    out_buf = io.StringIO()
    emit_cli_result({"ok": True, "count": 2}, compact_ndjson=True, stream=out_buf)
    raw_line = out_buf.getvalue().strip()
    assert "\n" not in raw_line
    assert json.loads(raw_line) == {"ok": True, "count": 2}

    bad_pipe = io.StringIO('{"ok":false,"error":"insufficient_credits","exit_code":4}\n')
    piped_err = read_piped_stdin(bad_pipe)
    assert piped_err is not None
    assert piped_err["kind"] == "piped_error"
    assert piped_err["exit_code"] == CLIExitCode.BUDGET

    good_pipe = io.StringIO('progress banner\n{"ok":true,"task_id":"pb_abc123","variables":{"x":1}}\n')
    piped_ok = read_piped_stdin(good_pipe)
    assert piped_ok is not None
    assert piped_ok["kind"] == "piped_json"
    assert piped_ok["task_id"] == "pb_abc123"


def test_walkup_context_history_refs_and_polymorphic_input_detect(sandbox_dir):
    ws, _ = sandbox_dir
    nested = ws / "packages" / "sub" / "deep"
    nested.mkdir(parents=True)

    ctx_file = update_omni_context({"default_provider": "groq", "verify_cmd": "pytest -q"}, target_dir=ws)
    assert ctx_file.is_file()
    assert find_omni_context(nested) == ctx_file
    loaded = load_omni_context(nested)
    assert loaded["default_provider"] == "groq"

    ledger = TaskHistoryLedger(ws / ".omni" / "history.jsonl")
    ledger.append({"task_id": "t_1", "slug": "alpha", "status": "started", "variables": {"v": 1}})
    ledger.update_status("t_1", "success", output_dir=str(ws / "out1"))
    ledger.append({"task_id": "t_2", "slug": "beta", "status": "failed", "variables": {"v": 2}})
    ledger.append({"task_id": "t_3", "slug": "dup", "status": "success"})
    ledger.append({"task_id": "t_4", "slug": "dup", "status": "success"})

    assert ledger.resolve_reference("@last:any")["task_id"] == "t_4"
    assert ledger.resolve_reference("@2")["task_id"] == "t_3"
    assert ledger.resolve_reference("@alpha")["output_dir"] == str(ws / "out1")
    with pytest.raises(HistoryRefError) as exc_info:
        ledger.resolve_reference("@dup")
    assert exc_info.value.code == "AMBIGUOUS_REF"

    # Non-failed @last skips trailing failed entry when t_5 fails
    ledger.append({"task_id": "t_5", "slug": "fail-latest", "status": "failed"})
    assert ledger.resolve_reference("@last")["task_id"] == "t_4"
    assert ledger.resolve_reference("@last:any")["task_id"] == "t_5"

    # Polymorphic input classification
    img1 = ws / "front.png"
    img2 = ws / "back.png"
    py1 = ws / "mod.py"
    img1.write_bytes(b"png")
    img2.write_bytes(b"png")
    py1.write_text("x = 1\n", encoding="utf-8")

    assert classify_cli_inputs([str(img1), str(img2)])["kind"] == "multiview"
    assert classify_cli_inputs([str(py1)])["kind"] == "code-file"
    assert classify_cli_inputs(["fix", "auth", "bug"])["kind"] == "text"
    assert classify_cli_inputs(["@last"])["kind"] == "history-ref"
    with pytest.raises(InputDetectError):
        classify_cli_inputs(["src/missing_file.py"])
    with pytest.raises(InputDetectError):
        classify_cli_inputs([str(py1), str(img1)])


def test_playbook_preflight_gate_and_adaptive_injection():
    engine = ParametricPlaybookEngine(load_builtin=False)
    calls: list[str] = []

    class _MockTools:
        def step_one(self, args: Dict[str, Any]) -> Dict[str, Any]:
            calls.append(f"one:{args.get('target')}")
            return {"ok": True, "rig_type": "quadruped", "halt_chain": bool(args.get("stop_now"))}

        def step_two(self, args: Dict[str, Any]) -> Dict[str, Any]:
            calls.append(f"two:{args.get('selected_rig')}")
            return {"ok": True, "rig_used": args.get("selected_rig")}

    # 1. Broken downstream binding fails BEFORE step_one executes!
    engine.register(
        "broken_tail",
        domain="code",
        description="Step 2 references missing var",
        required_vars=("target",),
        steps=[
            PlaybookStep("s1", "step_one", {"target": "{{target}}"}),
            PlaybookStep("s2", "step_two", {"selected_rig": "{{nonexistent_var}}"}),
        ],
    )
    bad_res = engine.execute("broken_tail", {"target": "a.py"}, _MockTools())
    assert bad_res["ok"] is False
    assert calls == []  # Pre-flight halted before Step 1 ran!
    assert bad_res["preflight"]["valid"] is False

    # 2. Gate injects variable into downstream step & halts early cleanly when requested
    engine.register(
        "gated_adaptive",
        domain="code",
        description="Gate detects metadata and conditionally halts",
        required_vars=("target", "stop_now"),
        steps=[
            PlaybookStep(
                "check_gate",
                "step_one",
                {"target": "{{target}}", "stop_now": "{{stop_now}}"},
                save_as="gate",
                is_gate=True,
                gate_halt_when={"halt_chain": True},
                inject_vars={"rig_type": "detected_rig"},
            ),
            PlaybookStep("apply_downstream", "step_two", {"selected_rig": "{{detected_rig}}"}),
        ],
    )
    pre = engine.preflight_playbook("gated_adaptive", {"target": "mesh.glb", "stop_now": False})
    assert pre["valid"] is True
    assert "[GATE]" in pre["plan_card"][0]

    calls.clear()
    res_halt = engine.execute("gated_adaptive", {"target": "mesh.glb", "stop_now": True}, _MockTools())
    assert res_halt["ok"] is True
    assert res_halt["halted_early"] is True
    assert calls == ["one:mesh.glb"]  # Downstream step skipped cleanly!

    calls.clear()
    res_full = engine.execute("gated_adaptive", {"target": "mesh.glb", "stop_now": False}, _MockTools())
    assert res_full["ok"] is True
    assert res_full.get("halted_early") is None
    assert res_full["injected_vars"] == {"detected_rig": "quadruped"}
    assert calls == ["one:mesh.glb", "two:quadruped"]


def test_resumable_batch_manifest_runner_with_mutative_guard_and_budget_halt(sandbox_dir):
    ws, _ = sandbox_dir
    manifest = ws / "jobs.yaml"
    manifest.write_text(
        """
concurrency: 2
defaults:
  playbook: code_patch_and_verify
jobs:
  - name: j1
    variables: { file: a.py }
  - name: j2
    variables: { file: b.py }
  - name: j3
    variables: { file: c.py }
""".strip()
        + "\n",
        encoding="utf-8",
    )

    runner = BatchManifestRunner(manifest)
    plan = runner.dry_run()
    assert plan["valid"] is True
    assert plan["total_jobs"] == 3

    seen_attempts: list[str] = []

    def _exec_first_pass(key: str, spec: Dict[str, Any], on_task: Any) -> Dict[str, Any]:
        seen_attempts.append(key)
        on_task({"task_id": f"paid_{key}", "status": "running"})
        if key == "j1":
            return {"ok": True, "task_id": "paid_j1", "output_dir": str(ws)}
        if key == "j2":
            # Task left in 'running' state -> must NOT auto-retry (needs_attention)
            return {"ok": False, "error": "network drop after submit", "exit_code": int(CLIExitCode.NETWORK)}
        return {"ok": False, "error": "retryable local error", "exit_code": int(CLIExitCode.TASK_FAILED)}

    # j2 created a 'running' task so retries=2 must NOT resubmit j2
    def _exec_guard(key: str, spec: Dict[str, Any], on_task: Any) -> Dict[str, Any]:
        if key == "j3":
            seen_attempts.append("j3")
            return {"ok": False, "error": "pre-submit recoverable error", "exit_code": int(CLIExitCode.TASK_FAILED)}
        return _exec_first_pass(key, spec, on_task)

    s1 = runner.run(_exec_guard, concurrency=2, retries=2)
    assert s1["ok"] is False
    assert s1["success"] == 1
    assert s1["needs_attention"] == 1
    assert s1["failed"] == 1
    assert seen_attempts.count("j2") == 1  # Protected against duplicate mutative/paid retry!
    assert seen_attempts.count("j3") == 3  # Safe pre-submit retries succeeded (1 + 2 retries)
    assert "Resume/inspect" in s1["jobs"]["j2"]["suggestion"]

    # Budget exhaustion stops queue cleanly with exit code 4
    budget_manifest = ws / "budget.json"
    budget_manifest.write_text(
        json.dumps({"concurrency": 1, "jobs": [{"name": "b1", "rail": "r1"}, {"name": "b2", "rail": "r2"}]}),
        encoding="utf-8",
    )
    b_runner = BatchManifestRunner(budget_manifest)
    ran_budget: list[str] = []

    def _exec_budget(key: str, _spec: Dict[str, Any], _on_task: Any) -> Dict[str, Any]:
        ran_budget.append(key)
        return {"ok": False, "error": "insufficient credits", "exit_code": int(CLIExitCode.BUDGET)}

    sb = b_runner.run(_exec_budget, concurrency=1, retries=2)
    assert sb["exit_code"] == CLIExitCode.BUDGET
    assert sb["stopped"] == "insufficient_budget"
    assert ran_budget == ["b1"]


def test_cli_docs_doctor_det_dryrun_and_pipe_propagation(sandbox_dir, capsys):
    ws, _ = sandbox_dir

    assert am_cli.main(["docs", "--topic", "exit-codes", "--llm"]) == 0
    docs_out = capsys.readouterr().out
    assert "CLIExitCode" not in docs_out and "BUDGET" in docs_out

    rc_doc = am_cli.main(["doctor", "--llm", "--workspace", str(ws)])
    doc_payload = json.loads(capsys.readouterr().out)
    assert doc_payload["topology_v2_ok"] is True and doc_payload["seal_valid"] is True
    assert rc_doc == (0 if (doc_payload["homeostasis_healthy"] and doc_payload["topology_v2_ok"]) else 1)
    assert "caller_agent" in doc_payload and "exit_codes" in doc_payload

    assert am_cli.main(["det", "run-playbook", "code_patch_and_verify", "--dry-run", "--workspace", str(ws), "--vars", '{"path":"a.py","old":"1","new":"2","verify_cmd":"pytest"}']) == 0
    preflight = json.loads(capsys.readouterr().out)
    assert preflight["valid"] is True and len(preflight["plan_card"]) == 3
    assert "unified_card" in preflight and "rendered_text" in preflight["unified_card"]

    assert am_cli.main(["det", "parse-chain", "preflight,lint:src,patch:a.py,test:pytest -q,package:zip"]) == 0
    chain_out = json.loads(capsys.readouterr().out)
    assert chain_out["valid"] is True and chain_out["final_artifact"] == "bundle_archive"

    for sh in ("bash", "zsh", "fish", "pwsh"):
        assert am_cli.main(["completion", sh]) == 0
        comp_txt = capsys.readouterr().out
        assert "omni" in comp_txt and "batch" in comp_txt

    # Real subprocess UNIX-pipe short-circuit test (verifies stdin pipe contract)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "am_ua.cli", "det", "run-playbook", "code_patch_and_verify", "--workspace", str(ws)],
        input='{"ok":false,"error":"upstream_budget_stop","exit_code":4}\n',
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == int(CLIExitCode.BUDGET)
    piped_res = json.loads(proc.stdout.strip())
    assert piped_res["propagated_from_pipe"] is True
    assert piped_res["error"] == "upstream_budget_stop"

    # Architecture invariants remain clean
    topo = InterRepoTopologyGate().audit_package_imports(ROOT / "src" / "am_ua")
    assert topo["ok"] is True, topo.get("violations")
    shield = AgentShieldAuditor().scan_directory(ROOT)
    assert shield.passed is True and shield.grade == "A"


def test_wave2_adaptive_watch_concurrent_prober_typed_chain_and_terminal_image(sandbox_dir):
    ws, _ = sandbox_dir

    # 1. ETA-guided adaptive polling + bounded deadline race
    fake_clock = [0.0]
    sleeps: list[float] = []
    states = iter([
        {"status": "running", "running_left_time": 10},
        {"status": "running"},
        {"status": "success", "output": {"artifact": "ok.glb"}},
    ])

    def _sleep(sec: float) -> None:
        sleeps.append(sec)
        fake_clock[0] += sec

    poller = AdaptiveTaskPoller(min_interval_s=2.0, max_backoff_s=30.0, sleep_fn=_sleep, monotonic_fn=lambda: fake_clock[0])
    res = poller.poll_up_to(lambda: next(states), timeout_s=60.0)
    assert res.status == "success" and res.timed_out is False and res.polls == 3
    assert sleeps[0] == 5.0  # running_left_time(10) * 0.5
    assert sleeps[1] == 2.0  # reset backoff after ETA

    # Timeout cap returns latest snapshot without crashing
    res_to = poller.poll_up_to(lambda: {"status": "queued"}, timeout_s=3.0)
    assert res_to.timed_out is True and res_to.status == "queued"

    # 2. Concurrent region/endpoint prober separates AUTH rejection from unreachable
    probe_out = probe_endpoints_concurrently(
        {"cn": "https://cn.example", "ov": "https://ov.example"},
        lambda reg, _url: {"ok": False, "exit_code": int(CLIExitCode.NETWORK)}
        if reg == "cn"
        else {"ok": True, "balance": 100},
    )
    assert probe_out["ok"] is True and probe_out["selected_region"] == "ov"

    fail_out = probe_endpoints_concurrently(
        {"cn": "https://cn.example", "ov": "https://ov.example"},
        lambda reg, _url: {"ok": False, "exit_code": int(CLIExitCode.AUTH if reg == "ov" else CLIExitCode.NETWORK)},
    )
    assert fail_out["ok"] is False
    assert fail_out["failures"]["ov"] == "rejected"
    assert fail_out["failures"]["cn"] == "unreachable"

    # Proxy NO_PROXY check
    p_bypass = resolve_proxy_env("https://localhost:8765/api", env={"HTTPS_PROXY": "http://proxy:8080", "NO_PROXY": "localhost,127.0.0.1"})
    assert p_bypass["bypassed_by_no_proxy"] is True and p_bypass["selected_proxy"] is None
    p_active = resolve_proxy_env("https://api.example.com", env={"HTTPS_PROXY": "http://proxy:8080", "NO_PROXY": "localhost"})
    assert p_active["selected_proxy"] == "http://proxy:8080"

    # 3. Typed chain DSL rejects incompatible transitions & disabled experimental steps locally
    reg = ChainStepRegistry(env={})
    with pytest.raises(ChainValidationError):
        reg.parse_expression("preflight,canary")  # Requires OMNI_EXPERIMENTAL_CANARY=1
    reg_exp = ChainStepRegistry(env={"OMNI_EXPERIMENTAL_CANARY": "1"})
    parsed = reg_exp.parse_expression("preflight,lint:src,canary:https://x.local")
    assert reg_exp.validate_chain(parsed)["valid"] is True
    with pytest.raises(ChainValidationError):
        reg.validate_chain(reg.parse_expression("test:pytest,patch:a.py"))  # verification_receipt -> patch mismatch

    # 4. Unified Plan Card & OSC 1337 inline image + shell completion
    card = build_unified_plan_card(
        input_summary="@last",
        resolved_task_id="pb_123",
        resolved_source_type="playbook",
        steps=[{"step_id": "rig_check", "tool": "check", "is_gate": True, "deferred_dynamic": True}],
        deliverables=["verification_receipt"],
        estimated_tokens_saved=8000,
    )
    assert "@last -> pb_123" in card["input_summary"] and "[GATE:" in card["rendered_text"]

    img_file = ws / "preview.png"
    img_file.write_bytes(b"\x89PNG\r\n\x1a\n")
    img_buf = io.StringIO()
    assert supports_inline_images(stdout=type("_TTY", (), {"isatty": lambda s: True})(), env={"TERM_PROGRAM": "WezTerm"}) is True
    assert print_terminal_inline_image(img_file, stream=img_buf, force=True) is True
    assert "\x1b]1337;File=" in img_buf.getvalue()
    assert "complete -F _omni_completions" in generate_shell_completion("bash", ["doctor", "batch"])

