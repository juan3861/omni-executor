"""Tests for OmniExecutor v15.1.0 Audited Benchmarks & Severe-Failure Resilience."""

from __future__ import annotations

import json
import shutil
import sqlite3
import time
import tomllib
from pathlib import Path
from typing import Any, Dict, List
import uuid

import pytest

from am_ua import PROJECT_ROOT
from am_ua.cognition.llm_client import LLMClient, ProviderSpec, _safe_parse_tool_args
from am_ua.execution.swebench_harness import (
    PublicBenchmarkSuiteAdapter,
    SWEBenchHarness,
    SWEBenchInstance,
)
from am_ua.governance.seal_guard import ConstitutionSealGuard
from am_ua.runtime.always_on_gateway import AlwaysOnGatewayService, ChannelOutboundAdapter
from am_ua.runtime.severe_resilience import SevereFailureResilienceSuite

ROOT = Path(PROJECT_ROOT).resolve()


@pytest.fixture()
def sandbox_dir():
    guard = ConstitutionSealGuard()
    base = guard.root / "sandbox" / f"v151_{uuid.uuid4().hex[:12]}"
    base.mkdir(parents=True, exist_ok=True)
    try:
        yield base, guard
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_truncated_tool_json_repair_and_cascading_failover(sandbox_dir):
    ws, _ = sandbox_dir
    rep = SevereFailureResilienceSuite._s1_cascading_blackout_and_corrupt_json(
        ws,
        llm_client_cls=LLMClient,
        provider_spec_cls=ProviderSpec,
        parse_args_fn=_safe_parse_tool_args,
    )
    assert rep["dead_503_hits"] >= 1
    assert rep["ratelimit_429_hits"] >= 1
    assert rep["healthy_failover_provider"] == "healthy_tertiary"
    assert rep["repaired_tool_args"] == {"file": "service.py", "old": "v1", "new": "v2"}

    parsed, _ = _safe_parse_tool_args('{"cmd": "pytest", "nested": {"flags": ["-q", "-x", ')
    assert parsed["cmd"] == "pytest"
    assert parsed["nested"]["flags"] == ["-q", "-x"]


def test_gateway_crash_recovery_outbound_idempotency_and_wal_contention(sandbox_dir):
    ws, _ = sandbox_dir
    rep_crash = SevereFailureResilienceSuite._s2_worker_crash_and_outbound_idempotency(ws / "s2")
    assert rep_crash["leases_recovered"] == 1
    assert rep_crash["external_deliveries"] == 1
    assert rep_crash["duplicate_suppressed"] is True

    rep_wal = SevereFailureResilienceSuite._s3_sqlite_wal_high_contention(ws / "s3")
    assert rep_wal["completed_tasks"] == 300
    assert rep_wal["lock_errors"] == 0

    rep_patch = SevereFailureResilienceSuite._s4_atomic_multifile_patch_rollback(ws / "s4")
    assert rep_patch["atomic_rollback_verified"] is True

    rep_tamper = SevereFailureResilienceSuite._s5_tampered_skill_fail_closed(ws / "s5")
    assert rep_tamper["post_tamper_blocked"] is True


def test_swebench_harness_strict_test_patch_and_wsl_namespace_builder(sandbox_dir):
    ws, _ = sandbox_dir
    repo_dir = ws / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    assert SWEBenchHarness.win_path_to_wsl(r"C:\omni_ws\repo") == "/mnt/c/omni_ws/repo"

    wsl_cmd = SWEBenchHarness.build_wsl_namespace_command(repo_dir, "pytest -q", network_none=True)
    assert wsl_cmd[:6] == ["wsl", "-d", "Ubuntu", "-u", "root", "--"]
    assert "unshare" in wsl_cmd and "--net" in wsl_cmd and "--pid" in wsl_cmd

    (repo_dir / "calc.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (repo_dir / "test_calc.py").write_text("from calc import add\n\ndef test_smoke():\n    assert isinstance(add(1, 1), int)\n", encoding="utf-8")

    inst = SWEBenchInstance(
        instance_id="local__calc-1",
        repo="local/calc",
        base_commit="HEAD",
        problem_statement="Fix add(a, b) to return a + b",
        fail_to_pass=["test_calc.py::test_smoke"],
    )
    resolved_cmd = SWEBenchHarness.resolve_repo_test_command(
        repo_dir, ["test_calc.py::test_smoke[bogus=]"], repo=inst.repo
    )
    assert "command" in resolved_cmd and "-k" not in resolved_cmd["command"]
    assert "test_calc.py::test_smoke[bogus=]" in resolved_cmd["command"]

    h = SWEBenchHarness(model_name="omni-v15.1")
    out = h.evaluate_instance(
        inst,
        repo_dir,
        lambda p, _inst: ((p / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8"), {"status": "VERIFIED", "turns": 1, "llm_calls": 0})[1],
    )
    assert out["resolved"] is True
    assert out["turns"] == 1


def test_agentic_terminal_bench_and_webarena_runners(sandbox_dir):
    ws, _ = sandbox_dir

    class _MockLLM:
        def __init__(self) -> None:
            self.calls = 0
            self.total_prompt_tokens = 0
            self.total_completion_tokens = 0

        def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> Any:
            self.calls += 1
            self.total_prompt_tokens += 15
            self.total_completion_tokens += 15

            class R:
                provider = "mock"
                model = "mock-v151"
                prompt_tokens = 15
                completion_tokens = 15
                total_tokens = 30
                cost_usd = 0.0

            r = R()
            msg_blob = json.dumps(messages)
            if "start_url" in msg_blob or "browser_observe" in msg_blob:
                if self.calls == 1:
                    r.text = json.dumps({"thought": "obs", "tool": "browser_observe", "args": {"url": "http://example.local/app"}})
                elif self.calls == 2:
                    r.text = json.dumps({"thought": "act", "tool": "browser_act", "args": {"action": "click", "idx": 1}})
                else:
                    r.text = json.dumps({"thought": "done", "tool": "finish", "args": {"summary": "WEB_OK_99", "confidence": 0.95}})
            else:
                if self.calls == 1:
                    r.text = json.dumps({"thought": "write out", "tool": "write_file", "args": {"file": "out.txt", "content": "AGENTIC_TB_OK\n"}})
                else:
                    r.text = json.dumps({"thought": "done", "tool": "finish", "args": {"summary": "done", "confidence": 0.95}})
            return r

    tb_task = PublicBenchmarkSuiteAdapter.normalize_task({
        "task_id": "tb-contract-1",
        "prompt": "Write AGENTIC_TB_OK to out.txt",
        "verify_cmd": "python -c \"print(open('out.txt').read().strip())\"",
        "expected_keywords": ["AGENTIC_TB_OK"],
    }, suite="terminal_bench")
    tb_out = PublicBenchmarkSuiteAdapter.run_terminal_bench_agentic(
        tb_task,
        ws / "tb_ws",
        llm_client=_MockLLM(),
        max_turns=4,
    )
    assert tb_out["ok"] is True
    assert tb_out["llm_calls"] == 2

    class _FakeBrowser:
        def __init__(self, _headless: bool = True) -> None:
            self.clicked = False

        def observe(self, url: str | None = None, **kwargs: Any) -> Dict[str, Any]:
            return {"ok": True, "url": url, "elements": [{"idx": 1, "tag": "button", "text": "Go"}]}

        def act(self, action: str, **kwargs: Any) -> Dict[str, Any]:
            self.clicked = True
            return {"ok": True, "action": action, "visual_state_changed": True}

        def extract(self, selector: str = "body") -> Dict[str, Any]:
            return {"ok": True, "text": "WEB_OK_99" if self.clicked else "IDLE"}

        def close(self) -> None:
            return None

    wa_task = PublicBenchmarkSuiteAdapter.normalize_task({
        "task_id": "wa-contract-1",
        "start_url": "http://example.local/app",
        "prompt": "Click Go button",
        "expected_keywords": ["web_ok_99"],
        "metadata": {"min_actions": 1},
    }, suite="webarena")
    wa_out = PublicBenchmarkSuiteAdapter.run_webarena_agentic(
        wa_task,
        ws / "wa_ws",
        browser_factory=lambda h=True: _FakeBrowser(h),
        llm_client=_MockLLM(),
        max_turns=5,
    )
    assert wa_out["ok"] is True
    assert wa_out["actions_executed"] == 1

    # Verify POSIX bash heredoc translation inside WorkspaceTools.run across Windows/Linux
    from am_ua.execution.workspace_tools import WorkspaceTools
    from am_ua.gui.cdp_browser import CDPIndexedBrowser

    wt = WorkspaceTools(ws, ConstitutionSealGuard())
    hd_out = wt.run({"command": "python - <<'PY'\nprint('HEREDOC_PORTABLE_OK')\nPY"})
    assert hd_out["exit_code"] == 0 and "HEREDOC_PORTABLE_OK" in hd_out["output"]

    # Verify CDPIndexedBrowser supports navigate alias cleanly against domain guard
    br_guard = CDPIndexedBrowser(artifact_dir=ws / "cdp_nav", allowed_domains=["example.com"])
    blk_nav = br_guard.act("navigate", url="https://evil.org/phish")
    assert blk_nav["ok"] is False and blk_nav["blocked_by_domain_guard"] is True

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    ver_parts = tuple(int(x) for x in str(pyproject["project"]["version"]).split(".")[:2])
    assert ver_parts >= (15, 1)
