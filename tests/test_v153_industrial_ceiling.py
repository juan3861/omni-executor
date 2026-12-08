"""Tests for OmniExecutor v15.3 Industrial AGI Ceiling Upgrades.

Validates:
1. FileStateLedger (read-before-edit & stale-file overwrite guard) + ShadowGitCheckpointEngine.
2. Persistent Session-Pooled MCPFederationHub + Circuit Breaker + Full MCP spec (resources/prompts).
3. LLMClient Retry-After header backoff + AgentLoop microcompaction & compaction circuit breaker.
4. AlwaysOnGatewayService Slack/Discord adapters + SQLite WAL Dead-Letter Queue & health telemetry.
"""

from __future__ import annotations

import email.message
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.error
import uuid

import pytest

from am_ua import PROJECT_ROOT
from am_ua.cognition.llm_client import LLMClient, ProviderSpec
from am_ua.execution import (
    AetherMindMCPServer,
    AgentLoop,
    FileStateLedger,
    MCPFederationHub,
    ShadowGitCheckpointEngine,
    WorkspaceTools,
)
from am_ua.governance.seal_guard import ConstitutionSealGuard
from am_ua.runtime import (
    AlwaysOnGatewayService,
    ChannelOutboundAdapter,
    DiscordWebhookOutboundAdapter,
    SlackWebhookOutboundAdapter,
)

ROOT = Path(PROJECT_ROOT).resolve()


@pytest.fixture()
def sandbox_dir():
    guard = ConstitutionSealGuard()
    base = guard.root / "sandbox" / f"v153_{uuid.uuid4().hex[:12]}"
    base.mkdir(parents=True, exist_ok=True)
    try:
        yield base, guard
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_file_state_stale_guard_and_strict_read_before_edit(sandbox_dir):
    ws, guard = sandbox_dir
    f = ws / "app.py"
    f.write_text("VALUE = 1\n", encoding="utf-8")

    # 1. Stale overwrite blocked after read_file if external edit happened on disk
    wt = WorkspaceTools(ws, guard)
    rd = wt.read_file({"file": "app.py"})
    assert "VALUE = 1" in rd["content"]

    f.write_text("VALUE = 999  # external edit\n", encoding="utf-8")
    blocked = wt.replace_in_file({"path": "app.py", "old": "VALUE = 1", "new": "VALUE = 2"})
    assert blocked.get("ok") is False and blocked.get("error") == "stale_file_conflict"
    assert "VALUE = 999" in f.read_text(encoding="utf-8")  # External edit preserved!

    # Re-read refreshes fingerprint and unlocks clean sequential edits
    wt.read_file({"file": "app.py"})
    ok_edit = wt.replace_in_file({"path": "app.py", "old": "VALUE = 999", "new": "VALUE = 1000"})
    assert ok_edit.get("replaced_in") == "app.py"
    ok_next = wt.replace_in_file({"path": "app.py", "old": "VALUE = 1000", "new": "VALUE = 1001"})
    assert ok_next.get("replaced_in") == "app.py"

    # 2. Strict read-before-edit rejects blind write on existing unreadable-yet file
    wt_strict = WorkspaceTools(ws, guard, strict_read_before_edit=True)
    blind = wt_strict.write_file({"path": "app.py", "content": "WIPED = True\n"})
    assert blind.get("ok") is False and blind.get("error") == "read_before_edit_required"


def test_shadow_git_checkpoint_capture_and_restore(sandbox_dir):
    ws, guard = sandbox_dir
    git_exe = shutil.which("git")
    if not git_exe:
        pytest.skip("git executable not available")

    subprocess.run([git_exe, "init"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run([git_exe, "config", "user.email", "ci@omni.local"], cwd=str(ws), check=True)
    subprocess.run([git_exe, "config", "user.name", "OmniCI"], cwd=str(ws), check=True)

    core_f = ws / "core.py"
    core_f.write_text("X = 10\n", encoding="utf-8")
    subprocess.run([git_exe, "add", "core.py"], cwd=str(ws), check=True)
    subprocess.run([git_exe, "commit", "-m", "init"], cwd=str(ws), check=True, capture_output=True)
    head_before = subprocess.run([git_exe, "rev-parse", "HEAD"], cwd=str(ws), check=True, capture_output=True, text=True).stdout.strip()

    # Modify tracked file AND add untracked file BEFORE checkpoint
    core_f.write_text("X = 20\n", encoding="utf-8")
    extra_f = ws / "notes.txt"
    extra_f.write_text("keep me\n", encoding="utf-8")

    wt = WorkspaceTools(ws, guard)
    cap = wt.checkpoint({"name": "pre_refactor"})
    assert cap["ok"] is True and cap["backend"] == "shadow_git" and cap["files_captured"] >= 2

    # User's HEAD & index must remain untouched
    head_after = subprocess.run([git_exe, "rev-parse", "HEAD"], cwd=str(ws), check=True, capture_output=True, text=True).stdout.strip()
    assert head_after == head_before

    # Corrupt tracked + create stray file after checkpoint, then restore
    core_f.write_text("BROKEN = 1\n", encoding="utf-8")
    stray = ws / "stray_temp.py"
    stray.write_text("junk\n", encoding="utf-8")

    rst = wt.restore_checkpoint({"name": "pre_refactor"})
    assert rst["ok"] is True and rst["backend"] == "shadow_git"
    assert core_f.read_text(encoding="utf-8") == "X = 20\n"
    assert extra_f.read_text(encoding="utf-8") == "keep me\n"
    assert not stray.exists()


def test_persistent_mcp_hub_circuit_breaker_and_full_spec():
    # Direct unit verification of AetherMindMCPServer resources & prompts
    srv = AetherMindMCPServer()
    init = srv.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert "resources" in init["result"]["capabilities"] and "prompts" in init["result"]["capabilities"]
    res_list = srv.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}})
    assert any(r["uri"] == "omni://skills/catalog" for r in res_list["result"]["resources"])
    pr_get = srv.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "strict_tdd_fix", "arguments": {"verify_cmd": "pytest -q"}}})
    assert "pytest -q" in pr_get["result"]["messages"][0]["content"]["text"]

    # End-to-end persistent stdio MCP session reuse across multiple calls + resources/prompts
    hub = MCPFederationHub(persistent=True, failure_threshold=2, cooldown_s=30.0)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["OPENBLAS_NUM_THREADS"] = "1"
    hub.register_server("omni", [sys.executable, "-m", "am_ua.cli", "mcp-serve"], cwd=ROOT, env=env)
    try:
        tools_res = hub.list_server_tools("omni", timeout_s=20.0)
        assert tools_res["ok"] is True and len(tools_res["tools"]) >= 5
        pid1 = hub._sessions["omni"]._proc.pid

        resources_res = hub.list_server_resources("omni", timeout_s=15.0)
        assert resources_res["ok"] is True and len(resources_res["resources"]) >= 2
        assert hub._sessions["omni"]._proc.pid == pid1  # Reused persistent process!

        read_res = hub.read_server_resource("omni", "omni://skills/catalog", timeout_s=15.0)
        assert read_res["ok"] is True and "skills" in read_res["result"]["contents"][0]["text"]

        prompts_res = hub.list_server_prompts("omni", timeout_s=15.0)
        assert prompts_res["ok"] is True and any(p["name"] == "strict_tdd_fix" for p in prompts_res["prompts"])
        assert hub.session_status()["active_sessions"]["omni"] is True
    finally:
        assert hub.close_all() >= 1

    # Circuit breaker opens cleanly after failure_threshold consecutive errors
    bad_hub = MCPFederationHub(persistent=True, failure_threshold=2, cooldown_s=60.0)
    bad_hub.register_server("broken", [sys.executable, "-c", "import sys; sys.exit(2)"])
    r1 = bad_hub.list_server_tools("broken", timeout_s=5.0)
    r2 = bad_hub.list_server_tools("broken", timeout_s=5.0)
    r3 = bad_hub.list_server_tools("broken", timeout_s=5.0)
    assert r1["ok"] is False and r2["ok"] is False
    assert r3.get("circuit_open") is True


def test_llm_retry_after_and_agent_loop_microcompaction_circuit_breaker():
    hdrs = email.message.Message()
    hdrs["Retry-After"] = "7"
    exc_429 = urllib.error.HTTPError("https://api.example.com", 429, "rate limit", hdrs, io.BytesIO(b"rate limit"))
    assert LLMClient._parse_retry_after_s(exc_429) == 7.0

    # Microcompaction collapses stale reads while preserving latest read + tool IDs
    big_old = json.dumps({"file": "mod.py", "content": "line\n" * 400})
    big_new = json.dumps({"file": "mod.py", "content": "updated_line\n" * 300})
    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "fix"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": big_old},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c2", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c2", "content": big_new},
    ]
    comp = AgentLoop._microcompact_stale_reads(msgs, min_chars=200)
    assert "SUPERSEDED_BY_NEWER_READ_OR_EDIT" in comp[3]["content"]
    assert comp[3]["tool_call_id"] == "c1"
    assert comp[5]["content"] == big_new  # Latest read preserved verbatim!

    safe = AgentLoop._safe_compact_messages(msgs, max_chars=2500)
    assert len(safe) <= len(msgs) and safe[0]["role"] == "system"


def test_gateway_slack_discord_adapters_and_dlq_recovery(sandbox_dir):
    ws, _ = sandbox_dir

    class _FlakyAdapter(ChannelOutboundAdapter):
        name = "flaky"

        def __init__(self) -> None:
            self.fail = True

        def send(self, *, recipient: str, text: str, metadata=None):
            if self.fail:
                return {"ok": False, "channel": self.name, "error": "temporary 503"}
            return {"ok": True, "channel": self.name, "recipient": recipient}

    flaky = _FlakyAdapter()
    gw = AlwaysOnGatewayService(db_dir=ws / "gw", adapters={"flaky": flaky})

    # SSRF guard active on Slack and Discord adapters
    slack = SlackWebhookOutboundAdapter("http://127.0.0.1:9000/hook")
    discord = DiscordWebhookOutboundAdapter("http://169.254.169.254/latest")
    assert slack.send(recipient="ops", text="hi")["ok"] is False
    assert discord.send(recipient="ops", text="hi")["ok"] is False

    # Failed outbound dispatch goes to DLQ instead of silently dropping or crashing
    fail_res = gw.dispatch_outbound(channel="flaky", recipient="r1", text="alert", authorized_objective="send alert", idempotency_key="k-dlq-1")
    assert fail_res["ok"] is False and isinstance(fail_res.get("dlq_id"), int)
    snap1 = gw.health_snapshot()
    assert snap1["dlq_pending"] == 1 and "slack" in snap1["adapters"] and "discord" in snap1["adapters"]

    # Recovery drains DLQ cleanly once channel is healthy again
    flaky.fail = False
    ret = gw.retry_dead_letters(max_attempts=3)
    assert ret["ok"] is True and ret["delivered"] == 1
    assert gw.health_snapshot()["dlq_pending"] == 0
