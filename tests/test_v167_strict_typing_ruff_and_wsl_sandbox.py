"""v16.7.0 Strict Industrial Typing/Ruff Gates & Resilient WSL2 Kernel-Namespace Sandbox tests."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List

import pytest

import am_ua
from am_ua.execution.continuous_eval import ContinuousEvalHarness, ContinuousEvalStore
from am_ua.execution.eval_task_packs import get_builtin_suite
from am_ua.execution.hermetic_sandbox_bridge import HermeticSandboxBridge, SANDBOX_POLICY_STRICT
from am_ua.execution.swebench_harness import SWEBenchHarness

ROOT = Path(__file__).resolve().parents[1]


def test_v167_wsl_utf16le_decoder_and_transient_boot_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Decode UTF-8, UTF-16LE with BOM, and raw UTF-16LE wsl.exe host errors
    assert SWEBenchHarness.decode_wsl_output(b"TB01_OK\n") == "TB01_OK\n"
    raw_err = "Falha catastrofica\nCodigo de erro: Wsl/Service/CreateInstance/E_UNEXPECTED\n"
    utf16_no_bom = raw_err.encode("utf-16-le")
    utf16_with_bom = b"\xff\xfe" + utf16_no_bom
    assert "Wsl/Service/CreateInstance/E_UNEXPECTED" in SWEBenchHarness.decode_wsl_output(utf16_no_bom)
    assert "\x00" not in SWEBenchHarness.decode_wsl_output(utf16_no_bom)
    assert "Wsl/Service/CreateInstance/E_UNEXPECTED" in SWEBenchHarness.decode_wsl_output(utf16_with_bom)
    # Odd-length truncated UTF-16LE buffer does not raise
    assert "Wsl/Service/CreateInstance" in SWEBenchHarness.decode_wsl_output(utf16_no_bom[:-1])

    # 2. Transient marker classifier distinguishes hypervisor boot races from test failures
    assert SWEBenchHarness.is_transient_wsl_boot_error(raw_err) is True
    assert SWEBenchHarness.is_transient_wsl_boot_error("HCS_E_SERVICE_NOT_AVAILABLE") is True
    assert SWEBenchHarness.is_transient_wsl_boot_error("AssertionError: expected 7 got 6") is False

    # 3. Transient boot error retries and succeeds cleanly on attempt 2
    calls: List[int] = []

    def _flaky_wsl_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append(1)
        if len(calls) == 1:
            return subprocess.CompletedProcess(cmd, returncode=1, stdout=utf16_no_bom, stderr=b"")
        return subprocess.CompletedProcess(cmd, returncode=0, stdout=b"TB01_OK\n", stderr=b"")

    monkeypatch.setattr(subprocess, "run", _flaky_wsl_run)
    res = SWEBenchHarness.run_wsl_namespace_command(
        tmp_path,
        "python3 -c 'print(1)'",
        max_retries=2,
        retry_backoff_s=0.01,
    )
    assert res["ok"] is True
    assert res["attempts"] == 2
    assert res["transient_retries"] == 1
    assert "TB01_OK" in res["output"]

    # 4. Non-transient command failure does NOT waste retries
    fail_calls: List[int] = []

    def _real_fail_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        fail_calls.append(1)
        return subprocess.CompletedProcess(cmd, returncode=1, stdout=b"", stderr=b"AssertionError: bad output\n")

    monkeypatch.setattr(subprocess, "run", _real_fail_run)
    res_fail = SWEBenchHarness.run_wsl_namespace_command(
        tmp_path,
        "python3 -c 'assert False'",
        max_retries=2,
        retry_backoff_s=0.01,
    )
    assert res_fail["ok"] is False
    assert res_fail["attempts"] == 1
    assert res_fail["transient_retries"] == 0
    assert "AssertionError" in res_fail["output"]


def test_v167_eval_cross_os_python3_routing_and_clean_markdown_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Verify build_wsl_namespace_command enforces CLONE_NEWNET + CLONE_NEWPID + ulimit
    cmd = SWEBenchHarness.build_wsl_namespace_command(tmp_path, "python3 -V", network_none=True, max_procs=256)
    assert "unshare" in cmd
    assert "--net" in cmd and "--pid" in cmd and "--fork" in cmd and "--mount-proc" in cmd
    assert "ulimit -u 256" in cmd[-1]

    # 2. Verify ContinuousEvalHarness routes Linux verifier to `python3` when WSL2 strict sandbox is active
    captured_shell_cmds: List[str] = []

    wsl_probe = {
        "strict_isolation_available": True,
        "recommended_backend": "wsl_namespace_hermetic",
        "available_backends": ["wsl_namespace_hermetic"],
        "docker_daemon_alive": False,
        "wsl_namespace_ready": True,
        "hermetic_installed": False,
        "hermetic_runtime_ready": False,
        "e2b_configured": False,
    }
    monkeypatch.setattr(HermeticSandboxBridge, "probe_isolation_backends", lambda self: wsl_probe)
    monkeypatch.setattr(sys, "platform", "win32")

    def _fake_wsl_exec(workspace: Path | str, shell_cmd: str, **kwargs: Any) -> Dict[str, Any]:
        captured_shell_cmds.append(shell_cmd)
        return {
            "ok": True,
            "exit_code": 0,
            "timed_out": False,
            "output": "TB01_OK",
            "attempts": 1,
            "transient_retries": 0,
            "command": ["wsl", "..."],
        }

    monkeypatch.setattr(SWEBenchHarness, "run_wsl_namespace_command", classmethod(lambda cls, ws, sc, **kw: _fake_wsl_exec(ws, sc, **kw)))

    store = ContinuousEvalStore(tmp_path / "wsl_route.db")
    harness = ContinuousEvalHarness(store=store, work_root=tmp_path / "work", project_root=ROOT)
    tb01 = get_builtin_suite("terminal_bench", only_ids=["tb_01_log_forensics"])[0]
    md_path = tmp_path / "report_k1.md"
    rep = harness.run_suite(
        tasks=[tb01],
        mode="oracle",
        label="v167-wsl-route",
        sandbox_policy=SANDBOX_POLICY_STRICT,
        concurrency=1,
        out_markdown=md_path,
    )
    assert rep["ok"] is True
    assert rep["summary"]["pass_at_1"] == 1.0
    assert len(captured_shell_cmds) == 1
    assert captured_shell_cmds[0].startswith('"python3"')
    assert ".exe" not in captured_shell_cmds[0].split()[0].lower()

    # 3. Markdown report deduplicates `pass@1` when k=1, and keeps both when k=2
    md_k1 = md_path.read_text(encoding="utf-8")
    assert md_k1.count("| `pass@1` |") == 1

    rep_k2 = harness.run_suite(
        tasks=[tb01],
        mode="oracle",
        label="v167-k2",
        sandbox_policy=SANDBOX_POLICY_STRICT,
        attempts_per_task=2,
        concurrency=1,
    )
    md_k2 = store.render_markdown_report(rep_k2["run_id"])
    assert md_k2.count("| `pass@1` |") == 1
    assert md_k2.count("| `pass@2` |") == 1


def test_v167_ci_strict_typing_ruff_gates_and_version() -> None:
    ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for flag in (
        "--disallow-untyped-defs",
        "--strict-equality",
        "--no-implicit-optional",
        "--warn-redundant-casts",
        "B006",
        "B023",
        "W605",
    ):
        assert ci_text.count(flag) >= 2, f"Expected {flag} in both Linux and Windows CI jobs"

    ver_parts = tuple(int(x) for x in am_ua.__version__.split(".")[:2])
    assert ver_parts >= (16, 7), am_ua.__version__
