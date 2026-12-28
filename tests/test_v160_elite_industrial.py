"""v16.0.0 Elite Industrial Ceiling verification suite.

Covers:
  1. Modular LLM client facade (`llm_pricing_and_specs`, `llm_protocols`, `llm_client`)
  2. Modular workspace shell (`workspace_shell` + `WorkspaceTools` delegation)
  3. Modular loop recovery/compaction (`loop_recovery_and_bon` + `AgentLoop` delegation)
  4. Live OpenTelemetry `OmniTracer` + `StructuredJsonLogger` inside `AgentLoop`
  5. Modular `cli_parser` (34 subcommands) + `telemetry status|export` CLI
  6. Live multi-agent team worker (`AetherMindUniversalAgent.build_live_team_worker`)
  7. PEP 561 `py.typed`, unified `v16.0.0` version, `CHANGELOG.md`, `release.yml`,
     `OMNI_TOPOLOGY_V2`, `ConstitutionSealGuard`, `AgentShield Grade A`, and zero orphans
"""

from __future__ import annotations

import ast
import io
import json
import re
import tomllib
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List

import am_ua
from am_ua.agent_kernel import AetherMindUniversalAgent
from am_ua.cli import main as cli_main
from am_ua.cli_parser import CLI_SUBACTION_MAP, build_cli_parser
from am_ua.cognition.llm_client import (
    LLMClient,
    LLMResponse,
    ToolCall,
    check_cache_health,
    estimate_cost_usd,
    extract_json_object,
)
from am_ua.cognition.llm_pricing_and_specs import MODEL_PRICING_PER_1M, ProviderSpec
from am_ua.cognition.llm_protocols import _repair_truncated_json_dict, build_payload
from am_ua.execution.agent_loop import AgentLoop
from am_ua.execution.durable_engine import DurableExecutionEngine
from am_ua.execution.loop_recovery_and_bon import (
    compose_system_prompt,
    extract_missing_symbol_guidance,
    extract_post_edit_traceback_lock,
    microcompact_stale_reads,
    safe_compact_messages,
)
from am_ua.execution.otel_tracing import OmniTracer, StructuredJsonLogger, summarize_trace_dir
from am_ua.execution.workspace_shell import (
    eval_code_sandbox,
    run_post_edit_diagnostics,
    translate_windows_heredoc,
    validate_ssrf_url,
)
from am_ua.execution.workspace_tools import WorkspaceTools
from am_ua.governance.seal_guard import ConstitutionSealGuard
from am_ua.perception.polyglot_repomap import InterRepoTopologyGate
from am_ua.security.agent_shield import AgentShieldAuditor

ROOT = Path(__file__).resolve().parents[1]


class _FakeFinishLLM:
    """Minimal deterministic LLM stub performing one `read_file` then `finish`."""

    def __init__(self) -> None:
        self.calls = 0
        self.total_prompt_tokens = 0
        self.total_completion_tokens = 0

    def available(self) -> List[str]:
        return ["fake_v16"]

    def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> LLMResponse:
        self.calls += 1
        self.total_prompt_tokens += 50
        self.total_completion_tokens += 20
        if self.calls == 1:
            txt = json.dumps({
                "thought": "Read target file",
                "tool": "read_file",
                "args": {"file": "hello.py"},
            })
        else:
            txt = json.dumps({
                "thought": "Complete mission cleanly",
                "tool": "finish",
                "args": {"summary": "Verified hello.py cleanly", "confidence": 0.95},
            })
        return LLMResponse(
            text=txt,
            provider="fake_v16",
            model="fake-v16-model",
            prompt_tokens=50,
            completion_tokens=20,
            latency_ms=4.0,
            cost_usd=0.0,
            tool_calls=[],
        )


def test_v160_modular_llm_client_facade() -> None:
    assert "gpt-4o-mini" in MODEL_PRICING_PER_1M
    assert estimate_cost_usd("gpt-4o-mini", 1_000_000, 0) > 0.1
    assert check_cache_health(2048, 100)["status"] == "unexpected_collapse"
    assert extract_json_object('prefix {"ok": true, "v": 16} suffix') == {"ok": True, "v": 16}
    assert _repair_truncated_json_dict('{"a": 1, "b": "hello') == {"a": 1, "b": "hello"}

    spec = ProviderSpec(name="openai", base_url="https://api.openai.com/v1/chat/completions", key_env="OPENAI_API_KEY", model="gpt-4o-mini")
    payload = build_payload(spec, [{"role": "user", "content": "hi"}], 64, 0.0, True)
    assert payload["model"] == "gpt-4o-mini"
    assert payload["response_format"] == {"type": "json_object"}
    assert hasattr(LLMClient, "_parse_response") and hasattr(LLMClient, "_payload")
    assert ToolCall(id="1", name="read_file", arguments={"file": "a.py"}).name == "read_file"


def test_v160_modular_workspace_shell(tmp_path: Path) -> None:
    ws = tmp_path / "ws_shell"
    ws.mkdir()
    py_file = ws / "ok.py"
    py_file.write_text("x = 40 + 2\n", encoding="utf-8")

    diag = run_post_edit_diagnostics(py_file, workspace=ws)
    assert diag["ok"] is True and diag["kind"] == "python_ast"

    sb = eval_code_sandbox({"code": "vals = [1, 2, 3, 4]\nsum(vals)"})
    assert sb["ok"] is True and sb["result"] == 10
    sb_blk = eval_code_sandbox({"code": "import os"})
    assert sb_blk["ok"] is False

    assert validate_ssrf_url("http://169.254.169.254/latest") is not None
    assert validate_ssrf_url("https://example.com") is None

    translated = translate_windows_heredoc("python3 - <<'PY'\nprint(1)\nPY")
    assert "@'\nprint(1)\n'@ | python -" in translated

    wt = WorkspaceTools(ws, ConstitutionSealGuard(ROOT))
    assert wt.code_sandbox({"code": "2 * 21"})["result"] == 42
    assert wt._validate_ssrf_url("http://127.0.0.1:8000") is not None


def test_v160_modular_loop_recovery_and_bon(tmp_path: Path) -> None:
    prompt = compose_system_prompt("Tools:\n- read_file x\n- browser_act y\nRules:\n1. test", "Fix math.py", role="general_engineer")
    assert "- read_file" in prompt and "- browser_act" not in prompt

    lock = extract_post_edit_traceback_lock("FAILED tests/test_a.py\nAssertionError: 1 != 2", ["src/a.py"])
    assert "POST_EDIT_TRACEBACK_LOCK" in lock and "AssertionError" in lock

    miss = extract_missing_symbol_guidance("cannot import name 'Foo' from 'pkg.mod'", tmp_path)
    assert "MISSING_SYMBOL_SYNTHESIS_DIRECTIVE" in miss and "Foo" in miss

    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "obj"},
        {"role": "tool", "content": json.dumps({"file": "a.py", "content": "x" * 1200})},
        {"role": "tool", "content": json.dumps({"file": "a.py", "content": "y" * 1200})},
    ]
    comp = microcompact_stale_reads(msgs, min_chars=500)
    assert "SUPERSEDED_BY_NEWER_READ_OR_EDIT" in comp[2]["content"]
    assert "y" * 100 in comp[3]["content"]
    assert len(safe_compact_messages(comp, max_chars=50_000)) == 4
    assert AgentLoop._microcompact_stale_reads is microcompact_stale_reads


def test_v160_live_otel_tracing_and_structured_logger(tmp_path: Path) -> None:
    ws = tmp_path / "otel_ws"
    ws.mkdir()
    (ws / "hello.py").write_text("VALUE = 16\n", encoding="utf-8")

    # 1. Direct nested spans + secret scrubbing
    fake_tok = "sk-" + ("A" * 28)
    tracer = OmniTracer(service_name="omni-executor", service_version="16.0.0")
    slogger = StructuredJsonLogger(path=tmp_path / "logs" / "events.jsonl", tracer=tracer)
    with tracer.start_span("root.op", {"api_key": fake_tok}) as root_sp:
        slogger.log("INFO", "child.event", secret=fake_tok, step=1)
        with tracer.start_span("child.op", {"ok": True}) as child_sp:
            assert child_sp.parent_span_id == root_sp.span_id

    assert fake_tok not in json.dumps(tracer.to_otlp_payload())
    assert "REDACTED" in json.dumps(tracer.to_otlp_payload())
    log_txt = (tmp_path / "logs" / "events.jsonl").read_text(encoding="utf-8")
    assert fake_tok not in log_txt and "REDACTED" in log_txt

    span_file = tmp_path / "traces" / "t1.jsonl"
    tracer.persist_jsonl(span_file)
    agg = summarize_trace_dir(tmp_path / "traces")
    assert agg["ok"] is True and agg["span_count"] == 2 and agg["trace_count"] == 1

    # 2. Live AgentLoop wiring emits OTel spans + structured logs automatically
    trace_dir = tmp_path / "agent_traces"
    loop = AgentLoop(
        engine=DurableExecutionEngine(tmp_path / "durable.db"),
        seal_guard=ConstitutionSealGuard(ROOT),
        llm=_FakeFinishLLM(),  # type: ignore[arg-type]
        trace_dir=trace_dir,
    )
    res = loop.run(
        "Inspect hello.py and verify VALUE == 16",
        ws,
        verify_cmd="python -c \"import hello; assert hello.VALUE == 16\"",
        mission_id="v16-otel-live",
        max_turns=5,
        use_judge=False,
        enable_zero_token_offload=False,
    )
    assert res.status == "VERIFIED"
    assert res.otel_trace_id is not None and len(res.otel_trace_id) == 32
    assert res.otel_spans_count >= 3  # llm.chat + tool.read_file + llm.chat + verify
    assert res.otel_summary is not None and "agent.verify" in res.otel_summary["by_name"]
    assert (trace_dir / "v16-otel-live_otel_spans.jsonl").is_file()
    assert (trace_dir / "v16-otel-live_structured.jsonl").is_file()


def test_v160_cli_parser_and_telemetry_subcommand(tmp_path: Path) -> None:
    parser, sub = build_cli_parser(ROOT)
    assert len(sub.choices) >= 34
    assert "telemetry" in sub.choices and "telemetry" in CLI_SUBACTION_MAP

    t_dir = tmp_path / "cli_traces"
    tracer = OmniTracer()
    with tracer.start_span("cli.test.span"):
        pass
    tracer.persist_jsonl(t_dir / "sample.jsonl")

    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli_main(["--ndjson", "telemetry", "status", "--trace-dir", str(t_dir)])
    assert rc == 0
    st = json.loads(buf.getvalue().strip())
    assert st["ok"] is True and st["span_count"] == 1

    buf2 = io.StringIO()
    with redirect_stdout(buf2):
        rc2 = cli_main(["--ndjson", "telemetry", "export", "--trace-dir", str(t_dir)])
    assert rc2 == 0
    ex = json.loads(buf2.getvalue().strip())
    assert ex["ok"] is True and "resourceSpans" in ex["otlp_payload"]

    buf3 = io.StringIO()
    with redirect_stdout(buf3):
        rc3 = cli_main(["completion", "pwsh"])
    assert rc3 == 0 and "telemetry" in buf3.getvalue()


def test_v160_live_team_worker_wiring(tmp_path: Path) -> None:
    ws = tmp_path / "team_ws"
    ws.mkdir()
    (ws / "hello.py").write_text("VALUE = 16\n", encoding="utf-8")

    agent = AetherMindUniversalAgent(data_dir=tmp_path / "kernel_data")
    worker_fn = agent.build_live_team_worker(
        ws,
        max_turns=4,
        llm=_FakeFinishLLM(),
        enable_zero_token_offload=False,
    )
    team_res = agent.subagent_bus.orchestrate_team(
        "Inspect hello.py quickly",
        worker_fn=worker_fn,
        workspace_file_count=1,
    )
    assert team_res["ok"] is True
    assert team_res["total_agents_spawned"] >= 1
    assert team_res["waves_executed"] >= 1

    doc = agent.doctor()
    assert doc["otel_tracing_ready"] is True
    assert doc["topology_v2_ok"] is True
    assert doc["seal_valid"] is True


def test_v160_packaging_typing_and_governance_gates() -> None:
    # 1. PEP 561 py.typed + canonical v16.x version parity
    assert (ROOT / "src" / "am_ua" / "py.typed").is_file()
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    ver_str = str(pyproject["project"]["version"])
    ver_parts = tuple(int(x) for x in ver_str.split(".")[:2])
    assert ver_parts >= (16, 0)
    assert am_ua.__version__ == ver_str
    assert pyproject["project"]["dependencies"] == []
    assert "py.typed" in pyproject["tool"]["setuptools"]["package-data"]["am_ua"]

    # 2. Release engineering & public docs integrity
    assert (ROOT / "CHANGELOG.md").is_file()
    assert (ROOT / ".github" / "workflows" / "release.yml").is_file()
    for rel in ("README.md", "CHANGELOG.md", "llms.txt"):
        txt = (ROOT / rel).read_text(encoding="utf-8")
        assert len(re.findall(r"aethermind", txt, re.I)) == 0, f"Unexpected codename in {rel}"

    # 3. Topology, Seal, AgentShield Grade A
    topo = InterRepoTopologyGate().audit_package_imports(ROOT / "src" / "am_ua")
    assert topo["ok"] is True, f"Topology violations: {topo.get('violations')}"
    seal_ok, seal_errs = ConstitutionSealGuard(ROOT).verify_seal()
    assert seal_ok is True, f"Seal errors: {seal_errs}"
    shield = AgentShieldAuditor().scan_directory(ROOT)
    assert shield.passed is True and shield.grade == "A"

    # 4. Zero orphan modules across src/am_ua
    pkg_root = ROOT / "src" / "am_ua"
    all_mods: Dict[str, Path] = {}
    for fp in pkg_root.rglob("*.py"):
        if "__pycache__" in fp.parts or fp.name == "__init__.py":
            continue
        rel = fp.relative_to(ROOT / "src").with_suffix("")
        all_mods[".".join(rel.parts)] = fp

    adj: Dict[str, set[str]] = {}
    for mod, fp in all_mods.items():
        tree = ast.parse(fp.read_text(encoding="utf-8", errors="replace"), filename=str(fp))
        refs: set[str] = set()
        pkg_parts = mod.split(".")[:-1]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("am_ua"):
                        refs.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    base = pkg_parts[: max(0, len(pkg_parts) - (node.level - 1))]
                    if node.module:
                        base = base + node.module.split(".")
                    target = ".".join(base)
                    if target.startswith("am_ua"):
                        refs.add(target)
                        for alias in node.names:
                            refs.add(f"{target}.{alias.name}")
                elif node.module and node.module.startswith("am_ua"):
                    refs.add(node.module)
                    for alias in node.names:
                        refs.add(f"{node.module}.{alias.name}")
        adj[mod] = refs

    # Also include package __init__.py re-exports
    for init_fp in pkg_root.rglob("__init__.py"):
        if "__pycache__" in init_fp.parts:
            continue
        rel_pkg = ".".join(init_fp.relative_to(ROOT / "src").parent.parts)
        tree = ast.parse(init_fp.read_text(encoding="utf-8", errors="replace"), filename=str(init_fp))
        refs = set()
        pkg_parts = rel_pkg.split(".")
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    base = pkg_parts[: max(0, len(pkg_parts) - (node.level - 1))]
                    if node.module:
                        base = base + node.module.split(".")
                    target = ".".join(base)
                    refs.add(target)
                    for alias in node.names:
                        refs.add(f"{target}.{alias.name}")
                elif node.module and node.module.startswith("am_ua"):
                    refs.add(node.module)
        adj[rel_pkg] = refs

    seen: set[str] = set()
    stack = ["am_ua", "am_ua.agent_kernel", "am_ua.cli", "am_ua.execution.agent_loop"]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        for nxt in adj.get(cur, ()):
            if nxt not in seen:
                stack.append(nxt)
            parent = nxt.rsplit(".", 1)[0] if "." in nxt else nxt
            if parent in adj and parent not in seen:
                stack.append(parent)

    orphans = sorted(m for m in all_mods if m not in seen)
    assert orphans == [], f"Orphan modules detected: {orphans}"
