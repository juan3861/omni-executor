"""v16.9.0 AgentLoop Convergence/Anti-Thrash Signals & Deep Portable Subsystem Coverage Suite."""

from __future__ import annotations

import ast
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
from typing import Any, Dict, List
import urllib.error
import urllib.request
import zipfile

import pytest

import am_ua
from am_ua.cognition.llm_client import LLMResponse, ToolCall
from am_ua.cognition.reasoning_bank import ReasoningBank
from am_ua.execution.acp_adapter import ACPSession, OmniACPServer, StreamableHTTPJsonRpcServer
from am_ua.execution.agent_loop import AgentLoop
from am_ua.execution.deterministic_offloader import DeterministicTaskOffloader
from am_ua.execution.durable_engine import DurableExecutionEngine
from am_ua.execution.matrix_rails_code_git_data import execute_code_git_data
from am_ua.execution.matrix_rails_web_win_sec import execute_web_win_sec
from am_ua.governance.alpha_c13 import (
    AGIASIDivergenceEngine,
    AcceptanceContract,
    AntiGoodhartPromoter,
    BenchmarkSanityOracle,
    ClusterAwareRolloutManager,
    ClusterRolloutMetrics,
    ContractIntegrityError,
    Discovery100LineageEngine,
    GateRequirement,
    GateSpec,
    GateStatus,
    InvalidEvalError,
    LineageCandidate,
    PromotionVerdict,
    SelectionBudgetExhaustedError,
    StatefulSelectionLedger,
)
from am_ua.governance.seal_guard import ConstitutionSealGuard
from am_ua.runtime.enhancers import (
    AmortizedContextCondenser,
    ContextBracket,
    RepeatToolLoopBreaker,
    RepeatToolLoopError,
    SpillToDiskMiddleware,
    SymbolicPreLLMBypass,
    SynapseContextBracketEngine,
)

ROOT = Path(__file__).resolve().parents[1]


def test_v169_agent_loop_convergence_and_anti_thrash_signals(tmp_path: Path) -> None:
    ws = tmp_path / "conv_ws"
    ws.mkdir()
    (ws / "calc.py").write_text("VALUE = 1\n", encoding="utf-8")

    class _ConvergenceScriptLLM:
        def __init__(self) -> None:
            self.calls = 0
            self.total_prompt_tokens = 0
            self.total_completion_tokens = 0
            self.saw_fail_reset = False
            self.saw_pass_converge = False
            self.saw_stop_reverify = False

        def available(self) -> List[str]:
            return ["mock_v169"]

        def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> LLMResponse:
            self.calls += 1
            joined = "\n".join(str(m.get("content") or "") for m in messages)
            if "CONSECUTIVE_TEST_FAILURE_RESET" in joined:
                self.saw_fail_reset = True
            if "POST_EDIT_TESTS_PASSING" in joined:
                self.saw_pass_converge = True
            if "STOP_REVERIFYING_CALL_FINISH_NOW" in joined:
                self.saw_stop_reverify = True

            py = sys.executable
            if self.calls == 1:
                tcs = [ToolCall(id="e1", name="replace_in_file", arguments={"file": "calc.py", "old": "VALUE = 1\n", "new": "VALUE = 2\n"})]
            elif self.calls == 2:
                tcs = [ToolCall(id="r1", name="run", arguments={"command": f'"{py}" -c "import calc; assert calc.VALUE == 99"'})]
            elif self.calls == 3:
                tcs = [ToolCall(id="r2", name="run", arguments={"command": f'"{py}" -c "import calc; assert calc.VALUE == 99, 2"'})]
            elif self.calls == 4:
                tcs = [ToolCall(id="e2", name="replace_in_file", arguments={"file": "calc.py", "old": "VALUE = 2\n", "new": "VALUE = 99\n"})]
            elif self.calls == 5:
                tcs = [ToolCall(id="r3", name="run", arguments={"command": f'"{py}" -c "import calc; assert calc.VALUE == 99"'})]
            elif self.calls == 6:
                tcs = [ToolCall(id="r4", name="run", arguments={"command": f'"{py}" -c "import calc; assert calc.VALUE == 99; print(1)"'})]
            else:
                tcs = [ToolCall(id="f1", name="finish", arguments={"summary": "VALUE updated to 99", "confidence": 0.99})]
            return LLMResponse(
                text="",
                provider="mock_v169",
                model="mock-v169",
                prompt_tokens=20,
                completion_tokens=15,
                latency_ms=1.0,
                tool_calls=tcs,
            )

    llm = _ConvergenceScriptLLM()
    loop = AgentLoop(
        engine=DurableExecutionEngine(tmp_path / "dur.db"),
        seal_guard=ConstitutionSealGuard(ROOT),
        llm=llm,  # type: ignore[arg-type]
        reasoning_bank=ReasoningBank(tmp_path / "rb"),
    )
    res = loop.run(
        "Fix calc.py so VALUE == 99",
        ws,
        verify_cmd=f'"{sys.executable}" -c "import calc; assert calc.VALUE == 99"',
        mission_id="v169-conv-01",
        max_turns=10,
        use_judge=False,
        use_native_tools=True,
        enable_zero_token_offload=False,
    )
    assert res.status == "VERIFIED"
    assert llm.saw_fail_reset is True
    assert llm.saw_pass_converge is True
    assert llm.saw_stop_reverify is True


def test_v169_acp_stdio_and_streamable_http_sse_server(tmp_path: Path) -> None:
    events: List[Dict[str, Any]] = []

    def _handler(sess: ACPSession, prompt: str) -> Dict[str, Any]:
        return {"status": "VERIFIED", "stop_reason": "finish", "echo": f"{sess.role}:{prompt}"}

    srv = OmniACPServer(prompt_handler=_handler, default_workspace=str(tmp_path))
    init_r = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_r is not None and init_r["result"]["capabilities"]["sessions"] is True

    new_r = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"sessionId": "s1", "role": "architect"}})
    assert new_r is not None and new_r["result"]["sessionId"] == "s1"

    prompt_r = srv.handle_request(
        {"jsonrpc": "2.0", "id": 3, "method": "session/prompt", "params": {"sessionId": "s1", "prompt": "audit"}},
        notify_fn=events.append,
    )
    assert prompt_r is not None and prompt_r["result"]["result"]["echo"] == "architect:audit"
    assert len(events) == 1 and events[0]["method"] == "session/update"

    # Error paths & notifications
    assert srv.handle_request({"jsonrpc": "2.0", "id": 4, "method": "session/prompt", "params": {"sessionId": "missing", "prompt": "x"}})["error"]["code"] == -32004  # type: ignore[index]
    assert srv.handle_request({"jsonrpc": "2.0", "id": 5, "method": "session/prompt", "params": {"sessionId": "s1", "prompt": ""}})["error"]["code"] == -32602  # type: ignore[index]
    assert srv.handle_request({"jsonrpc": "2.0", "id": 6, "method": "session/cancel", "params": {"sessionId": "s1"}})["result"]["cancelled"] is True  # type: ignore[index]
    assert srv.handle_request({"jsonrpc": "2.0", "id": 7, "method": "session/cancel", "params": {"sessionId": "nope"}})["error"]["code"] == -32004  # type: ignore[index]
    assert srv.handle_request({"jsonrpc": "2.0", "id": 8, "method": "unknown/op"})["error"]["code"] == -32601  # type: ignore[index]
    assert srv.handle_request({"jsonrpc": "2.0", "method": "initialize"}) is None  # notification without id

    # Fallback without prompt_handler/agent + stdio framing with malformed JSON
    bare_srv = OmniACPServer(default_workspace=str(tmp_path))
    stdin_buf = io.StringIO(
        "\nnot-json\n"
        + json.dumps({"jsonrpc": "2.0", "id": 10, "method": "session/new", "params": {"sessionId": "b1"}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 11, "method": "session/prompt", "params": {"sessionId": "b1", "text": "hi"}}) + "\n"
    )
    stdout_buf = io.StringIO()
    bare_srv.serve_stdio(stdin_buf, stdout_buf)
    stdio_lines = [json.loads(ln) for ln in stdout_buf.getvalue().splitlines() if ln.strip()]
    assert stdio_lines[0]["error"]["code"] == -32700
    assert any(r.get("id") == 11 and r["result"]["result"]["status"] == "NO_AGENT_ATTACHED" for r in stdio_lines)

    # Streamable HTTP/SSE JSON-RPC server with Bearer auth
    http_srv = StreamableHTTPJsonRpcServer(srv.handle_request, host="127.0.0.1", port=0, auth_token="tok-v169", server_name="omni-test")
    port = http_srv.start(background=True)
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
            assert resp.status == 200 and json.loads(resp.read().decode("utf-8"))["ok"] is True

        with pytest.raises(urllib.error.HTTPError) as exc_404:
            urllib.request.urlopen(f"{base}/nope", timeout=5)
        assert exc_404.value.code == 404

        req_unauth = urllib.request.Request(base, data=b"{}", method="POST")
        with pytest.raises(urllib.error.HTTPError) as exc_401:
            urllib.request.urlopen(req_unauth, timeout=5)
        assert exc_401.value.code == 401

        hdrs = {"Authorization": "Bearer tok-v169", "Content-Type": "application/json"}
        req_bad = urllib.request.Request(base, data=b"{bad", method="POST", headers=hdrs)
        with pytest.raises(urllib.error.HTTPError) as exc_400:
            urllib.request.urlopen(req_bad, timeout=5)
        assert exc_400.value.code == 400

        req_ok = urllib.request.Request(
            base,
            data=json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize"}).encode("utf-8"),
            method="POST",
            headers=hdrs,
        )
        with urllib.request.urlopen(req_ok, timeout=5) as resp:
            assert resp.status == 200 and json.loads(resp.read().decode("utf-8"))["id"] == 99

        req_sse = urllib.request.Request(
            base,
            data=json.dumps({"jsonrpc": "2.0", "id": 100, "method": "initialize"}).encode("utf-8"),
            method="POST",
            headers={**hdrs, "Accept": "text/event-stream"},
        )
        with urllib.request.urlopen(req_sse, timeout=5) as resp:
            body = resp.read().decode("utf-8")
            assert "event: message" in body and '"id": 100' in body

        req_notif = urllib.request.Request(
            base,
            data=json.dumps({"jsonrpc": "2.0", "method": "initialize"}).encode("utf-8"),
            method="POST",
            headers=hdrs,
        )
        with urllib.request.urlopen(req_notif, timeout=5) as resp:
            assert resp.status == 202
    finally:
        http_srv.stop()


def test_v169_runtime_enhancers_spill_condenser_brackets_and_bypass(tmp_path: Path) -> None:
    spill = SpillToDiskMiddleware(spill_dir=str(tmp_path / "spills"), max_inline_chars=100)
    short = spill.process_output("read_file", "hello")
    assert short["spilled"] is False and short["content"] == "hello"

    big_text = "A" * 120 + "MIDDLE_PAYLOAD" + "Z" * 120
    spilled = spill.process_output("run", big_text)
    assert spilled["spilled"] is True and spilled["spill_id"]
    assert "MIDDLE_PAYLOAD" in spill.read_chunk(spilled["spill_id"], offset=115, limit=30)
    with pytest.raises(FileNotFoundError):
        spill.read_chunk("does_not_exist")

    breaker = RepeatToolLoopBreaker(window_size=6, max_identical_calls=3)
    assert breaker.record_and_check("read_file", {"f": "a.py"}) == (True, 1)
    assert breaker.record_and_check("read_file", {"f": "a.py"}) == (True, 2)
    with pytest.raises(RepeatToolLoopError):
        breaker.record_and_check("read_file", {"f": "a.py"})

    cond = AmortizedContextCondenser(head_keep=2, tail_keep=2, max_total_chars=80)
    small = [{"role": "user", "content": "hi"}]
    assert cond.condense(small) == small
    large = [{"role": "user", "content": f"msg-{i}-" + ("x" * 30)} for i in range(8)]
    condensed = cond.condense(large)
    assert len(condensed) == 5 and condensed[2]["condensed_count"] == 4

    syn = SynapseContextBracketEngine(max_context_tokens=100_000)
    assert syn.evaluate_bracket(10_000)["bracket"] == ContextBracket.FRESH
    assert syn.evaluate_bracket(50_000)["bracket"] == ContextBracket.MODERATE
    assert syn.evaluate_bracket(70_000)["bracket"] == ContextBracket.DEPLETED
    assert syn.evaluate_bracket(90_000)["bracket"] == ContextBracket.CRITICAL

    ev = SymbolicPreLLMBypass.evaluate("(2 ** 10 + 512) // 4 - (-3)")
    assert ev is not None and ev["bypassed"] is True and ev["result"] == 387
    assert SymbolicPreLLMBypass.evaluate("6 | 1 & 3 ^ 2") is not None
    assert SymbolicPreLLMBypass.evaluate("explain quantum gravity") is None
    assert SymbolicPreLLMBypass.evaluate("") is None


def test_v169_offloader_code_and_synth_ops_end_to_end(tmp_path: Path) -> None:
    ws = tmp_path / "off_ws"
    ws.mkdir()
    (ws / "readme.md").write_text("# Title\n## Section\nBody\n", encoding="utf-8")
    (ws / "data.csv").write_text("id,name,val\n1,a,10\n2,b,20\n", encoding="utf-8")
    (ws / "data.json").write_text(json.dumps([{"id": 1, "k": "v"}]), encoding="utf-8")
    (ws / "data.jsonl").write_text('{"id": 1}\n{"id": 2}\n', encoding="utf-8")
    (ws / "page.html").write_text("<html><body><h1>Hi</h1><script>x=1</script><p>World</p></body></html>", encoding="utf-8")
    (ws / "mod.py").write_text("def add(x: int, y: int) -> int:\n    return x + y\n\nclass Box:\n    pass\n", encoding="utf-8")
    (ws / "mod_v2.py").write_text("def add(x: int, y: int) -> int:\n    return x + y + 1\n\ndef extra() -> int:\n    return 0\n", encoding="utf-8")
    (ws / "app.ts").write_text("export function greet(name: string): string { return name; }\n", encoding="utf-8")
    (ws / "requirements.txt").write_text("# comment\npytest>=7.0\n", encoding="utf-8")
    (ws / "package.json").write_text(json.dumps({"dependencies": {"zod": "^3.0"}, "devDependencies": {"vitest": "^1.0"}}), encoding="utf-8")
    (ws / "openapi.json").write_text(
        json.dumps(
            {
                "components": {"schemas": {"User": {"required": ["id"], "properties": {"id": {"type": "integer"}, "email": {"type": "string"}}}}},
                "paths": {"/users": {"get": {"operationId": "list_users"}, "post": {"operationId": "create_user"}}},
            }
        ),
        encoding="utf-8",
    )
    (ws / "schema.sql").write_text("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER);\n", encoding="utf-8")

    # Document extraction across formats
    assert DeterministicTaskOffloader.extract_document_structured(ws, file_path="readme.md")["format"] == "md"
    assert DeterministicTaskOffloader.extract_document_structured(ws, file_path="data.csv")["row_count"] == 2
    assert DeterministicTaskOffloader.extract_document_structured(ws, file_path="data.json")["format"] == "json"
    assert DeterministicTaskOffloader.extract_document_structured(ws, file_path="data.jsonl")["format"] == "jsonl"
    assert DeterministicTaskOffloader.extract_document_structured(ws, file_path="page.html")["headings"] == ["Hi"]
    assert DeterministicTaskOffloader.extract_document_structured(ws, file_path="missing.md")["ok"] is False

    # Polyglot outline, replace_function_body, structural_diff, pytest skeleton, codegen
    assert DeterministicTaskOffloader.polyglot_outline(ws, file_path="mod.py")["symbol_count"] >= 2
    assert DeterministicTaskOffloader.polyglot_outline(ws, file_path="app.ts")["ok"] is True
    assert DeterministicTaskOffloader.replace_function_body(ws, file_path="mod.py", func_name="add", new_code="return x + y + 0")["ok"] is True
    assert DeterministicTaskOffloader.replace_function_body(ws, file_path="mod.py", func_name="add", new_code="def add(x: int, y: int) -> int:\n    return x + y")["ok"] is True
    assert DeterministicTaskOffloader.replace_function_body(ws, file_path="mod.py", func_name="add", new_code="def add(:\n    pass")["ok"] is False
    assert DeterministicTaskOffloader.replace_function_body(ws, file_path="mod.py", func_name="missing", new_code="pass")["ok"] is False

    # Pytest parser & constraint AST evaluator
    parsed_pt = DeterministicTaskOffloader.parse_pytest_output("____ test_foo ____\napp.py:10: in test_foo\nE   AssertionError: 1 != 2\n")
    assert parsed_pt["failure_count"] == 1 and parsed_pt["failures"][0]["test"] == "test_foo"
    assert DeterministicTaskOffloader.pytest_failure_diagnoser(ws, raw_output="1 passed")["ok"] is True
    assert DeterministicTaskOffloader._eval_constraint_ast(ast.parse("x + y == 10 and not (x < 0) or y == 5", mode="eval"), {"x": 4, "y": 6}) is True
    assert DeterministicTaskOffloader._eval_constraint_ast(ast.parse("-x + +y", mode="eval"), {"x": 2, "y": 5}) == 3

    # OpenAPI, SQL DAO, OS SQL, Data SQL, SBOM, Diff, Skeleton, Edge Fuzz
    oa = DeterministicTaskOffloader.codegen_from_openapi(ws, spec_path="openapi.json", write_to="gen_api.py")
    assert oa["ok"] is True and oa["operations_count"] == 2 and (ws / "gen_api.py").is_file()
    sq = DeterministicTaskOffloader.codegen_sql_to_python(ws, schema_path="schema.sql", write_to="gen_dao.py")
    assert sq["ok"] is True and "items" in sq["tables"] and (ws / "gen_dao.py").is_file()
    assert DeterministicTaskOffloader.os_sql_query(ws, sql="SELECT path FROM files LIMIT 5")["ok"] is True
    assert DeterministicTaskOffloader.os_sql_query(ws, sql="DROP TABLE files")["ok"] is False
    assert DeterministicTaskOffloader.data_sql_query(ws, file_path="data.csv", sql="SELECT name FROM data ORDER BY id")["row_count"] == 2
    assert DeterministicTaskOffloader.data_sql_query(ws, file_path="data.json", sql="SELECT id FROM data")["row_count"] == 1
    assert DeterministicTaskOffloader.data_sql_query(ws, file_path="data.jsonl", sql="SELECT id FROM data")["row_count"] == 2
    assert DeterministicTaskOffloader.data_sql_query(ws, file_path="data.csv", sql="DELETE FROM data")["ok"] is False
    assert "requirements.txt" in DeterministicTaskOffloader.sbom_and_deps_audit(ws)["manifests_found"]
    diff_res = DeterministicTaskOffloader.structural_diff(ws, file_a="mod.py", file_b="mod_v2.py")
    assert diff_res["ok"] is True and "fn:extra" in diff_res["added_symbols"]
    skel = DeterministicTaskOffloader.generate_pytest_skeleton(ws, module_path="mod.py", write_to="test_mod_gen.py")
    assert skel["ok"] is True and "add" in skel["functions_found"] and (ws / "test_mod_gen.py").is_file()
    fuzz = DeterministicTaskOffloader.property_edge_fuzz(ws, module_path="mod.py", func_name="add")
    assert fuzz["ok"] is True and fuzz["cases_tested"] >= 10
    assert DeterministicTaskOffloader.structural_search_replace(ws, symbol_or_pattern="Box", target="mod.py")["hit_count"] >= 1
    assert DeterministicTaskOffloader.libcst_safe_codemod(ws, file_path="mod.py", symbol_old="Box", symbol_new="BoxV2")["ok"] is True


def test_v169_matrix_rails_code_git_data_full_sweep(tmp_path: Path) -> None:
    ws = tmp_path / "matrix_ws"
    ws.mkdir()
    (ws / "sample.py").write_text(
        '"""Doc."""\nimport sys\nimport os\n\n'
        "def helper(a=[]):\n    try:\n        x = 42 + 42\n        return x\n    except:\n        pass\n\n"
        "def caller(n):\n    if n > 0 and n < 10:\n        return helper()\n    return 0\n\n"
        "def unused_fn():\n    return 42\n",
        encoding="utf-8",
    )
    (ws / "sample_v2.py").write_text("def caller(n, extra):\n    return n + extra\n", encoding="utf-8")
    (ws / "a.py").write_text("import b\n", encoding="utf-8")
    (ws / "b.py").write_text("import a\n", encoding="utf-8")
    (ws / ".gitignore").write_text("__pycache__\n.env\n.venv\n", encoding="utf-8")
    (ws / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge\n", encoding="utf-8")
    (ws / "Makefile").write_text(".PHONY: test\ntest:\n\tpytest\nbuild:\n\tpython -m build\n", encoding="utf-8")
    (ws / "Dockerfile").write_text("FROM python:3.11-slim\nUSER app\n", encoding="utf-8")
    (ws / ".env.example").write_text("A=1\nB=2\n", encoding="utf-8")
    (ws / ".env").write_text("A=1\n", encoding="utf-8")
    (ws / ".github" / "workflows").mkdir(parents=True)
    (ws / ".github" / "workflows" / "ci.yml").write_text("name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
    (ws / "sample.toml").write_text('[pkg]\nname = "demo"\n', encoding="utf-8")

    db_p = ws / "demo.db"
    conn = sqlite3.connect(str(db_p))
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
    conn.execute("INSERT INTO items VALUES (1, 'ok')")
    conn.commit()
    conn.close()

    zp = ws / "ok.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("safe/a.txt", "hello")
    tp = ws / "ok.tar"
    with tarfile.open(tp, "w") as tf:
        info = tarfile.TarInfo("safe/b.txt")
        data_b = b"hi"
        info.size = len(data_b)
        tf.addfile(info, io.BytesIO(data_b))

    subprocess.run(["git", "-C", str(ws), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(ws), "config", "user.name", "T"], check=True)
    subprocess.run(["git", "-C", str(ws), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(ws), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(ws), "commit", "-q", "-m", "feat: initial"], check=True)

    assert execute_code_git_data("dead_code_detector", ws, ".", {})["unused_count"] >= 1  # type: ignore[index]
    assert execute_code_git_data("cyclomatic_complexity_audit", ws, ".", {})["functions_analyzed"] >= 3  # type: ignore[index]
    assert execute_code_git_data("circular_import_detector", ws, ".", {})["cycle_count"] >= 1  # type: ignore[index]
    assert execute_code_git_data("docstring_coverage_audit", ws, ".", {})["total_symbols"] >= 3  # type: ignore[index]
    assert execute_code_git_data("unused_import_cleaner", ws, "sample.py", {"apply": True})["cleaned_files"] == ["sample.py"]  # type: ignore[index]
    assert execute_code_git_data("sort_imports_deterministic", ws, ".", {"apply": True})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("type_stub_generator", ws, "sample.py", {"write_to": "sample.pyi"})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("call_graph_extractor", ws, "sample.py", {})["function_count"] >= 2  # type: ignore[index]
    assert execute_code_git_data("exception_anti_pattern_scan", ws, "sample.py", {})["issue_count"] >= 2  # type: ignore[index]
    assert execute_code_git_data("constant_folding_optimizer", ws, ".", {"expression": "10 + 20 * 3"})["folded_value"] == 70  # type: ignore[index]
    assert execute_code_git_data("json_to_dataclass_codegen", ws, ".", {"data": {"id": 1, "tag": "x"}})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("regex_safety_redos_audit", ws, ".", {"pattern": "(a+)+$"})["redos_risk"] is True  # type: ignore[index]
    assert execute_code_git_data("regex_safety_redos_audit", ws, ".", {})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("magic_number_extractor", ws, "sample.py", {})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("api_surface_diff", ws, ".", {"file_a": "sample.py", "file_b": "sample_v2.py"})["ok"] is False  # type: ignore[index]
    assert execute_code_git_data("git_conflict_scanner", ws, ".", {})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("git_changelog_generator", ws, ".", {})["features"] >= 1  # type: ignore[index]
    assert execute_code_git_data("git_blame_hotspot_analysis", ws, ".", {})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("git_large_file_auditor", ws, ".", {"max_bytes": 10_000_000})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("github_actions_validator", ws, ".", {})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("dockerfile_linter", ws, ".", {})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("dotenv_schema_validator", ws, ".", {})["missing_keys"] == ["B"]  # type: ignore[index]
    assert execute_code_git_data("semver_bump_calculator", ws, ".", {"current_version": "1.2.3", "commits": ["feat!: break"]})["next_version"] == "2.0.0"  # type: ignore[index]
    assert execute_code_git_data("semver_bump_calculator", ws, ".", {"current_version": "1.2.3", "commits": ["fix: tiny"]})["next_version"] == "1.2.4"  # type: ignore[index]
    assert execute_code_git_data("gitignore_hygiene_auditor", ws, ".", {})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("license_compatibility_auditor", ws, ".", {})["license"] == "MIT"  # type: ignore[index]
    assert "test" in execute_code_git_data("makefile_task_extractor", ws, ".", {})["targets"]  # type: ignore[index]
    assert execute_code_git_data("csv_schema_and_stats", ws, ".", {"csv_text": "k,v\na,1\nb,3\n"})["columns"]["v"]["mean"] == 2.0  # type: ignore[index]
    assert execute_code_git_data("json_schema_validator", ws, ".", {"schema": {"required": ["a"], "properties": {"a": {"type": "integer"}}}, "data": {"a": "bad"}})["valid"] is False  # type: ignore[index]
    assert execute_code_git_data("json_to_csv_converter", ws, ".", {"records": [{"a": 1, "b": 2}]})["row_count"] == 1  # type: ignore[index]
    assert execute_code_git_data("csv_to_json_converter", ws, ".", {"csv_text": "a,b\n1,2\n"})["row_count"] == 1  # type: ignore[index]
    assert "demo" in execute_code_git_data("yaml_toml_json_transpiler", ws, ".", {"file_path": "sample.toml"})["json"]  # type: ignore[index]
    assert execute_code_git_data("sqlite_schema_inspector", ws, "demo.db", {})["table_count"] == 1  # type: ignore[index]
    assert execute_code_git_data("sqlite_vacuum_and_integrity", ws, "demo.db", {})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("jsonl_stream_deduplicator", ws, ".", {"lines": ['{"a":1}', '{"a":1}', '{"a":2}']})["duplicates_removed"] == 1  # type: ignore[index]
    assert execute_code_git_data("parquet_arrow_inspector", ws, ".", {})["ok"] is True  # type: ignore[index]
    assert execute_code_git_data("text_diff_unified", ws, ".", {"text_a": "a\nb\n", "text_b": "a\nc\n"})["similarity_ratio"] < 1.0  # type: ignore[index]
    assert execute_code_git_data("archive_manifest_inspector", ws, "ok.zip", {})["entry_count"] == 1  # type: ignore[index]
    assert execute_code_git_data("archive_manifest_inspector", ws, "ok.tar", {})["entry_count"] == 1  # type: ignore[index]
    assert execute_code_git_data("checksum_manifest_generator", ws, "sample.py", {})["file_count"] == 1  # type: ignore[index]
    assert execute_code_git_data("nonexistent_rail", ws, ".", {}) is None


def test_v169_alpha_c13_stateful_selection_and_anti_goodhart(tmp_path: Path) -> None:
    contract = AcceptanceContract(
        contract_id="c-169",
        version="1.0",
        requirements={"r1": "must pass"},
        invariants=["zero regressions"],
        non_functional_goals={"p95_s": 5.0},
        prohibited_operations=["rm -rf /"],
        budget_tokens=100_000,
        budget_time_s=60.0,
        rollback_plan="git revert",
        gates={
            "g_req": GateSpec("g_req", GateRequirement.REQUIRED, "required gate"),
            "g_opt": GateSpec("g_opt", GateRequirement.OPTIONAL, "optional gate"),
            "g_na": GateSpec("g_na", GateRequirement.N_A_ALLOWED, "na allowed"),
        },
        rubric_weights={"q": 1.0},
    )
    assert len(contract.sha256_hash) == 64
    assert contract.validate_gate_assignment("g_req", GateStatus.PASS) == GateStatus.PASS
    assert contract.validate_gate_assignment("g_na", GateStatus.NOT_APPLICABLE) == GateStatus.NOT_APPLICABLE
    with pytest.raises(ContractIntegrityError):
        contract.validate_gate_assignment("g_req", GateStatus.NOT_APPLICABLE)
    with pytest.raises(ContractIntegrityError):
        contract.validate_gate_assignment("g_req", GateStatus.UNKNOWN)
    with pytest.raises(ContractIntegrityError):
        contract.validate_gate_assignment("g_opt", GateStatus.NOT_APPLICABLE)
    with pytest.raises(ContractIntegrityError):
        contract.validate_gate_assignment("unknown", GateStatus.PASS)

    ledger = StatefulSelectionLedger(tmp_path / "sel.db")
    ledger.register_family("fam1", comparison_budget=2, family_alpha=0.05)
    s1 = ledger.allocate_slot("fam1", "base", "cand1", "plan_h")
    s2 = ledger.allocate_slot("fam1", "base", "cand2", "plan_h")
    with pytest.raises(SelectionBudgetExhaustedError):
        ledger.allocate_slot("fam1", "base", "cand3", "plan_h")
    with pytest.raises(ValueError):
        ledger.record_outcome(s1, {"q": float("nan")})
    with pytest.raises(ValueError):
        ledger.record_outcome(s1, {"ok": "true"})
    ledger.record_outcome(s1, {"q": 0.9}, p_value=0.01)
    ledger.record_outcome(s2, {"q": 0.8}, p_value=0.20)
    hb = ledger.compute_holm_bonferroni("fam1")
    assert hb["m"] == 2 and hb["results"][0]["statistically_significant"] is True and hb["results"][1]["statistically_significant"] is False

    disc = Discovery100LineageEngine(max_lineages=2)
    c1 = LineageCandidate("c1", "o/r1", "o/r1", "v1", "eval", "MIT", False, 30, 25, 15, 8, 25, 18, 15, 15, 8)
    c1_dup = LineageCandidate("c1_dup", "o/r1-fork", "o/r1", "v1", "eval", "MIT", True, 20, 20, 10, 5, 20, 10, 10, 10, 5)
    c1_up = LineageCandidate("c1_up", "o/r1-v2", "o/r1", "v2", "eval", "MIT", False, 38, 28, 18, 9, 28, 19, 18, 18, 9)
    c2 = LineageCandidate("c2", "o/r2", "o/r2", "v1", "eval", "MIT", False, 30, 25, 15, 8, 25, 18, 15, 15, 8)
    c3 = LineageCandidate("c3", "o/r3", "o/r3", "v1", "eval", "MIT", False, 30, 25, 15, 8, 25, 18, 15, 15, 8)
    assert disc.ingest_candidate(c1)["admitted"] is True
    assert disc.ingest_candidate(c1_dup)["admitted"] is False
    assert disc.ingest_candidate(c1_up)["admitted"] is True and disc.ingest_candidate(c2)["admitted"] is True
    assert disc.ingest_candidate(c3)["admitted"] is False
    assert disc.active_lineage_count == 2
    assert disc.sample_discarded_false_negative_rate({"c3"}) == 0.5

    crm = ClusterAwareRolloutManager()
    assert crm.aggregate_cluster_level()["cluster_count"] == 0
    crm.record_rollout(ClusterRolloutMetrics("cl1", 1, 0.8, 0, 0.1, 100.0, 1, 1000))
    crm.record_rollout(ClusterRolloutMetrics("cl1", 2, 1.0, 0, 0.1, 200.0, 1, 2000))
    crm.record_rollout(ClusterRolloutMetrics("cl2", 1, 0.7, 1, 0.2, 300.0, 2, 3000))
    agg = crm.aggregate_cluster_level()
    assert agg["cluster_count"] == 2 and abs(agg["mean_q"] - 0.8) < 1e-6

    prom = AntiGoodhartPromoter()
    base_m = {"mean_q": 0.80, "total_f": 0, "mean_cost": 1.0, "mean_latency": 100.0}
    assert prom.evaluate_promotion(base_m, base_m, gates_passed=False)["verdict"] == PromotionVerdict.REJECTED
    assert prom.evaluate_promotion(base_m, {**base_m, "total_f": 1}, gates_passed=True)["verdict"] == PromotionVerdict.REJECTED
    assert prom.evaluate_promotion(base_m, {**base_m, "mean_q": 0.81, "mean_cost": 1.1}, gates_passed=True)["verdict"] == PromotionVerdict.REJECTED
    assert prom.evaluate_promotion(base_m, {**base_m, "mean_q": 0.90, "mean_cost": 1.5}, gates_passed=True)["verdict"] == PromotionVerdict.RESOURCE_TRADEOFF_REVIEW
    assert prom.evaluate_promotion(base_m, {**base_m, "mean_q": 0.90, "mean_cost": 1.1}, gates_passed=True)["verdict"] == PromotionVerdict.PROMOTED
    assert prom.evaluate_promotion(base_m, {**base_m, "mean_q": 0.70, "mean_cost": 0.5}, gates_passed=True)["verdict"] == PromotionVerdict.REJECTED
    assert prom.evaluate_promotion(base_m, {**base_m, "mean_q": 0.80, "mean_cost": 0.98}, gates_passed=True)["verdict"] == PromotionVerdict.REJECTED
    assert prom.evaluate_promotion(base_m, {**base_m, "mean_q": 0.80, "mean_cost": 0.70}, gates_passed=True)["verdict"] == PromotionVerdict.PROMOTED

    assert BenchmarkSanityOracle.verify_benchmark(lambda x: x == "good", "good", ["bad1", "bad2"])["mutants_rejected_count"] == 2
    with pytest.raises(InvalidEvalError):
        BenchmarkSanityOracle.verify_benchmark(lambda _: False, "good", ["bad"])
    with pytest.raises(InvalidEvalError):
        BenchmarkSanityOracle.verify_benchmark(lambda _: True, "good", ["bad"])
    div = AGIASIDivergenceEngine.analyze_change("convergence nudges", "cuts turn waste", "check premature finish risk")
    assert div["experiment_id"].startswith("EXP_")


def test_v169_matrix_rails_web_sec_and_math_sweep(tmp_path: Path) -> None:
    import base64

    ws = tmp_path / "websec_ws"
    ws.mkdir()
    sample_html = (
        '<html><head><title>Demo</title><meta property="og:title" content="OGDemo"></head>'
        '<body><h1>Hello</h1><script>evil()</script><p>World</p>'
        '<ul><li>One</li></ul>'
        '<table><tr><th>K</th><th>V</th></tr><tr><td>a</td><td>1</td></tr></table>'
        '<button data-testid="btn-go">Go</button><input id="u" /><a name="lnk" href="/x" aria-label="Home">H</a>'
        '</body></html>'
    )
    assert "Hello" in execute_web_win_sec("html_to_clean_markdown", ws, ".", {"html": sample_html})["markdown"]  # type: ignore[index]
    assert execute_web_win_sec("html_table_to_json", ws, ".", {"html": sample_html})["row_count"] == 2  # type: ignore[index]
    assert execute_web_win_sec("html_meta_opengraph_extractor", ws, ".", {"html": sample_html})["title"] == "Demo"  # type: ignore[index]
    assert execute_web_win_sec("sitemap_robots_parser", ws, ".", {"content": "Disallow: /admin\n<loc>https://ex.com/</loc>"})["disallow_rules"] == ["/admin"]  # type: ignore[index]
    assert "utm_" not in execute_web_win_sec("url_normalizer_and_deparam", ws, ".", {"url": "https://EX.com/p?utm_source=x&id=7"})["normalized"]  # type: ignore[index]
    assert len(execute_web_win_sec("css_selector_locator_gen", ws, ".", {"html": sample_html})["selectors"]) == 3  # type: ignore[index]
    assert execute_web_win_sec("accessibility_aria_tree_dump", ws, ".", {"html": sample_html})["aria_node_count"] >= 2  # type: ignore[index]
    assert execute_web_win_sec("har_network_analyzer", ws, ".", {"har": {"log": {"entries": [{"response": {"status": 200}}, {"response": {"status": 500}}]}}})["error_requests"] == 1  # type: ignore[index]
    assert execute_web_win_sec("pdf_type_classifier", ws, ".", {"pdf_bytes": b"%PDF-1.4\n/Type /Page /Font"})["classification"] == "text_native"  # type: ignore[index]
    assert execute_web_win_sec("markdown_toc_and_links_audit", ws, ".", {"markdown": "# H1\n[x](https://ex.com)\n"})["link_count"] == 1  # type: ignore[index]
    assert execute_web_win_sec("rss_atom_feed_parser", ws, ".", {})["item_count"] == 1  # type: ignore[index]
    assert execute_web_win_sec("win_temp_hygiene_analyzer", ws, ".", {})["ok"] is True  # type: ignore[index]
    assert execute_web_win_sec("win_power_and_battery_probe", ws, ".", {})["cpu_count"] >= 1  # type: ignore[index]
    assert execute_web_win_sec("win_dns_and_hosts_audit", ws, ".", {})["ok"] is True  # type: ignore[index]

    h_b64 = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
    p_b64 = base64.urlsafe_b64encode(b'{"sub":"u1"}').decode().rstrip("=")
    assert execute_web_win_sec("jwt_token_inspector", ws, ".", {"token": f"{h_b64}.{p_b64}.sig"})["payload"]["sub"] == "u1"  # type: ignore[index]
    assert execute_web_win_sec("jwt_token_inspector", ws, ".", {"token": "invalid"})["ok"] is False  # type: ignore[index]
    assert execute_web_win_sec("tls_certificate_inspector", ws, ".", {})["ok"] is True  # type: ignore[index]
    assert execute_web_win_sec("secret_entropy_scanner", ws, ".", {"text": "token=aB3$kL9mN2pQ5rS8tU1vW4xY7zZ0"})["ok"] is False  # type: ignore[index]
    assert "[REDACTED_EMAIL]" in execute_web_win_sec("pii_redaction_rail", ws, ".", {"text": "mail a@b.com"})["redacted_text"]  # type: ignore[index]
    assert execute_web_win_sec("cron_expression_evaluator", ws, ".", {"cron": "0 4 * * *"})["ok"] is True  # type: ignore[index]
    assert execute_web_win_sec("math_symbolic_evaluator", ws, ".", {"values": [2, 4, 6]})["mean"] == 4.0  # type: ignore[index]
    assert execute_web_win_sec("financial_irr_npv_calculator", ws, ".", {"discount_rate": "0.10", "cashflows": ["-100", "110"]})["ok"] is True  # type: ignore[index]
    assert execute_web_win_sec("rbac_policy_simulator", ws, ".", {"role": "admin", "action": "delete"})["allowed"] is True  # type: ignore[index]
    assert execute_web_win_sec("sandbox_escape_auditor", ws, ".", {"code": "open('/etc/passwd')"})["ok"] is False  # type: ignore[index]
    assert execute_web_win_sec("deterministic_batch_pipeline", ws, ".", {"steps": [{"rail": "cron_expression_evaluator", "params": {"cron": "* * * * *"}}]}, execute_rail_fn=DeterministicTaskOffloader.execute_rail)["ok"] is True  # type: ignore[index]

    ver_parts = tuple(int(x) for x in am_ua.__version__.split(".")[:2])
    assert ver_parts >= (16, 9), am_ua.__version__
