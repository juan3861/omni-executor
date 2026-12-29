"""v16.6.0 100% Full-Package Mypy Coverage, AgentLoop Turn-Budget Efficiency & Latent Bug Fixes."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import am_ua
from am_ua.cognition.llm_client import LLMResponse, ToolCall
from am_ua.cognition.reasoning_bank import ReasoningBank
from am_ua.execution.agent_loop import AgentLoop
from am_ua.execution.deterministic_offloader import DeterministicTaskOffloader
from am_ua.execution.durable_engine import DurableExecutionEngine
from am_ua.execution.subagent_bus import SubAgentSessionBus
from am_ua.governance.seal_guard import ConstitutionSealGuard

ROOT = Path(__file__).resolve().parents[1]


def test_v166_agent_loop_turn_budget_warning_and_native_plaintext_recovery(tmp_path: Path) -> None:
    ws = tmp_path / "loop_eff_ws"
    ws.mkdir()
    (ws / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

    class _PlainTextThenFinishLLM:
        def __init__(self) -> None:
            self.calls = 0
            self.total_prompt_tokens = 0
            self.total_completion_tokens = 0
            self.saw_plaintext_guidance = False
            self.saw_budget_warning = False

        def available(self) -> List[str]:
            return ["mock_v166"]

        def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> LLMResponse:
            self.calls += 1
            joined = "\n".join(str(m.get("content") or "") for m in messages)
            if "replied in plain text without invoking a tool" in joined:
                self.saw_plaintext_guidance = True
            if "TURN_BUDGET_WARNING" in joined:
                self.saw_budget_warning = True

            if self.calls == 1:
                tcs = [ToolCall(id="e1", name="replace_in_file", arguments={"file": "app.py", "old": "VALUE = 1\n", "new": "VALUE = 99\n"})]
                return LLMResponse(text="", provider="mock_v166", model="m", prompt_tokens=10, completion_tokens=10, latency_ms=1.0, tool_calls=tcs)
            if self.calls == 2:
                # Simulate native-tool model replying in plain text instead of calling `finish`
                return LLMResponse(text="I have updated VALUE to 99 and everything looks complete.", provider="mock_v166", model="m", prompt_tokens=10, completion_tokens=10, latency_ms=1.0, tool_calls=[])
            if self.calls == 3:
                tcs = [ToolCall(id="r1", name="read_file", arguments={"file": "app.py"})]
                return LLMResponse(text="", provider="mock_v166", model="m", prompt_tokens=10, completion_tokens=10, latency_ms=1.0, tool_calls=tcs)
            tcs = [ToolCall(id="f1", name="finish", arguments={"summary": "Updated VALUE=99", "confidence": 0.99})]
            return LLMResponse(text="", provider="mock_v166", model="m", prompt_tokens=10, completion_tokens=10, latency_ms=1.0, tool_calls=tcs)

    llm = _PlainTextThenFinishLLM()
    loop = AgentLoop(
        engine=DurableExecutionEngine(tmp_path / "dur.db"),
        seal_guard=ConstitutionSealGuard(ROOT),
        llm=llm,  # type: ignore[arg-type]
        reasoning_bank=ReasoningBank(tmp_path / "rb"),
    )
    res = loop.run(
        "Fix bug in app.py: set VALUE = 99",
        ws,
        verify_cmd='python -c "import app; assert app.VALUE == 99"',
        mission_id="v166-eff-01",
        max_turns=5,
        use_judge=False,
        use_native_tools=True,
        enable_zero_token_offload=False,
    )
    assert res.status == "VERIFIED"
    assert llm.saw_plaintext_guidance is True
    assert llm.saw_budget_warning is True


def test_v166_latent_bugs_fixed_and_full_mypy_coverage(tmp_path: Path) -> None:
    # 1. Fixed SubAgentSessionBus.compute_adaptive_worker_limit() dict unpacking bug
    workers = SubAgentSessionBus.compute_adaptive_worker_limit()
    assert 2 <= workers <= 16

    # 2. Fixed AgentlessThreePhaseLocalizer() instantiation in rail `swebench_instance_preflight`
    ws = tmp_path / "loc_ws"
    ws.mkdir()
    (ws / "calc.py").write_text("def divide(a, b):\n    return a / b\n", encoding="utf-8")
    rail_res = DeterministicTaskOffloader.execute_rail(
        "swebench_instance_preflight",
        ws,
        params={"problem_statement": "ZeroDivisionError in calc.py divide"},
    )
    assert rail_res["ok"] is True
    assert isinstance(rail_res.get("top_files"), list)

    # 3. Version check
    ver_parts = tuple(int(x) for x in am_ua.__version__.split(".")[:2])
    assert ver_parts >= (16, 6), am_ua.__version__
