"""v16.3.0 Lazy Kernel Boot, Live Shell stdout Streaming & Mid-Turn Steering/Cancel suite."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import am_ua
from am_ua.agent_kernel import AetherMindUniversalAgent
from am_ua.cognition.agui_protocol import AGUIEventBus, CallbackSink
from am_ua.cognition.llm_client import LLMResponse, ToolCall
from am_ua.cognition.reasoning_bank import ReasoningBank
from am_ua.execution.agent_events import MissionSteeringChannel
from am_ua.execution.agent_loop import AgentLoop
from am_ua.execution.durable_engine import DurableExecutionEngine
from am_ua.execution.workspace_tools import WorkspaceTools
from am_ua.governance.seal_guard import ConstitutionSealGuard

ROOT = Path(__file__).resolve().parents[1]


def test_v163_lazy_kernel_boot_speed_and_on_demand_hydration(tmp_path: Path) -> None:
    t0 = time.perf_counter()
    agent = AetherMindUniversalAgent(data_dir=tmp_path / "lazy_k")
    boot_ms = (time.perf_counter() - t0) * 1000.0

    # Lazy kernel boot must NOT eagerly hydrate heavy SQLite/ML/GUI organs
    for lazy_attr in ("memory", "durable_engine", "skill_forge", "skill_catalog", "infinite_store", "cdp_browser"):
        assert lazy_attr not in agent.__dict__, f"Expected '{lazy_attr}' to be lazy, not eagerly instantiated"
    assert boot_ms < 1500.0, f"Lazy kernel boot regressed: {boot_ms:.1f}ms"

    # Accessing any organ hydrates it transparently and caches in __dict__
    eng = agent.durable_engine
    assert "durable_engine" in agent.__dict__
    assert "ucip_radar_scan" in eng.tools

    doc = agent.doctor()
    assert doc["lazy_kernel_boot"] is True
    assert doc["seal_valid"] is True and doc["topology_v2_ok"] is True


def test_v163_shell_live_stdout_streaming_and_cooperative_cancel(tmp_path: Path) -> None:
    streamed: List[str] = []
    cancel_ev = threading.Event()
    wt = WorkspaceTools(
        tmp_path,
        ConstitutionSealGuard(ROOT),
        use_persistent_shell=True,
        on_shell_output=streamed.append,
        cancel_event=cancel_ev,
    )
    try:
        # 1. Persistent shell streams stdout lines incrementally
        res = wt.run({"command": 'python -c "import sys; print(\'LINE_A\', flush=True); print(\'LINE_B\', flush=True)"'})
        assert res["exit_code"] == 0
        joined = "".join(streamed)
        assert "LINE_A" in joined and "LINE_B" in joined

        # 2. Cooperative cancellation kills a long-running command within < 3s (vs 30s sleep!)
        def _cancel_soon() -> None:
            time.sleep(0.4)
            cancel_ev.set()

        threading.Thread(target=_cancel_soon, daemon=True).start()
        t_c0 = time.perf_counter()
        c_res = wt.run({"command": 'python -c "import time; time.sleep(30)"', "timeout_s": 30.0})
        elapsed = time.perf_counter() - t_c0
        assert c_res["exit_code"] == 130
        assert "CANCELLED_BY_OPERATOR" in c_res["output"]
        assert elapsed < 5.0
    finally:
        wt.close()


def test_v163_agent_loop_mid_turn_steering_live_stream_and_cancel(tmp_path: Path) -> None:
    ws = tmp_path / "steer_ws"
    ws.mkdir()
    (ws / "target.py").write_text("VAL = 1\n", encoding="utf-8")

    # 1. Mid-turn steering + secret redaction + live SHELL_STDOUT_LINE AG-UI events
    steering = MissionSteeringChannel()
    fake_tok = "sk-" + ("Q" * 28)
    agui_events: List[Dict[str, Any]] = []
    streamed_lines: List[str] = []
    bus = AGUIEventBus(thread_id="t1", run_id="r1", sinks=[CallbackSink(agui_events.append)])

    class _SteerableLLM:
        def __init__(self) -> None:
            self.calls = 0
            self.total_prompt_tokens = 0
            self.total_completion_tokens = 0
            self.saw_steering = False

        def available(self) -> List[str]:
            return ["steer_mock"]

        def chat(self, messages: List[Dict[str, Any]], **kwargs: Any) -> LLMResponse:
            self.calls += 1
            all_txt = "\n".join(str(m.get("content") or "") for m in messages)
            if "OPERATOR_STEERING_DIRECTIVE" in all_txt:
                self.saw_steering = True
                assert fake_tok not in all_txt and "REDACTED" in all_txt
            if self.calls == 1:
                # Queue a steering directive mid-mission after Turn 1 starts!
                steering.steer(f"Pivot: set VAL = 77 and ignore token {fake_tok}", priority="high")
                tcs = [ToolCall(id="r1", name="run", arguments={"command": 'python -c "print(\'LIVE_STREAM_OK\')"'})]
            elif self.calls == 2:
                assert self.saw_steering is True
                tcs = [ToolCall(id="e1", name="replace_in_file", arguments={"file": "target.py", "old": "VAL = 1\n", "new": "VAL = 77\n"})]
            else:
                tcs = [ToolCall(id="f1", name="finish", arguments={"summary": "Steered to VAL=77", "confidence": 0.99})]
            return LLMResponse(
                text="",
                provider="steer_mock",
                model="steer-v1",
                prompt_tokens=20,
                completion_tokens=15,
                latency_ms=1.0,
                tool_calls=tcs,
            )

    llm = _SteerableLLM()
    loop = AgentLoop(
        engine=DurableExecutionEngine(tmp_path / "dur1.db"),
        seal_guard=ConstitutionSealGuard(ROOT),
        llm=llm,  # type: ignore[arg-type]
        reasoning_bank=ReasoningBank(tmp_path / "rb1"),
    )
    res = loop.run(
        "Update VAL in target.py",
        ws,
        verify_cmd='python -c "import target; assert target.VAL == 77"',
        mission_id="v163-steer-01",
        max_turns=6,
        use_judge=False,
        use_native_tools=True,
        enable_zero_token_offload=False,
        event_bus=bus,
        steering=steering,
        on_shell_output=streamed_lines.append,
    )
    assert res.status == "VERIFIED"
    assert llm.saw_steering is True
    assert res.steering_summary is not None and res.steering_summary["delivered_count"] == 1
    assert any("LIVE_STREAM_OK" in ln for ln in streamed_lines)
    custom_names = {
        str((e.get("payload") or {}).get("name") or e.get("name") or "")
        for e in agui_events
    }
    assert "SHELL_STDOUT_LINE" in custom_names
    assert "OPERATOR_STEERING_APPLIED" in custom_names

    # 2. Pre-turn cooperative cancellation aborts cleanly with finish_reason="cancelled"
    cancel_chan = MissionSteeringChannel()
    cancel_chan.cancel("user_pressed_stop")
    res_cancel = loop.run(
        "Should cancel immediately",
        ws,
        mission_id="v163-cancel-01",
        max_turns=5,
        use_judge=False,
        enable_zero_token_offload=False,
        steering=cancel_chan,
    )
    assert res_cancel.status == "ABORTED"
    assert res_cancel.finish_reason == "cancelled"
    assert "user_pressed_stop" in res_cancel.stop_reason
    assert res_cancel.steering_summary is not None and res_cancel.steering_summary["cancelled"] is True
    ver_parts = tuple(int(x) for x in am_ua.__version__.split(".")[:2])
    assert ver_parts >= (16, 3), am_ua.__version__
