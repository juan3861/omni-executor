"""Interactive Streaming Terminal TUI for OmniExecutor (`omni chat` — v9.0 Fase 4)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from am_ua.execution.deterministic_offloader import DeterministicTaskOffloader
from am_ua.execution.parametric_playbooks import DEFAULT_PLAYBOOK_ENGINE
from am_ua.execution.trusted_skill_hub import TrustedSkillCatalog
from am_ua.governance.homeostasis import HomeostasisGovernor
from am_ua.security.agent_shield import AgentShieldAuditor


class OmniTUI:
    """Zero-dependency interactive terminal console with slash commands & diff approval."""

    SLASH_COMMANDS = (
        "/cost", "/budget", "/playbook", "/rails", "/shield",
        "/skills", "/commands", "/use", "/compact", "/undo", "/help", "/exit",
    )

    def __init__(
        self,
        workspace: Path | str,
        *,
        governor: Optional[HomeostasisGovernor] = None,
        auto_approve: bool = False,
        mission_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
        skill_catalog: Optional[TrustedSkillCatalog] = None,
    ) -> None:
        self.ws = Path(workspace).resolve()
        self.governor = governor or HomeostasisGovernor()
        self.auto_approve = auto_approve
        self.mission_fn = mission_fn
        self.skill_catalog = skill_catalog or TrustedSkillCatalog()
        self.history: List[Dict[str, str]] = []
        self.streamed_events: List[Dict[str, Any]] = []

    def stream_event(self, event: Dict[str, Any]) -> None:
        """Render and record live AgentLoop streaming events in the terminal."""
        self.streamed_events.append(dict(event))
        turn = event.get("turn", "?")
        tool = event.get("tool") or event.get("name") or event.get("kind", "event")
        thought = str(event.get("thought") or "")[:120]
        print(f"  [turn {turn}] {tool}: {thought}", flush=True)

    def make_confirm_mutation(self, *, input_fn: Callable[[str], str] = input) -> Callable[[str, Dict[str, Any]], bool]:
        """Build an interactive `[y/n/a/e]` mutation callback wired directly into `AgentLoop`."""
        def _confirm(tool_name: str, args: Dict[str, Any]) -> bool:
            if self.auto_approve:
                return True
            target = str(args.get("path") or args.get("file") or args.get("command") or tool_name)
            preview = str(args.get("new") or args.get("content") or args.get("patch") or args.get("operations") or args.get("command") or "")
            ans = self.confirm_diff(f"{tool_name} -> {target}", preview, input_fn=input_fn)
            return ans == "y"
        return _confirm

    @staticmethod
    def make_question_handler(*, input_fn: Callable[[str], str] = input) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
        """Build an interactive terminal prompt handler for `WorkspaceTools.ask_user`."""
        def _ask(payload: Dict[str, Any]) -> Dict[str, Any]:
            q = str(payload.get("question") or "")
            opts = list(payload.get("options") or [])
            print(f"\n[Agent Question] {q}")
            for i, opt in enumerate(opts, 1):
                print(f"  {i}. {opt}")
            ans = input_fn("Your choice/answer: ").strip()
            if ans.isdigit() and 1 <= int(ans) <= len(opts):
                return {"selected": opts[int(ans) - 1], "raw": ans}
            return {"selected": ans, "raw": ans}
        return _ask

    def confirm_diff(self, file_path: str, diff_preview: str, *, input_fn: Callable[[str], str] = input) -> str:
        """Render diff preview and prompt `[y/n/a/e]` unless `--yolo` (`auto_approve`) is enabled."""
        if self.auto_approve:
            return "y"
        print(f"\n--- Diff Preview: {file_path} ---\n{diff_preview[:1500]}")
        ans = input_fn("Apply patch? [y]es / [n]o / [a]ll (--yolo) / [e]dit: ").strip().lower() or "n"
        if ans == "a":
            self.auto_approve = True
            return "y"
        return ans

    def handle_line(self, line: str) -> Dict[str, Any]:
        """Handle a slash command or user mission prompt deterministically."""
        cmd = (line or "").strip()
        if not cmd:
            return {"ok": True, "action": "noop"}

        if cmd in ("/exit", "/quit"):
            return {"ok": True, "action": "exit"}

        if cmd == "/help":
            return {"ok": True, "action": "help", "commands": list(self.SLASH_COMMANDS)}

        if cmd == "/cost":
            return {
                "ok": True,
                "action": "cost",
                "budget_mode": self.governor.budget_mode,
                "max_cost_usd": self.governor.max_cost_usd,
                "cost_usd_spent": round(self.governor.cost_usd_spent, 6),
                "tokens_spent": self.governor._tokens_spent,
            }

        if cmd.startswith("/budget"):
            parts = cmd.split(maxsplit=1)
            arg = parts[1].strip().lower() if len(parts) > 1 else "off"
            if arg in ("off", "free", "on_demand"):
                res = self.governor.set_budget_mode("on_demand", None)
            else:
                res = self.governor.set_budget_mode("fixed", float(arg))
            return {"ok": True, "action": "budget", **res}

        if cmd.startswith("/playbook"):
            parts = cmd.split(maxsplit=1)
            domain = parts[1].strip() if len(parts) > 1 else None
            return {
                "ok": True,
                "action": "playbook_list",
                "playbooks": DEFAULT_PLAYBOOK_ENGINE.list_playbooks(domain=domain),
            }

        if cmd == "/rails":
            caps = DeterministicTaskOffloader.probe_capabilities()
            return {"ok": True, "action": "rails", "count": len(caps.get("rails", [])), "capabilities": caps}

        if cmd == "/shield":
            rep = AgentShieldAuditor().scan_directory(self.ws)
            return {"ok": True, "action": "shield", **rep.to_dict()}

        if cmd == "/compact":
            kept = self.history[-4:] if len(self.history) > 4 else list(self.history)
            dropped = len(self.history) - len(kept)
            self.history = kept
            return {"ok": True, "action": "compact", "dropped_turns": dropped, "remaining_turns": len(self.history)}

        if cmd == "/undo":
            return {"ok": True, "action": "undo", "note": "Use WorkspaceTools.restore_checkpoint to revert last snapshot."}

        if cmd.startswith("/skills"):
            q = cmd.partition(" ")[2].strip()
            matches = self.skill_catalog.search(q, kind="skill", limit=15)
            return {"ok": True, "action": "skills_search", "query": q, "count": len(matches), "matches": matches}

        if cmd.startswith("/commands"):
            q = cmd.partition(" ")[2].strip()
            matches = self.skill_catalog.search(q, kind="command", limit=15)
            return {"ok": True, "action": "commands_search", "query": q, "count": len(matches), "commands": matches}

        if cmd.startswith("/use "):
            slug = cmd[5:].strip()
            loaded = self.skill_catalog.load_item(slug)
            return {"ok": bool(loaded.get("ok")), "action": "skill_loaded", **loaded}

        if cmd.startswith("/"):
            head, _, tail = cmd[1:].partition(" ")
            loaded = self.skill_catalog.load_item(head, kind="command")
            if not loaded.get("ok"):
                loaded = self.skill_catalog.load_item(head)
            if loaded.get("ok"):
                enriched = f"[TRUSTED_{loaded['kind'].upper()}:{loaded['slug']}]\n{loaded['instructions']}\n\nUser arguments: {tail}".strip()
                if self.mission_fn is not None:
                    res = self.mission_fn(enriched)
                    return {"ok": bool(res.get("ok", True)), "action": "catalog_command", "slug": loaded["slug"], "result": res}
                return {"ok": True, "action": "catalog_command_loaded", "slug": loaded["slug"], "source": loaded["source"], "sha256": loaded["sha256"]}

        self.history.append({"role": "user", "content": cmd})
        if self.mission_fn is not None:
            res = self.mission_fn(cmd)
            self.history.append({"role": "assistant", "content": str(res.get("final_summary") or res.get("status") or "done")})
            return {"ok": bool(res.get("ok", True)), "action": "mission", "result": res}
        return {"ok": True, "action": "prompt_queued", "prompt": cmd}

    def run_with_live_loop(self, objective: str, *, max_turns: int = 20, input_fn: Callable[[str], str] = input) -> Dict[str, Any]:
        """Run a live `AgentLoop` mission wired to interactive streaming, diff approval, and `ask_user`."""
        from am_ua.execution.agent_loop import AgentLoop
        from am_ua.execution.durable_engine import DurableExecutionEngine
        from am_ua.governance.seal_guard import ConstitutionSealGuard

        state_dir = self.ws / ".am_tui_state"
        state_dir.mkdir(parents=True, exist_ok=True)
        loop = AgentLoop(
            engine=DurableExecutionEngine(state_dir / "durable.db"),
            seal_guard=ConstitutionSealGuard(),
            on_event=self.stream_event,
            skill_catalog_store=self.skill_catalog,
            confirm_mutation_fn=self.make_confirm_mutation(input_fn=input_fn),
            question_handler=self.make_question_handler(input_fn=input_fn),
        )
        res = loop.run(objective=objective, workspace=self.ws, max_turns=max_turns, use_judge=False)
        return {"ok": res.status.startswith("VERIFIED") or res.status == "COMPLETED_UNVERIFIED", "status": res.status, "final_summary": res.final_summary}

    def run_repl(self, *, input_fn: Callable[[str], str] = input) -> int:
        print(f"OmniExecutor TUI ({self.ws}) — type /help or /exit")
        while True:
            try:
                line = input_fn("omni> ")
            except (EOFError, KeyboardInterrupt):
                break
            out = self.handle_line(line)
            if out.get("action") == "exit":
                break
            if out.get("action") != "noop":
                print(json.dumps(out, indent=2, ensure_ascii=False, default=str))
        return 0
