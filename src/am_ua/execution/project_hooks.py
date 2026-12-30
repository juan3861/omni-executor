"""Declarative Project Lifecycle Hooks (`.omni/hooks.json`, Claude-Code-compatible `exit 2` blocking) (v17.2.0).

Supports project-level deterministic shell hooks configured in ``<workspace>/.omni/hooks.json``:
- Events: ``PreToolUse``, ``PostToolUse``, ``PreCompact``, ``WorktreeCreate``, ``Stop``.
- Regex ``matcher`` filters by tool name (e.g., ``"write_file|replace_in_file"`` or ``".*"``).
- Passes structured JSON context on ``stdin`` plus ``OMNI_HOOK_EVENT`` and ``OMNI_WORKSPACE`` env vars.
- Exit code contract:
  - ``0`` -> allow (non-empty stdout captured as structured annotation).
  - ``2`` -> deterministic **BLOCK** (stderr returned verbatim to the agent as rejection reason).
  - other non-zero -> non-blocking hook warning annotation (unless ``fail_closed: true``).

OMNI_TOPOLOGY_V2 compliant (``execution`` organ): stdlib only.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Optional, Tuple


SUPPORTED_HOOK_EVENTS = frozenset({
    "PreToolUse",
    "PostToolUse",
    "PreCompact",
    "WorktreeCreate",
    "Stop",
})


@dataclass(frozen=True)
class ProjectHookRule:
    """Single declarative hook entry loaded from `.omni/hooks.json`."""

    event: str
    command: str
    matcher: str = ".*"
    timeout_s: float = 10.0
    fail_closed: bool = False
    name: str = ""

    def matches(self, target: str) -> bool:
        if not self.matcher or self.matcher in ("*", ".*"):
            return True
        try:
            return bool(re.search(self.matcher, target or ""))
        except re.error:
            return target == self.matcher

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def load_project_hooks(workspace: Path | str) -> Dict[str, List[ProjectHookRule]]:
    """Load declarative lifecycle hooks from `<workspace>/.omni/hooks.json` (if present)."""
    ws = Path(workspace).resolve()
    cfg_path = ws / ".omni" / "hooks.json"
    if not cfg_path.is_file():
        return {}
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}

    raw_hooks = data.get("hooks", data)
    if not isinstance(raw_hooks, dict):
        return {}

    out: Dict[str, List[ProjectHookRule]] = {}
    for event_name, entries in raw_hooks.items():
        if event_name not in SUPPORTED_HOOK_EVENTS or not isinstance(entries, list):
            continue
        parsed_rules: List[ProjectHookRule] = []
        for idx, item in enumerate(entries):
            if not isinstance(item, dict):
                continue
            cmd = str(item.get("command") or "").strip()
            if not cmd:
                continue
            matcher = str(item.get("matcher") or ".*").strip()
            timeout_s = min(60.0, max(1.0, float(item.get("timeout_s", 10.0))))
            fail_closed = bool(item.get("fail_closed", False))
            name = str(item.get("name") or f"{event_name}_{idx + 1}").strip()
            parsed_rules.append(
                ProjectHookRule(
                    event=event_name,
                    command=cmd,
                    matcher=matcher,
                    timeout_s=timeout_s,
                    fail_closed=fail_closed,
                    name=name,
                )
            )
        if parsed_rules:
            out[event_name] = parsed_rules
    return out


def run_project_hooks(
    event: str,
    workspace: Path | str,
    payload: Dict[str, Any],
    *,
    matcher_target: str = "",
) -> Tuple[bool, str, List[Dict[str, Any]]]:
    """Execute matching `.omni/hooks.json` rules for `event`.

    Returns `(allowed, block_reason, records)`. Exit code `2` blocks deterministically.
    """
    ws = Path(workspace).resolve()
    all_hooks = load_project_hooks(ws)
    rules = [r for r in all_hooks.get(event, []) if r.matches(matcher_target)]
    if not rules:
        return True, "", []

    records: List[Dict[str, Any]] = []
    stdin_payload = json.dumps({"event": event, "workspace": str(ws), **payload}, ensure_ascii=False, default=str)
    env = os.environ.copy()
    env["OMNI_HOOK_EVENT"] = event
    env["OMNI_WORKSPACE"] = str(ws)
    if matcher_target:
        env["OMNI_HOOK_TARGET"] = matcher_target

    for rule in rules:
        try:
            proc = subprocess.run(
                rule.command,
                cwd=str(ws),
                shell=True,
                input=stdin_payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=rule.timeout_s,
                check=False,
            )
            rc = int(proc.returncode)
            stdout_txt = (proc.stdout or "").strip()[:1000]
            stderr_txt = (proc.stderr or "").strip()[:1000]
        except subprocess.TimeoutExpired:
            rc = 124
            stdout_txt = ""
            stderr_txt = f"Project hook '{rule.name}' timed out after {rule.timeout_s}s"
        except Exception as exc:
            rc = 1
            stdout_txt = ""
            stderr_txt = f"Project hook '{rule.name}' failed: {exc}"

        rec = {
            "name": rule.name,
            "event": event,
            "exit_code": rc,
            "stdout": stdout_txt,
            "stderr": stderr_txt,
        }
        records.append(rec)

        if rc == 2 or (rc != 0 and rule.fail_closed):
            reason = stderr_txt or stdout_txt or f"Blocked by project hook '{rule.name}' (exit {rc})"
            return False, f"ProjectHook[{rule.name}] blocked {event}: {reason}", records

    return True, "", records


__all__ = [
    "ProjectHookRule",
    "SUPPORTED_HOOK_EVENTS",
    "load_project_hooks",
    "run_project_hooks",
]
