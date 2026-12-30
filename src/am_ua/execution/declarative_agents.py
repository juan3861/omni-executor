"""Declarative Markdown Subagents (`.omni/agents/*.md` & `.claude/agents/*.md`) & Scoped Memory (v17.2.0).

Assimilates Claude Code declarative agent definitions + Roo Code path-glob restrictions
with zero external YAML dependencies:
- YAML frontmatter supports: ``name``, ``description``, ``tools``, ``disallowed_tools``
  (or ``disallowedTools``), ``allowed_globs``, ``model``, ``isolation`` (``inherit`` |
  ``worktree``), ``memory`` (``project`` | ``user`` | ``none``), ``max_turns``.
- Path fence ``is_write_path_allowed()`` deterministically restricts file edits by glob.
- Persistent per-agent memory stored cleanly in ``.omni/agent-memory/<name>/MEMORY.md``.

OMNI_TOPOLOGY_V2 compliant (``execution`` organ): stdlib only.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import fnmatch
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class DeclarativeAgentSpec:
    """Parsed declarative agent definition loaded from Markdown frontmatter."""

    name: str
    description: str
    system_prompt: str
    source_path: str
    tools: Tuple[str, ...] = ()
    disallowed_tools: Tuple[str, ...] = ()
    allowed_globs: Tuple[str, ...] = ()
    model: str = ""
    isolation: str = "inherit"  # "inherit" | "worktree"
    memory: str = "none"  # "project" | "user" | "none"
    max_turns: Optional[int] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def filter_tools(self, available_tools: Sequence[str]) -> List[str]:
        """Compute effective allowed tools after applying `tools` allowlist and `disallowed_tools` denylist."""
        base = list(available_tools)
        if self.tools:
            allow = {t.strip() for t in self.tools if t.strip()}
            base = [t for t in base if t in allow or t == "finish"]
        if self.disallowed_tools:
            deny = {t.strip() for t in self.disallowed_tools if t.strip()}
            base = [t for t in base if t not in deny]
        return base

    def is_write_path_allowed(self, rel_path: str) -> Tuple[bool, str]:
        """Enforce optional Roo-Code-style `allowed_globs` write fence."""
        if not self.allowed_globs:
            return True, ""
        norm = rel_path.replace("\\", "/").lstrip("./")
        for pat in self.allowed_globs:
            p_clean = pat.replace("\\", "/").lstrip("./")
            if fnmatch.fnmatch(norm, p_clean) or fnmatch.fnmatch(Path(norm).name, p_clean):
                return True, ""
        return False, (
            f"Declarative agent '{self.name}' restricts writes to {list(self.allowed_globs)}; "
            f"rejected '{norm}'"
        )


def _parse_frontmatter_list(val: str) -> List[str]:
    v = val.strip()
    if not v:
        return []
    if v.startswith("[") and v.endswith("]"):
        try:
            parsed = json.loads(v)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except json.JSONDecodeError:
            inner = v[1:-1]
            return [x.strip().strip("\"'") for x in inner.split(",") if x.strip().strip("\"'")]
    return [x.strip().strip("\"'") for x in v.split(",") if x.strip().strip("\"'")]


def parse_agent_markdown(raw_text: str, *, default_name: str, source_path: str = "") -> DeclarativeAgentSpec:
    """Parse Markdown with optional `---` YAML frontmatter cleanly without PyYAML."""
    text = raw_text or ""
    meta: Dict[str, Any] = {}
    body = text.strip()

    m = re.match(r"^\s*---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n(.*))?$", text, re.DOTALL)
    if m:
        fm_raw = m.group(1)
        body = (m.group(2) or "").strip()
        cur_list_key: Optional[str] = None
        for ln in fm_raw.splitlines():
            stripped = ln.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("- ") and cur_list_key is not None:
                meta.setdefault(cur_list_key, []).append(stripped[2:].strip().strip("\"'"))
                continue
            cur_list_key = None
            if ":" not in stripped:
                continue
            k, v = stripped.split(":", 1)
            key = k.strip().strip("\"'")
            val = v.strip()
            if not val:
                meta[key] = []
                cur_list_key = key
            elif val.startswith("[") and val.endswith("]"):
                meta[key] = _parse_frontmatter_list(val)
            else:
                meta[key] = val.strip("\"'")

    def _to_tuple(val: Any) -> Tuple[str, ...]:
        if isinstance(val, list):
            return tuple(str(x).strip() for x in val if str(x).strip())
        if isinstance(val, str):
            return tuple(_parse_frontmatter_list(val))
        return ()

    name = str(meta.get("name") or default_name).strip()
    desc = str(meta.get("description") or f"Declarative agent {name}").strip()
    tools = _to_tuple(meta.get("tools"))
    disallowed = _to_tuple(meta.get("disallowed_tools") or meta.get("disallowedTools"))
    globs = _to_tuple(meta.get("allowed_globs") or meta.get("allowedGlobs"))
    isolation = str(meta.get("isolation") or "inherit").strip().lower()
    if isolation not in ("inherit", "worktree"):
        isolation = "inherit"
    mem_scope = str(meta.get("memory") or "none").strip().lower()
    if mem_scope not in ("project", "user", "none"):
        mem_scope = "none"
    max_turns_val: Optional[int] = None
    raw_mt = meta.get("max_turns") or meta.get("maxTurns")
    if raw_mt is not None and str(raw_mt).strip().isdigit():
        max_turns_val = max(1, int(str(raw_mt).strip()))

    known = {"name", "description", "tools", "disallowed_tools", "disallowedTools", "allowed_globs", "allowedGlobs", "model", "isolation", "memory", "max_turns", "maxTurns"}
    extra = {k: v for k, v in meta.items() if k not in known}
    return DeclarativeAgentSpec(
        name=name,
        description=desc,
        system_prompt=body,
        source_path=source_path,
        tools=tools,
        disallowed_tools=disallowed,
        allowed_globs=globs,
        model=str(meta.get("model") or "").strip(),
        isolation=isolation,
        memory=mem_scope,
        max_turns=max_turns_val,
        extra=extra,
    )


class DeclarativeAgentRegistry:
    """Discovers `.omni/agents/*.md` and `.claude/agents/*.md` and manages per-agent MEMORY.md."""

    def __init__(self, workspace: Path | str, *, user_home: Optional[Path | str] = None) -> None:
        self.workspace = Path(workspace).resolve()
        self.user_home = Path(user_home).resolve() if user_home else Path.home()

    def _search_dirs(self) -> List[Path]:
        # Precedence: workspace .omni/agents > workspace .claude/agents > user ~/.omni/agents
        return [
            self.workspace / ".omni" / "agents",
            self.workspace / ".claude" / "agents",
            self.user_home / ".omni" / "agents",
        ]

    def discover(self) -> Dict[str, DeclarativeAgentSpec]:
        agents: Dict[str, DeclarativeAgentSpec] = {}
        for folder in self._search_dirs():
            if not folder.is_dir():
                continue
            for md_file in sorted(folder.glob("*.md")):
                try:
                    raw = md_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                spec = parse_agent_markdown(raw, default_name=md_file.stem, source_path=str(md_file))
                key = spec.name.lower()
                if key not in agents:
                    agents[key] = spec
        return agents

    def get(self, name: str) -> Optional[DeclarativeAgentSpec]:
        return self.discover().get((name or "").strip().lower())

    def list_agents(self) -> List[Dict[str, Any]]:
        return [spec.to_dict() for spec in self.discover().values()]

    def memory_path(self, spec: DeclarativeAgentSpec) -> Optional[Path]:
        safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", spec.name).strip("_") or "agent"
        if spec.memory == "project":
            return self.workspace / ".omni" / "agent-memory" / safe_name / "MEMORY.md"
        if spec.memory == "user":
            return self.user_home / ".omni" / "agent-memory" / safe_name / "MEMORY.md"
        return None

    def load_agent_memory(self, spec: DeclarativeAgentSpec, *, max_chars: int = 2500) -> str:
        mp = self.memory_path(spec)
        if mp is None or not mp.is_file():
            return ""
        txt = mp.read_text(encoding="utf-8", errors="replace").strip()
        if len(txt) > max_chars:
            txt = txt[-max_chars:]
        return txt

    def append_agent_memory(self, spec: DeclarativeAgentSpec, note: str) -> Optional[Path]:
        mp = self.memory_path(spec)
        clean = (note or "").strip()
        if mp is None or not clean:
            return None
        mp.parent.mkdir(parents=True, exist_ok=True)
        existing = mp.read_text(encoding="utf-8", errors="replace") if mp.is_file() else f"# Agent Memory: {spec.name}\n\n"
        if clean not in existing:
            mp.write_text(existing.rstrip() + f"\n- {clean}\n", encoding="utf-8", newline="\n")
        return mp


__all__ = [
    "DeclarativeAgentRegistry",
    "DeclarativeAgentSpec",
    "parse_agent_markdown",
]
