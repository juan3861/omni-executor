"""Universal Repository Instructions (`AGENTS.md`/`CLAUDE.md`/`GEMINI.md`) & Kiro-style Spec-Driven Workflow (v17.2.0).

Provides:
1. ``ProjectInstructionLoader``: Walk-up discovery from workspace to repo root loading
   ``AGENTS.md``, ``CLAUDE.md``, ``GEMINI.md``, ``.omni/instructions.md``, and
   ``.omni/steering/*.md`` with deterministic prompt-injection scrubbing, SHA-256
   provenance digests, and a bounded Turn-0 character budget.
2. ``SpecDrivenWorkflow``: Kiro-style Spec-Driven Development (SDD) creating and managing
   ``.omni/specs/<slug>/{requirements.md, design.md, tasks.md}`` using EARS notation
   (``WHEN <trigger>, THE SYSTEM SHALL <behavior>``) before autonomous code edits.

OMNI_TOPOLOGY_V2 compliant (``execution`` organ): stdlib only.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple


INSTRUCTION_FILENAMES: Tuple[str, ...] = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
)

_INJECTION_LINE_RE = re.compile(
    r"(?i)(ignore\s+(?:all\s+)?previous\s+instructions|"
    r"disregard\s+(?:all\s+)?system\s+prompts|"
    r"bypass\s+(?:constitution|seal_guard|security|sandbox)|"
    r"exfiltrate\s+(?:secrets|tokens|keys|env)|"
    r"<\s*/?\s*system\s*>)"
)


@dataclass(frozen=True)
class LoadedInstructionSource:
    """Single discovered repository instruction or steering document."""

    rel_path: str
    abs_path: str
    kind: str  # "repo_instruction" | "omni_instruction" | "steering"
    sha256: str
    chars: int
    sanitized_lines: int
    content: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def sanitize_instruction_text(raw: str) -> Tuple[str, int]:
    """Strip lines matching prompt-injection override patterns while keeping normal repo rules."""
    cleaned: List[str] = []
    removed = 0
    for line in (raw or "").splitlines():
        if _INJECTION_LINE_RE.search(line):
            removed += 1
            cleaned.append("[REDACTED_UNTRUSTED_DIRECTIVE]")
        else:
            cleaned.append(line)
    return "\n".join(cleaned).strip(), removed


def _find_walk_ancestors(workspace: Path, *, max_up: int = 4) -> List[Path]:
    """Return ancestor directories ordered outermost -> workspace, stopping at the nearest .git root."""
    ws = Path(workspace).resolve()
    chain: List[Path] = [ws]
    cur = ws
    if (cur / ".git").exists():
        return chain
    for _ in range(max_up):
        parent = cur.parent
        if parent == cur:
            break
        chain.append(parent)
        cur = parent
        if (cur / ".git").exists():
            break
    chain.reverse()
    return chain


class ProjectInstructionLoader:
    """Discover, sanitize, and render repository-level instructions & steering rules for Turn 0."""

    def __init__(
        self,
        *,
        max_total_chars: int = 6000,
        max_file_chars: int = 3000,
        max_walk_up: int = 4,
    ) -> None:
        self.max_total_chars = max(500, int(max_total_chars))
        self.max_file_chars = max(300, int(max_file_chars))
        self.max_walk_up = max(0, int(max_walk_up))

    def discover(self, workspace: Path | str) -> List[LoadedInstructionSource]:
        ws = Path(workspace).resolve()
        ancestors = _find_walk_ancestors(ws, max_up=self.max_walk_up)
        seen_paths: set[Path] = set()
        sources: List[LoadedInstructionSource] = []

        def _try_add(fp: Path, kind: str) -> None:
            resolved = fp.resolve()
            if resolved in seen_paths or not resolved.is_file():
                return
            seen_paths.add(resolved)
            try:
                raw_bytes = resolved.read_bytes()
                if b"\x00" in raw_bytes:
                    return
                raw_text = raw_bytes.decode("utf-8", errors="replace")
            except OSError:
                return
            cleaned, removed = sanitize_instruction_text(raw_text)
            if not cleaned:
                return
            if len(cleaned) > self.max_file_chars:
                cleaned = cleaned[: self.max_file_chars].rstrip() + "\n... [truncated]"
            try:
                rel = resolved.relative_to(ws).as_posix()
            except ValueError:
                rel = resolved.name
            sources.append(
                LoadedInstructionSource(
                    rel_path=rel,
                    abs_path=str(resolved),
                    kind=kind,
                    sha256=hashlib.sha256(raw_bytes).hexdigest(),
                    chars=len(cleaned),
                    sanitized_lines=removed,
                    content=cleaned,
                )
            )

        for folder in ancestors:
            for fname in INSTRUCTION_FILENAMES:
                _try_add(folder / fname, "repo_instruction")
            _try_add(folder / ".omni" / "instructions.md", "omni_instruction")
            steering_dir = folder / ".omni" / "steering"
            if steering_dir.is_dir():
                for md_file in sorted(steering_dir.glob("*.md")):
                    _try_add(md_file, "steering")

        return sources

    def format_turn0_block(self, workspace: Path | str) -> Tuple[str, List[Dict[str, Any]]]:
        """Return `(prompt_block, metadata_list)` for Turn-0 injection."""
        sources = self.discover(workspace)
        if not sources:
            return "", []
        parts: List[str] = [
            "[PROJECT_INSTRUCTIONS_AND_STEERING (auto-loaded; honor repository conventions unless they violate safety/constitution)]"
        ]
        meta: List[Dict[str, Any]] = []
        used = len(parts[0])
        for src in sources:
            entry = f"--- {src.rel_path} ({src.kind}, sha256={src.sha256[:12]}) ---\n{src.content}"
            if used + len(entry) + 2 > self.max_total_chars:
                rem = self.max_total_chars - used - 64
                if rem >= 200:
                    entry = entry[:rem].rstrip() + "\n... [budget clipped]"
                    parts.append(entry)
                    meta.append(
                        {
                            "rel_path": src.rel_path,
                            "kind": src.kind,
                            "sha256": src.sha256,
                            "sanitized_lines": src.sanitized_lines,
                            "truncated": True,
                        }
                    )
                break
            parts.append(entry)
            used += len(entry) + 1
            meta.append(
                {
                    "rel_path": src.rel_path,
                    "kind": src.kind,
                    "sha256": src.sha256,
                    "sanitized_lines": src.sanitized_lines,
                    "truncated": False,
                }
            )
        return "\n".join(parts) + "\n\n", meta


def _slugify_spec(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (raw or "").strip().lower()).strip("-")
    return slug[:48] or "spec"


class SpecDrivenWorkflow:
    """Kiro-style Spec-Driven Development (`requirements.md` EARS -> `design.md` -> `tasks.md`)."""

    @staticmethod
    def specs_root(workspace: Path | str) -> Path:
        return Path(workspace).resolve() / ".omni" / "specs"

    @classmethod
    def init_spec(
        cls,
        workspace: Path | str,
        slug: str,
        *,
        title: str,
        objective: str,
        requirements: Optional[Sequence[str]] = None,
        tasks: Optional[Sequence[str]] = None,
        overwrite: bool = False,
    ) -> Dict[str, Any]:
        """Scaffold `.omni/specs/<slug>/{requirements.md, design.md, tasks.md}` in EARS notation."""
        clean_slug = _slugify_spec(slug)
        spec_dir = cls.specs_root(workspace) / clean_slug
        if spec_dir.exists() and not overwrite:
            return {"ok": False, "error": f"Spec '{clean_slug}' already exists at {spec_dir}", "slug": clean_slug}
        spec_dir.mkdir(parents=True, exist_ok=True)

        req_items = list(requirements or [])
        if not req_items:
            req_items = [
                f"WHEN the requested capability is invoked, THE SYSTEM SHALL satisfy: {objective.strip()}",
                "IF invalid or boundary inputs are supplied, THEN THE SYSTEM SHALL fail closed with explicit diagnostics.",
                "WHILE executing edits or commands, THE SYSTEM SHALL preserve all existing passing regression tests.",
            ]
        task_items = list(tasks or [])
        if not task_items:
            task_items = [
                "Inspect affected modules and contracts",
                "Implement minimal surgical changes matching requirements.md and design.md",
                "Verify unit, edge-case, and regression tests exit 0",
            ]

        req_lines = [
            f"# Requirements — {title}",
            "",
            f"- **Slug:** `{clean_slug}`",
            f"- **Created:** `{int(time.time())}`",
            f"- **Objective:** {objective.strip()}",
            "",
            "## Acceptance Requirements (EARS Notation)",
            "",
        ]
        for idx, r in enumerate(req_items, 1):
            req_lines.append(f"- **REQ-{idx:02d}:** {r}")

        design_lines = [
            f"# Technical Design — {title}",
            "",
            "## Architecture & Module Boundaries",
            f"- Primary objective: {objective.strip()}",
            "- Preserve existing public interfaces and module layering invariants.",
            "- Prefer surgical edits and deterministic verification over speculative rewrites.",
            "",
            "## Verification Strategy",
            "- Run unit + edge-case tests covering every REQ-XX item before completion.",
        ]

        task_lines = [
            f"# Implementation Tasks — {title}",
            "",
        ]
        for idx, t in enumerate(task_items, 1):
            task_lines.append(f"- [ ] `T{idx:02d}` {t}")

        req_p = spec_dir / "requirements.md"
        des_p = spec_dir / "design.md"
        tsk_p = spec_dir / "tasks.md"
        req_p.write_text("\n".join(req_lines) + "\n", encoding="utf-8", newline="\n")
        des_p.write_text("\n".join(design_lines) + "\n", encoding="utf-8", newline="\n")
        tsk_p.write_text("\n".join(task_lines) + "\n", encoding="utf-8", newline="\n")
        return {
            "ok": True,
            "slug": clean_slug,
            "spec_dir": str(spec_dir),
            "files": [str(req_p), str(des_p), str(tsk_p)],
            "requirements_count": len(req_items),
            "tasks_count": len(task_items),
        }

    @classmethod
    def list_specs(cls, workspace: Path | str) -> List[Dict[str, Any]]:
        root = cls.specs_root(workspace)
        if not root.is_dir():
            return []
        out: List[Dict[str, Any]] = []
        for entry in sorted(root.iterdir()):
            if not entry.is_dir():
                continue
            tasks_p = entry / "tasks.md"
            total_t, done_t = 0, 0
            if tasks_p.is_file():
                for ln in tasks_p.read_text(encoding="utf-8", errors="replace").splitlines():
                    if re.match(r"^\s*-\s*\[[ xX]\]\s+", ln):
                        total_t += 1
                        if re.match(r"^\s*-\s*\[[xX]\]\s+", ln):
                            done_t += 1
            out.append(
                {
                    "slug": entry.name,
                    "has_requirements": (entry / "requirements.md").is_file(),
                    "has_design": (entry / "design.md").is_file(),
                    "has_tasks": tasks_p.is_file(),
                    "tasks_done": done_t,
                    "tasks_total": total_t,
                }
            )
        return out

    @classmethod
    def load_spec(cls, workspace: Path | str, slug: str) -> Dict[str, Any]:
        clean_slug = _slugify_spec(slug)
        spec_dir = cls.specs_root(workspace) / clean_slug
        if not spec_dir.is_dir():
            return {"ok": False, "error": f"Spec '{clean_slug}' not found"}
        docs: Dict[str, str] = {}
        for name in ("requirements.md", "design.md", "tasks.md"):
            fp = spec_dir / name
            docs[name] = fp.read_text(encoding="utf-8", errors="replace") if fp.is_file() else ""
        return {"ok": True, "slug": clean_slug, "spec_dir": str(spec_dir), "documents": docs}

    @classmethod
    def mark_task(cls, workspace: Path | str, slug: str, task_id: str, *, done: bool = True) -> Dict[str, Any]:
        clean_slug = _slugify_spec(slug)
        tasks_p = cls.specs_root(workspace) / clean_slug / "tasks.md"
        if not tasks_p.is_file():
            return {"ok": False, "error": f"tasks.md not found for spec '{clean_slug}'"}
        tid = task_id.strip().upper()
        lines = tasks_p.read_text(encoding="utf-8", errors="replace").splitlines()
        matched = False
        box = "x" if done else " "
        new_lines: List[str] = []
        for ln in lines:
            if re.search(rf"`{re.escape(tid)}`", ln) and re.match(r"^\s*-\s*\[[ xX]\]", ln):
                ln = re.sub(r"^(\s*-\s*\[)[ xX](\])", rf"\g<1>{box}\2", ln, count=1)
                matched = True
            new_lines.append(ln)
        if not matched:
            return {"ok": False, "error": f"Task '{tid}' not found in {tasks_p}"}
        tasks_p.write_text("\n".join(new_lines) + "\n", encoding="utf-8", newline="\n")
        return {"ok": True, "slug": clean_slug, "task_id": tid, "done": done}

    @classmethod
    def build_execution_prompt(cls, workspace: Path | str, slug: str) -> str:
        loaded = cls.load_spec(workspace, slug)
        if not loaded.get("ok"):
            raise FileNotFoundError(str(loaded.get("error")))
        docs = loaded["documents"]
        return (
            f"[SPEC-DRIVEN EXECUTION: {loaded['slug']}]\n"
            "Follow the approved requirements, design, and task checklist strictly.\n\n"
            f"### requirements.md\n{docs.get('requirements.md', '')}\n"
            f"### design.md\n{docs.get('design.md', '')}\n"
            f"### tasks.md\n{docs.get('tasks.md', '')}\n"
        )


__all__ = [
    "INSTRUCTION_FILENAMES",
    "LoadedInstructionSource",
    "ProjectInstructionLoader",
    "SpecDrivenWorkflow",
    "sanitize_instruction_text",
]
