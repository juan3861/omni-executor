"""Prompt composition, context compaction, self-healing nudges, judge & Best-of-N helpers for AgentLoop.

Extracted from `agent_loop.py` (v16.0.0) for industrial modularity.
Part of the Execution Organ (OMNI_TOPOLOGY_V2 compliant).
"""

from __future__ import annotations

import difflib
import json
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from am_ua.cognition.llm_client import extract_json_object
from am_ua.execution.durable_engine import DurableExecutionEngine
from am_ua.execution.loop_prompts_and_scopes import (
    JUDGE_PROMPT,
    ROLE_TOOL_SCOPES,
    clip,
)
from am_ua.execution.workspace_tools import WorkspaceTools


def msg_char_len(msg: Dict[str, Any]) -> int:
    content = msg.get("content")
    n = len(content) if isinstance(content, str) else len(json.dumps(content, default=str)) if content else 0
    if msg.get("tool_calls"):
        n += len(json.dumps(msg["tool_calls"], default=str))
    return n


def compose_system_prompt(
    base_prompt: str,
    objective: str,
    *,
    role: str = "general_engineer",
    native_tools: bool = False,
) -> str:
    """Progressive tool-surface pruning (`HostOnly` role scopes + family relevance) + surgical discipline."""
    low = (objective or "").lower()
    need_browser = any(
        k in low
        for k in ("browser", "http://", "https://", "file://", ".html", "cdp", "playwright", "click", "url", "dom", "webpage", "website", "site")
    )
    need_desktop = any(
        k in low
        for k in ("desktop", "window", "gui", "screen", "ocr", "hotkey", "clipboard", "process", "port", "mouse", "dialog", "app")
    )
    need_swarm_mcp = len(low) > 450 or any(
        k in low
        for k in ("mcp", "swarm", "subagent", "spawn", "skill", "cli", "parallel", "pipeline", "audit")
    )
    role_scope = ROLE_TOOL_SCOPES.get((role or "general_engineer").strip().lower())

    kept: List[str] = []
    in_tools = False
    for ln in base_prompt.splitlines():
        if ln.strip() == "Tools:":
            in_tools = True
            if not native_tools:
                kept.append(ln)
            continue
        if ln.strip() == "Rules:":
            in_tools = False
            kept.append(ln)
            continue
        if native_tools:
            if in_tools:
                continue
            if ln.startswith('{"thought":') or "EXACTLY ONE JSON object" in ln:
                continue
            kept.append(ln)
            continue
        if in_tools and ln.startswith("- "):
            tname = ln[2:].split(" ", 1)[0].strip()
            if role_scope is not None and tname not in role_scope:
                if not ((need_browser and tname.startswith("browser_")) or (need_desktop and tname.startswith("pc_"))):
                    continue
            if tname.startswith("browser_") or tname == "web_fetch":
                if not need_browser:
                    continue
            elif tname.startswith("pc_"):
                if not need_desktop:
                    continue
            elif tname in ("spawn_agent", "send_agent", "await_agents", "mcp_call", "skill_forge", "skill_run"):
                if not need_swarm_mcp:
                    continue
        kept.append(ln)

    out = "\n".join(kept)
    if native_tools:
        out += (
            "\n11. NATIVE PARALLEL TOOL CALLING & MULTI-FILE DISCIPLINE: Invoke tools directly via native tool calls "
            "(emit multiple parallel read_file/search/list_dir or batched replace_in_file calls in one turn). "
            "If a COMPACT WORKSPACE SOURCE SNAPSHOT is already included at Turn 0, skip redundant read_file calls on "
            "unchanged files and proceed directly to design and surgical edits. Prefer surgical replace_in_file or "
            "apply_patch over write_file; never emit literal \\\\n instead of real newlines; run ad-hoc requirement "
            "and edge-case checks via `python -c` (never modify existing test files unless explicitly asked); call "
            "`finish` only after both regression tests and edge-case checks pass."
        )
    else:
        out += (
            "\n10. SPEED & BATCHING: You may execute up to 6 independent tool calls in ONE turn via "
            '{"thought": "...", "actions": [{"tool": "...", "args": {...}}, ...]} (e.g. multiple read_file, '
            "replace_in_file, or browser_act steps). Always prefer surgical replace_in_file over full write_file; "
            "for multi-file symbol renames across Python files, prefer deterministic_exec "
            '{"action": "libcst_safe_codemod", "params": {"file_path": ..., "symbol_old": ..., "symbol_new": ...}} '
            'or {"action": "structural_search_replace", ...}; never emit literal \\\\n instead of real newlines in Python edits; '
            "run ad-hoc checks via `python -c` instead of creating scratch files in workspace; on command failure, "
            "diagnose root cause before editing again."
        )
    return out


_TURN0_PRELOAD_SKIP_NAMES = frozenset({
    "uv.lock",
    "poetry.lock",
    "pipfile.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "cargo.lock",
    "composer.lock",
})

_TURN0_PRELOAD_SENSITIVE_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[^/]*)?|id_rsa(?:\.pub)?|.*\.pem|.*\.key|.*credentials.*|.*secret.*)$",
    re.IGNORECASE,
)


def build_turn0_inventory(
    ws: WorkspaceTools,
    before: Dict[str, Tuple[str, Optional[str]]],
    *,
    max_preload_files: int = 12,
    max_preload_total_chars: int = 12_000,
    max_preload_file_chars: int = 6_000,
) -> str:
    """Pre-seed workspace file tree (+ inline compact source snapshot on small repos or RepoMap)."""
    rels = sorted(
        r for r in before
        if not r.startswith(("tests_hidden/", ".am_"))
        and "__pycache__" not in r
        and not r.endswith(("durable.db", "durable.db-shm", "durable.db-wal"))
    )
    if not rels:
        return ""
    items = []
    for r in rels[:35]:
        txt = (before.get(r) or ("", None))[1]
        if txt is not None:
            sz = f"{len(txt)}ch"
        else:
            fp = ws.ws / r
            try:
                sz = f"{fp.stat().st_size}B" if fp.is_file() else "bin"
            except OSError:
                sz = "bin"
        items.append(f"{r} ({sz})")
    block = f"WORKSPACE FILES ({len(rels)}): " + ", ".join(items)
    if len(rels) > 35:
        block += f", ... (+{len(rels) - 35} more)"

    names = {Path(r).name.lower(): r for r in rels}
    hints: List[str] = []
    if "uv.lock" in names:
        hints.append("uv.lock detected -> prefer 'uv run' / 'uv pip'")
    elif "poetry.lock" in names:
        hints.append("poetry.lock detected -> prefer 'poetry run'")
    elif "pipfile" in names:
        hints.append("Pipfile detected -> prefer 'pipenv run'")
    elif "pyproject.toml" in names:
        hints.append("pyproject.toml detected -> prefer 'python -m pytest'")
    if "pnpm-lock.yaml" in names:
        hints.append("pnpm-lock.yaml detected -> prefer 'pnpm'")
    elif "yarn.lock" in names:
        hints.append("yarn.lock detected -> prefer 'yarn'")
    elif "package-lock.json" in names:
        hints.append("package-lock.json detected -> prefer 'npm'")
    if any(k in names for k in ("deno.json", "deno.jsonc", "deno.lock")):
        hints.append("Deno markers detected -> prefer 'deno'")
    if "cargo.toml" in names:
        hints.append("Cargo.toml detected -> prefer 'cargo test' / 'cargo check'")
    if "go.mod" in names:
        hints.append("go.mod detected -> prefer 'go test ./...'")
    if hints:
        block += "\nTOOLCHAIN HINTS: " + "; ".join(hints)

    # Compact multi-file source preload (v17.1.0): when the whole text workspace fits in
    # <= max_preload_files and <= max_preload_total_chars, inline numbered file contents at Turn 0
    # so the agent gets holistic cross-module visibility without burning 4-6 read_file turns.
    # Note: git fast snapshots store `(git:<sha>, None)` for clean tracked files, so read compact
    # files directly from disk only when total workspace file count is small (`<= max_preload_files + 8`).
    preload_candidates: List[Tuple[str, str]] = []
    preload_total = 0
    can_preload = len(rels) <= (max_preload_files + 8)
    if can_preload:
        for r in rels:
            fname_low = Path(r).name.lower()
            if fname_low in _TURN0_PRELOAD_SKIP_NAMES or _TURN0_PRELOAD_SENSITIVE_RE.search(r):
                continue
            if r.endswith((".min.js", ".min.css", ".map", ".gitignore")):
                continue
            txt = (before.get(r) or ("", None))[1]
            if txt is None:
                fp = ws.ws / r
                try:
                    if not fp.is_file():
                        continue
                    fsize = fp.stat().st_size
                    if fsize > max_preload_file_chars:
                        can_preload = False
                        break
                    raw_bytes = fp.read_bytes()
                    if b"\x00" in raw_bytes:
                        continue
                    txt = raw_bytes.decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
            if "\x00" in txt:
                continue
            if len(txt) > max_preload_file_chars:
                can_preload = False
                break
            preload_total += len(txt)
            if preload_total > max_preload_total_chars or len(preload_candidates) >= max_preload_files:
                can_preload = False
                break
            preload_candidates.append((r, txt))

    if can_preload and preload_candidates:
        ledger = getattr(ws, "_file_ledger", None)
        snap_parts = [
            "\nCOMPACT WORKSPACE SOURCE SNAPSHOT (preloaded at Turn 0 — no need to re-read unchanged files; edit directly with replace_in_file/apply_patch):"
        ]
        for r, txt in preload_candidates:
            if ledger is not None:
                try:
                    ledger.record_read(ws.ws / r)
                except Exception:
                    pass
            lines = txt.splitlines()
            numbered = "\n".join(f"{i}: {ln}" for i, ln in enumerate(lines, 1)) if lines else "(empty)"
            snap_parts.append(f"=== {r} ===\n{numbered}")
        block += "\n".join(snap_parts)
    elif len(rels) <= 15 and ws._repo_mapper_factory is not None:
        try:
            rm_res = ws.repo_map({"max_chars": 1000})
            rm_txt = str(rm_res.get("map") or "").strip()
            if rm_txt:
                block += f"\nREPOMAP:\n{rm_txt[:1000]}"
        except Exception:
            pass
    return block + "\n\n"


def attach_visual_som_recovery(llm: Any, tool: str, args: Dict[str, Any], obs: Dict[str, Any]) -> None:
    if tool not in ("browser_act", "pc_act"):
        return
    raw_rec = obs.get("receipt")
    rec: Dict[str, Any] = raw_rec if isinstance(raw_rec, dict) else {}
    unchanged = (rec.get("visual_state_changed") is False) or (obs.get("ok") is False)
    img_p = (
        rec.get("visual_screenshot_path")
        or obs.get("som_screenshot_path")
        or rec.get("annotated_screenshot_path")
    )
    if unchanged and img_p and hasattr(llm, "chat_multimodal") and Path(str(img_p)).is_file():
        try:
            vlm_resp = llm.chat_multimodal(
                f"UI action '{tool}' ({args}) did not verify a visual state change. Inspect this Set-of-Mark screenshot and suggest next locator/idx or diagnosis.",
                str(img_p),
                max_tokens=300,
                json_mode=False,
            )
            obs["vlm_som_recovery_hint"] = str(getattr(vlm_resp, "text", ""))[:500]
        except Exception:
            pass


def extract_post_edit_traceback_lock(output_text: str, edited_files: Sequence[str]) -> str:
    """Lock post-edit refinement onto the exact failing assertion/exception instead of drifting back to blind search."""
    txt = str(output_text or "")
    if not txt:
        return ""
    err_lines: List[str] = []
    for ln in txt.splitlines():
        s = ln.strip()
        if re.search(r"^(?:E\s+|FAILED\s+|AssertionError|AttributeError|TypeError|ImportError|NameError|ValueError)", s):
            err_lines.append(s[:180])
    if not err_lines:
        return ""
    uniq_files = list(dict.fromkeys(Path(f).name for f in edited_files if f))[:4]
    focus = " | ".join(err_lines[:4])
    return (
        f"[POST_EDIT_TRACEBACK_LOCK: Edited file(s) {uniq_files} still fail with: {focus}. "
        "Stay locked on this exact failure contract — inspect diagnostics (`lsp_query`) or the failing test assertions, "
        "refine the edited implementation with replace_in_file, and re-run verification instead of broad search loops.]"
    )


def extract_missing_symbol_guidance(output_text: str, workspace: Optional[Path] = None) -> str:
    """Detect ImportError/AttributeError missing symbols and direct synthesis toward target source & test contracts."""
    txt = str(output_text or "")
    if not txt:
        return ""
    findings: List[str] = []
    for m in re.finditer(r"cannot import name ['\"]([A-Za-z_][A-Za-z0-9_]*)['\"] from ['\"]([A-Za-z0-9_.]+)['\"]", txt):
        sym, mod = m.group(1), m.group(2)
        rel_mod = mod.replace(".", "/") + ".py"
        pkg_dir = mod.rsplit(".", 1)[0].replace(".", "/") if "." in mod else ""
        if workspace is not None and not (workspace / rel_mod).is_file():
            init_mod = mod.replace(".", "/") + "/__init__.py"
            if (workspace / init_mod).is_file():
                rel_mod = init_mod
        findings.append(f"symbol '{sym}' missing in '{rel_mod}' (package '{pkg_dir or rel_mod}')")
    for m in re.finditer(r"module ['\"]([A-Za-z0-9_.]+)['\"] has no attribute ['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]", txt):
        mod, sym = m.group(1), m.group(2)
        rel_mod = mod.replace(".", "/") + ".py"
        findings.append(f"attribute '{sym}' missing on '{rel_mod}'")
    if not findings:
        return ""
    uniq = list(dict.fromkeys(findings))[:4]
    return (
        "[MISSING_SYMBOL_SYNTHESIS_DIRECTIVE: " + "; ".join(uniq) + ". "
        "Do NOT waste turns grepping for symbols that have not been implemented yet. "
        "Read the failing test file to inspect exact expected signatures/return types and downstream package callers, "
        "implement the missing symbol(s) cleanly in the target module via replace_in_file, and re-run verification.]"
    )


def build_turn0_skill_hints(
    skill_catalog_store: Any,
    objective: str,
    *,
    max_chars: int = 1500,
) -> Tuple[str, List[str]]:
    """Auto-inject top 1-2 SHA-256-verified TIER_1_OFFICIAL skill excerpts at Turn 0 without slow scans."""
    if skill_catalog_store is None or not (objective or "").strip():
        return "", []
    try:
        if hasattr(skill_catalog_store, "counts_fast"):
            cnts = skill_catalog_store.counts_fast()
            if (cnts.get("skills", 0) + cnts.get("commands", 0)) == 0:
                return "", []
        hits = skill_catalog_store.search(objective, kind="skill", tier="TIER_1_OFFICIAL", limit=2)
        if not hits:
            return "", []
        parts: List[str] = ["[AUTO-SKILL HINTS (TIER_1_OFFICIAL, SHA-256 VERIFIED)]"]
        used_slugs: List[str] = []
        budget = max(400, int(max_chars))
        for hit in hits[:2]:
            loaded = skill_catalog_store.load_item(hit["slug"], kind="skill", max_chars=900)
            if not loaded.get("ok") or not loaded.get("sha256_verified"):
                continue
            excerpt = str(loaded.get("instructions") or "").strip()[:650]
            if not excerpt:
                continue
            entry = f"--- {loaded['slug']} ({loaded['source']}) ---\n{excerpt}"
            if sum(len(x) for x in parts) + len(entry) > budget:
                break
            parts.append(entry)
            used_slugs.append(str(loaded["slug"]))
        if not used_slugs:
            return "", []
        return "\n".join(parts) + "\n", used_slugs
    except Exception:
        return "", []


def build_anti_stagnation_edit_nudge(
    *,
    turn: int,
    max_turns: int,
    tool_log: Sequence[Dict[str, Any]],
    verify_cmd: Optional[str],
    execution_mode: str = "act",
    recent_observations: Optional[Sequence[str]] = None,
    workspace: Optional[Path] = None,
) -> str:
    """Emit a mid-budget edit nudge (enriched with missing-symbol diagnosis) if no edit has succeeded."""
    if not verify_cmd or execution_mode.strip().lower() == "plan" or max_turns < 8:
        return ""
    half = max(6, max_turns // 2)
    checkpoints = (half, max(half + 1, max_turns - 3))
    if turn not in checkpoints:
        return ""
    if any(bool(e.get("ok")) and e.get("tool") in ("replace_in_file", "write_file", "apply_patch") for e in tool_log):
        return ""
    miss_hint = ""
    if recent_observations:
        miss_hint = extract_missing_symbol_guidance("\n".join(recent_observations), workspace)
    base_msg = (
        f"[ANTI_STAGNATION_EDIT_NUDGE: Turn {turn}/{max_turns} reached with 0 source edits via "
        "replace_in_file/apply_patch. Stop read-only exploration/scratch scripts now: locate files fast with "
        "glob_files, apply the minimal targeted multi-file fix via apply_patch or replace_in_file, and run verify_cmd.]"
    )
    return f"{base_msg}\n{miss_hint}" if miss_hint else base_msg


def microcompact_stale_reads(messages: List[Dict[str, Any]], *, min_chars: int = 800) -> List[Dict[str, Any]]:
    """Supersede older redundant read_file tool outputs when the same file is re-read or mutated later."""
    last_seen_idx: Dict[str, int] = {}
    file_events: List[Tuple[int, str, bool]] = []

    for idx, m in enumerate(messages):
        if m.get("role") != "tool":
            continue
        raw = str(m.get("content") or "")
        if len(raw) < min_chars and '"written":' not in raw and '"replaced_in":' not in raw:
            continue
        try:
            parsed = json.loads(raw) if raw.lstrip().startswith("{") else None
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            if "file" in parsed and "content" in parsed:
                fp = str(parsed["file"])
                last_seen_idx[fp] = idx
                file_events.append((idx, fp, False))
            elif "written" in parsed or "replaced_in" in parsed:
                fp = str(parsed.get("written") or parsed.get("replaced_in"))
                last_seen_idx[fp] = idx
                file_events.append((idx, fp, True))

    if not file_events:
        return messages
    out = [dict(m) for m in messages]
    for idx, fp, is_mut in file_events:
        if is_mut:
            continue
        if idx < last_seen_idx.get(fp, idx):
            orig = str(out[idx].get("content") or "")
            if len(orig) >= min_chars and not orig.startswith("[SUPERSEDED_READ"):
                out[idx]["content"] = json.dumps(
                    {"file": fp, "superseded": True, "chars_saved": len(orig), "note": "SUPERSEDED_BY_NEWER_READ_OR_EDIT"},
                    separators=(",", ":"),
                )
    return out


def condense_messages(messages: List[Dict[str, Any]], max_chars: int = 45_000) -> List[Dict[str, Any]]:
    """Cache-friendly half-window tombstone condensation preserving atomic assistant/tool_calls groups."""
    total = sum(msg_char_len(m) for m in messages)
    if total <= max_chars or len(messages) <= 8:
        return messages

    head = list(messages[:2])
    tail_start = max(2, len(messages) - 6)
    while tail_start > 2 and messages[tail_start].get("role") == "tool":
        tail_start -= 1
    tail = list(messages[tail_start:])
    middle = list(messages[2:tail_start])

    while middle and (sum(msg_char_len(m) for m in head + middle + tail) > max_chars):
        c0 = str(middle[0].get("content") or "")
        if len(middle) == 1 and c0.startswith("[CONDENSATION_TOMBSTONE"):
            break
        starts_with_tombstone = c0.startswith("[CONDENSATION_TOMBSTONE")
        min_evict = 2 if (starts_with_tombstone and len(middle) >= 2) else 1
        half = max(min_evict, len(middle) // 2)
        while half < len(middle) and middle[half].get("role") == "tool":
            half += 1
        evicted = middle[:half]
        middle = middle[half:]
        markers: List[str] = []
        compacted_chars = 0
        covered = 0
        for m in evicted:
            c = str(m.get("content") or "")
            compacted_chars += msg_char_len(m)
            m_prev = re.match(r"\[CONDENSATION_TOMBSTONE covered_messages=(\d+)", c)
            covered += int(m_prev.group(1)) if m_prev else 1
            for ln in c.splitlines():
                if ln.startswith("[PINNED STATE:"):
                    inner = ln[len("[PINNED STATE:"):].rstrip("]").strip()
                    if inner and inner not in markers:
                        markers.append(inner[:140])
                elif any(k in ln for k in ('"written":', '"replaced_in":', '"replaced":', '"exit_code":', '"checkpoint":', '"error":')):
                    s_ln = ln.strip()[:140]
                    if s_ln not in markers:
                        markers.append(s_ln)
        pin_note = f"[PINNED STATE: {' | '.join(markers[:5])}]" if markers else "[PINNED STATE: none]"
        tombstone = {
            "role": "user",
            "content": f"[CONDENSATION_TOMBSTONE covered_messages={covered} chars_compacted={compacted_chars}]\n{pin_note}",
        }
        middle = [tombstone] + middle
        if len(middle) == 1:
            break

    return head + middle + tail


def safe_compact_messages(
    messages: List[Dict[str, Any]],
    *,
    max_chars: int = 45_000,
    breaker_state: Optional[Dict[str, int]] = None,
    microcompact_fn: Callable[[List[Dict[str, Any]]], List[Dict[str, Any]]] = microcompact_stale_reads,
    condense_fn: Callable[..., List[Dict[str, Any]]] = condense_messages,
) -> List[Dict[str, Any]]:
    """Circuit-breaker-wrapped two-stage compaction: microcompact stale reads -> tombstone condense."""
    try:
        micro = microcompact_fn(messages)
        return condense_fn(micro, max_chars=max_chars)
    except Exception:
        if breaker_state is not None:
            breaker_state["tripped"] = breaker_state.get("tripped", 0) + 1
        if len(messages) <= 8:
            return messages
        tail_idx = max(2, len(messages) - 6)
        while tail_idx > 2 and messages[tail_idx].get("role") == "tool":
            tail_idx -= 1
        return list(messages[:2]) + list(messages[tail_idx:])


def compute_unified_diff(
    before: Dict[str, Tuple[str, Optional[str]]],
    after: Dict[str, Tuple[str, Optional[str]]],
    changed: List[str],
    *,
    workspace: Optional[Path] = None,
) -> str:
    import subprocess

    def _resolve_text(entry: Optional[Tuple[str, Optional[str]]], rel: str) -> Optional[str]:
        if entry is None:
            return ""
        digest, txt = entry
        if txt is not None:
            return txt
        if workspace is not None and digest.startswith("git:"):
            try:
                p = subprocess.run(
                    ["git", "show", f"HEAD:{rel}"],
                    cwd=str(workspace),
                    capture_output=True,
                    timeout=5.0,
                    check=False,
                )
                if p.returncode == 0:
                    return p.stdout.decode("utf-8")
            except Exception:
                return None
        return None

    chunks: List[str] = []
    for rel in changed[:40]:
        a = _resolve_text(before.get(rel), rel)
        b = _resolve_text(after.get(rel), rel)
        if a is None or b is None:
            chunks.append(f"--- {rel} (binary changed)")
            continue
        chunks.extend(difflib.unified_diff(a.splitlines(), b.splitlines(), f"a/{rel}", f"b/{rel}", lineterm="", n=2))
    return "\n".join(chunks)


def run_independent_judge(
    llm: Any,
    objective: str,
    summary: str,
    diff: str,
    verification: Optional[Dict[str, Any]],
    *,
    exclude: List[str],
) -> Dict[str, Any]:
    content = (
        f"OBJECTIVE:\n{objective}\n\nAGENT SUMMARY (untrusted claim):\n{summary}\n\nDIFF:\n{clip(diff, 14000) or '(no file changes)'}\n\n"
        f"ACCEPTANCE CHECK: {json.dumps(verification) if verification else 'none provided'}"
    )
    msgs = [{"role": "system", "content": JUDGE_PROMPT}, {"role": "user", "content": content}]
    independent = any(p not in exclude for p in llm.available())
    try:
        r = llm.chat(msgs, max_tokens=1500, temperature=0.0, json_mode=True, exclude=exclude if independent else None)
        obj = extract_json_object(r.text)
        verdict = str(obj.get("verdict", "UNSURE")).upper()
        return {
            "provider": r.provider,
            "model": r.model,
            "independent_provider": r.provider not in exclude,
            "verdict": verdict if verdict in ("PASS", "FAIL", "UNSURE") else "UNSURE",
            "confidence": obj.get("confidence"),
            "reasons": obj.get("reasons", [])[:6],
        }
    except Exception:
        try:
            r = llm.chat(msgs, max_tokens=1500, temperature=0.0, json_mode=True, exclude=None)
            obj = extract_json_object(r.text)
            verdict = str(obj.get("verdict", "UNSURE")).upper()
            return {
                "provider": r.provider,
                "model": r.model,
                "independent_provider": False,
                "verdict": verdict if verdict in ("PASS", "FAIL", "UNSURE") else "UNSURE",
                "confidence": obj.get("confidence"),
                "reasons": obj.get("reasons", [])[:6],
            }
        except Exception as exc:
            return {"verdict": "UNAVAILABLE", "error": f"{type(exc).__name__}: {str(exc)[:200]}", "independent_provider": False}


def resolve_best_of_n_worktrees(
    llm: Any,
    workspace: Path | str,
    candidates: Sequence[Dict[str, Any]],
    verify_fn: Callable[[Path], Tuple[bool, str]],
    *,
    objective: str = "Best-of-N candidate verification",
    apply_winner: bool = True,
) -> Dict[str, Any]:
    """Execute multi-hypothesis candidate mutations in isolated worktrees via BehaviorBestOfNEngine."""
    from am_ua.execution.best_of_n import BehaviorBestOfNEngine

    cand_list = list(candidates)
    if not cand_list:
        return {"ok": False, "error": "candidates must be non-empty"}

    def _runner(cand_ws: Path, idx: int) -> Dict[str, Any]:
        spec = cand_list[max(0, min(len(cand_list) - 1, idx - 1))]
        changed: List[str] = []
        for rel, content in (spec.get("files") or {}).items():
            dst = (cand_ws / str(rel)).resolve()
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(str(content), encoding="utf-8", newline="\n")
            changed.append(str(rel))
        passed, note = verify_fn(cand_ws)
        return {
            "status": "VERIFIED" if passed else "FAILED",
            "verification": {"passed": bool(passed), "note": note},
            "turns": 1,
            "changed_files": changed,
            "diff": "\n".join(changed),
            "final_summary": note,
        }

    bo_res = BehaviorBestOfNEngine(llm=llm).run_code_best_of_n(
        objective=objective,
        workspace=workspace,
        runner_fn=_runner,
        n=len(cand_list),
        use_llm_judge=False,
        parallel=len(cand_list) > 1,
        post_sync_verify_fn=(lambda ws_p: bool(verify_fn(ws_p)[0])) if apply_winner else None,
    )
    return {
        "ok": bool(bo_res.get("winner_candidate_id")) and bool(bo_res.get("winner_passed_oracle")) and not bool(bo_res.get("rolled_back")),
        "best_of_n": bo_res,
    }


def run_live_best_of_n_trajectories(
    loop_cls: Any,
    *,
    seal_guard: Any,
    llm: Any,
    pc_engine: Any,
    skill_forge: Any,
    objective: str,
    workspace: Path | str,
    verify_cmd: str,
    n: int = 3,
    max_turns: int = 25,
    early_stop_on_first_verified: bool = True,
    use_judge: bool = False,
    ace_context_rules: Optional[str] = None,
    post_sync_verify_fn: Optional[Callable[[Path], bool]] = None,
) -> Dict[str, Any]:
    """Run up to `n` diverse live AgentLoop trajectories in isolated sandboxes with PYTHONPATH isolation and post-mortem escalation."""
    from am_ua.execution.best_of_n import BehaviorBestOfNEngine

    strategies: Tuple[Tuple[str, str], ...] = (
        ("react", "general_engineer"),
        ("sparc", "tdd_enforcer"),
        ("hierarchical", "build_error_resolver"),
        ("react", "tdd_enforcer"),
        ("sparc", "general_engineer"),
    )
    avail_provs = list(llm.available()) if llm and hasattr(llm, "available") else []
    prov_schedule: List[Optional[str]] = []
    for p in ("groq", "openrouter", "nvidia", "gemini", "cerebras"):
        if p in avail_provs:
            prov_schedule.append(p)
    for p in avail_provs:
        if p not in prov_schedule:
            prov_schedule.append(p)
    prior_notes: List[str] = []
    run_records: List[Any] = []
    target_ws = Path(workspace).resolve()

    def _live_runner(cand_ws: Path, idx: int) -> Any:
        wf, rl = strategies[(idx - 1) % len(strategies)]
        pref_prov = prov_schedule[(idx - 1) % len(prov_schedule)] if prov_schedule else None
        cand_obj = objective
        if prior_notes:
            cand_obj += (
                "\n\n[PRIOR ATTEMPT POST-MORTEM — DO NOT REPEAT FAILED APPROACH]\n"
                + "\n".join(prior_notes[-2:])
            )
        old_pypath = os.environ.get("PYTHONPATH")
        py_parts = [str(cand_ws / "src"), str(cand_ws)] if (cand_ws / "src").is_dir() else [str(cand_ws)]
        if old_pypath:
            py_parts.append(old_pypath)
        os.environ["PYTHONPATH"] = os.pathsep.join(py_parts)
        try:
            cand_engine = DurableExecutionEngine(cand_ws.parent / f"{cand_ws.name}_durable.db")
            cand_loop = loop_cls(
                engine=cand_engine,
                seal_guard=seal_guard,
                llm=llm,
                pc_engine=pc_engine,
                skill_forge=skill_forge,
            )
            res = cand_loop.run(
                objective=cand_obj,
                workspace=cand_ws,
                verify_cmd=verify_cmd,
                max_turns=max_turns,
                actor_provider=pref_prov,
                workflow=wf,
                role=rl,
                use_judge=use_judge,
                ace_context_rules=ace_context_rules,
            )
        finally:
            if old_pypath is None:
                os.environ.pop("PYTHONPATH", None)
            else:
                os.environ["PYTHONPATH"] = old_pypath

        run_records.append(res)
        passed = bool(res.verification and res.verification.get("passed"))
        if not passed:
            prior_notes.append(
                f"- Attempt {idx} ({wf}/{rl}) ended with status={res.status} turns={res.turns} changed={res.changed_files}: {str(res.final_summary)[:220]}"
            )
        return res

    bo_res = BehaviorBestOfNEngine(llm=llm).run_code_best_of_n(
        objective=objective,
        workspace=target_ws,
        runner_fn=_live_runner,
        n=n,
        early_stop_on_first_verified=early_stop_on_first_verified,
        use_llm_judge=False,
        parallel=not early_stop_on_first_verified,
        post_sync_verify_fn=post_sync_verify_fn,
    )
    agg_prompt = sum(int(r.tokens.get("prompt", 0)) for r in run_records)
    agg_comp = sum(int(r.tokens.get("completion", 0)) for r in run_records)
    agg_turns = sum(int(r.turns) for r in run_records)
    agg_calls = sum(int(r.llm_calls) for r in run_records)
    provs: List[str] = []
    for r in run_records:
        for p in r.actor_providers:
            if p not in provs:
                provs.append(p)
    return {
        "ok": bool(bo_res.get("winner_passed_oracle")) and not bool(bo_res.get("rolled_back")),
        "best_of_n": bo_res,
        "attempts_run": len(run_records),
        "turns_total": agg_turns,
        "llm_calls_total": agg_calls,
        "tokens_total": {"prompt": agg_prompt, "completion": agg_comp},
        "providers": provs,
        "last_status": run_records[-1].status if run_records else "NONE",
    }


__all__ = [
    "attach_visual_som_recovery",
    "build_anti_stagnation_edit_nudge",
    "build_turn0_inventory",
    "build_turn0_skill_hints",
    "compose_system_prompt",
    "compute_unified_diff",
    "condense_messages",
    "extract_missing_symbol_guidance",
    "extract_post_edit_traceback_lock",
    "microcompact_stale_reads",
    "msg_char_len",
    "resolve_best_of_n_worktrees",
    "run_independent_judge",
    "run_live_best_of_n_trajectories",
    "safe_compact_messages",
]
