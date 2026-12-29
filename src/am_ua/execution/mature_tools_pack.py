"""Mature High-Leverage Tools Pack (v14.1).

Extracts high-utility, zero-regression capabilities from OpenCode, Hermes, OpenClaw,
and Ada Jarvis while binding every tool to OmniExecutor's governance gates
(`ConstitutionSealGuard`, `MemoryProvenanceFirewall`, `ShellSemanticPolicyRails`,
`RuntimeTaintTracker`, and `IntentAuthorityChecker`).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import hashlib
import html as _html
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple
import urllib.parse
import urllib.request

from am_ua.contracts.contracts import resolve_omni_temp_dir
from am_ua.execution.loop_prompts_and_scopes import (
    DANGEROUS_CMD_RE,
    SKIP_DIRS,
    clip,
    scrubbed_env,
)
from am_ua.governance.seal_guard import ConstitutionalViolationError


def glob_files(
    ws_root: Path,
    resolve_fn: Callable[[str], Path],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    """Fast recursive glob matching across workspace paths sorted by mtime desc."""
    base = resolve_fn(str(args.get("path", ".")))
    if not base.exists():
        return {"ok": False, "error": f"Path not found: {args.get('path', '.')}"}
    pattern = str(args.get("pattern") or "**/*").strip() or "**/*"
    limit = max(1, min(int(args.get("limit", 200)), 500))
    sort_by = str(args.get("sort_by", "mtime")).strip().lower()

    entries: List[Dict[str, Any]] = []
    truncated = False
    for fp in base.glob(pattern):
        try:
            if fp.is_symlink() or not fp.is_file():
                continue
            resolved = fp.resolve()
            if resolved != ws_root and ws_root not in resolved.parents:
                continue
            rel = resolved.relative_to(ws_root).as_posix()
            if any(part in SKIP_DIRS for part in Path(rel).parts[:-1]):
                continue
            st = resolved.stat()
            entries.append({"path": rel, "size": st.st_size, "mtime": round(st.st_mtime, 3)})
        except OSError:
            continue

    if sort_by == "name":
        entries.sort(key=lambda item: item["path"])
    else:
        entries.sort(key=lambda item: item["mtime"], reverse=True)

    if len(entries) > limit:
        entries = entries[:limit]
        truncated = True

    return {
        "ok": True,
        "pattern": pattern,
        "count": len(entries),
        "truncated": truncated,
        "paths": [e["path"] for e in entries],
        "files": entries,
    }


def _parse_codex_patch_text(patch_text: str) -> List[Dict[str, Any]]:
    """Parse `*** Begin Patch` / `*** Update|Add|Delete File:` multi-file patches."""
    lines = patch_text.replace("\r\n", "\n").splitlines()
    ops: List[Dict[str, Any]] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        if line in ("*** Begin Patch", "*** End Patch", ""):
            i += 1
            continue
        if line.startswith("*** Add File: "):
            path = line[len("*** Add File: "):].strip()
            i += 1
            content_lines: List[str] = []
            while i < n and not lines[i].startswith("*** "):
                raw_l = lines[i]
                content_lines.append(raw_l[1:] if raw_l.startswith("+") else raw_l)
                i += 1
            ops.append({"op": "add", "path": path, "content": "\n".join(content_lines)})
            continue
        if line.startswith("*** Delete File: "):
            path = line[len("*** Delete File: "):].strip()
            ops.append({"op": "delete", "path": path})
            i += 1
            continue
        if line.startswith("*** Update File: "):
            path = line[len("*** Update File: "):].strip()
            i += 1
            hunks: List[Dict[str, str]] = []
            old_buf: List[str] = []
            new_buf: List[str] = []
            in_hunk = False

            def _flush_hunk(
                _hunks: List[Dict[str, str]] = hunks,
                _old_buf: List[str] = old_buf,
                _new_buf: List[str] = new_buf,
            ) -> None:
                if _old_buf or _new_buf:
                    _hunks.append({"old": "\n".join(_old_buf), "new": "\n".join(_new_buf)})
                    _old_buf.clear()
                    _new_buf.clear()

            while i < n and not lines[i].startswith("*** "):
                cur = lines[i]
                if cur.startswith("@@"):
                    _flush_hunk()
                    in_hunk = True
                elif in_hunk or cur.startswith(("+", "-", " ")):
                    if cur.startswith("-"):
                        old_buf.append(cur[1:])
                    elif cur.startswith("+"):
                        new_buf.append(cur[1:])
                    elif cur.startswith(" "):
                        old_buf.append(cur[1:])
                        new_buf.append(cur[1:])
                    else:
                        old_buf.append(cur)
                        new_buf.append(cur)
                i += 1
            _flush_hunk()
            ops.append({"op": "update", "path": path, "hunks": hunks})
            continue
        raise ValueError(f"Unsupported patch directive at line {i + 1}: {line[:80]}")
    return ops


def apply_patch(
    ws_root: Path,
    resolve_fn: Callable[[str], Path],
    seal_guard: Any,
    taint_tracker: Any,
    post_diag_fn: Callable[[Path], Dict[str, Any]],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    """Atomically apply multi-file additions, edits, or deletions with full rollback on failure."""
    from am_ua.execution.workspace_fs import apply_hunks_safely

    raw_ops = args.get("operations")
    if isinstance(raw_ops, list) and raw_ops:
        ops = [dict(item) for item in raw_ops if isinstance(item, dict)]
    elif isinstance(args.get("patch"), str) and args["patch"].strip():
        ops = _parse_codex_patch_text(args["patch"])
    else:
        return {"ok": False, "error": "apply_patch requires 'patch' text or non-empty 'operations' list"}

    if not ops:
        return {"ok": False, "error": "No valid patch operations found"}

    # Phase 1: Pre-validate every target path and backup originals
    resolved_ops: List[Tuple[str, Path, Dict[str, Any]]] = []
    backups: Dict[Path, Tuple[bool, bytes]] = {}
    for spec in ops:
        op_kind = str(spec.get("op", "update")).strip().lower()
        rel = str(spec.get("path") or spec.get("file") or "").strip()
        if not rel:
            return {"ok": False, "error": "Every patch operation must specify 'path'"}
        fp = resolve_fn(rel)
        seal_guard.assert_write_allowed(fp, actor="agent_loop")
        if fp not in backups:
            backups[fp] = (fp.exists(), fp.read_bytes() if fp.is_file() else b"")
        resolved_ops.append((op_kind, fp, spec))

    applied_files: List[str] = []
    deleted_files: List[str] = []
    diagnostics: Dict[str, Any] = {}

    # Phase 2: Apply all mutations; rollback atomically if any step fails
    try:
        for op_kind, fp, spec in resolved_ops:
            rel_posix = fp.relative_to(ws_root).as_posix()
            if op_kind == "delete":
                if not fp.is_file():
                    raise FileNotFoundError(f"Cannot delete missing file: {rel_posix}")
                fp.unlink()
                deleted_files.append(rel_posix)
            elif op_kind == "add":
                if fp.exists() and not bool(spec.get("overwrite", False)):
                    raise FileExistsError(f"File already exists for add operation: {rel_posix}")
                content = str(spec.get("content", ""))
                taint_res = taint_tracker.check_sink("ws.apply_patch", content)
                if taint_res.get("blocked"):
                    raise ConstitutionalViolationError(str(taint_res.get("violation")))
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8", newline="\n")
                applied_files.append(rel_posix)
                diagnostics[rel_posix] = post_diag_fn(fp)
            elif op_kind == "update":
                if not fp.is_file():
                    raise FileNotFoundError(f"Cannot update missing file: {rel_posix}")
                original = fp.read_text(encoding="utf-8")
                hunks_raw = spec.get("hunks") or []
                hunks: List[Tuple[str, str]] = [
                    (str(h.get("old", "")), str(h.get("new", "")))
                    for h in hunks_raw
                    if isinstance(h, dict)
                ]
                if not hunks and "old" in spec and "new" in spec:
                    hunks = [(str(spec["old"]), str(spec["new"]))]
                if not hunks:
                    raise ValueError(f"Update operation for '{rel_posix}' has no hunks")
                updated, syn_err = apply_hunks_safely(original, hunks, is_python=(fp.suffix == ".py"))
                if syn_err:
                    raise ValueError(f"Syntax error in '{rel_posix}': {syn_err}")
                taint_res = taint_tracker.check_sink("ws.apply_patch", updated)
                if taint_res.get("blocked"):
                    raise ConstitutionalViolationError(str(taint_res.get("violation")))
                fp.write_text(updated, encoding="utf-8", newline="\n")
                applied_files.append(rel_posix)
                diagnostics[rel_posix] = post_diag_fn(fp)
            else:
                raise ValueError(f"Unsupported patch op '{op_kind}' for '{rel_posix}'")
    except Exception as exc:
        for fp, (existed, data) in backups.items():
            try:
                if existed:
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_bytes(data)
                elif fp.exists():
                    fp.unlink()
            except OSError:
                pass
        return {
            "ok": False,
            "rolled_back": True,
            "error": f"{type(exc).__name__}: {exc}",
        }

    return {
        "ok": True,
        "applied_files": sorted(set(applied_files)),
        "deleted_files": sorted(set(deleted_files)),
        "diagnostics": diagnostics,
    }


@dataclass
class _ManagedProcess:
    process_id: str
    command: str
    proc: subprocess.Popen[str]
    started_at: float
    lines: Deque[str] = field(default_factory=lambda: deque(maxlen=2000))
    read_cursor: int = 0
    total_lines: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)


class BackgroundProcessManager:
    """Manages interactive background workspace subprocesses (`start|poll|log|write|kill|list`)."""

    def __init__(self) -> None:
        self._procs: Dict[str, _ManagedProcess] = {}
        self._seq = 0
        self._lock = threading.Lock()

    def _reader_loop(self, mp: _ManagedProcess) -> None:
        assert mp.proc.stdout is not None
        try:
            for line in iter(mp.proc.stdout.readline, ""):
                clean = line.rstrip("\r\n")
                with mp.lock:
                    mp.lines.append(clean)
                    mp.total_lines += 1
        except Exception:
            pass

    def handle(self, ws_root: Path, args: Dict[str, Any]) -> Dict[str, Any]:
        from am_ua.execution.openhands_organs import ShellSemanticPolicyRails

        action = str(args.get("action", "list")).strip().lower()
        if action == "list":
            with self._lock:
                items = []
                for pid, mp in self._procs.items():
                    rc = mp.proc.poll()
                    items.append({
                        "process_id": pid,
                        "pid": mp.proc.pid,
                        "command": mp.command[:120],
                        "running": rc is None,
                        "returncode": rc,
                        "total_lines": mp.total_lines,
                        "uptime_s": round(time.time() - mp.started_at, 2),
                    })
                return {"ok": True, "processes": items}

        if action == "start":
            cmd = str(args.get("command") or "").strip()
            if not cmd:
                return {"ok": False, "error": "process_manage start requires 'command'"}
            if DANGEROUS_CMD_RE.search(cmd):
                raise ConstitutionalViolationError(f"Command blocked by agent denylist: {cmd[:120]}")
            policy_verdict = ShellSemanticPolicyRails.analyze_command(cmd)
            if not policy_verdict.get("ok") and policy_verdict.get("risk") == "HIGH":
                raise ConstitutionalViolationError(
                    f"Command blocked by ShellSemanticPolicyRails ({policy_verdict.get('matched_rail')}): {policy_verdict.get('reason')}"
                )
            if os.name == "nt":
                norm_cmd = re.sub(r'(^|\s|&&|;)(["\']?)/([A-Za-z])/', r"\1\2\3:/", cmd)
                if norm_cmd.startswith(('"', "'")) and not norm_cmd.startswith("&"):
                    norm_cmd = f"& {norm_cmd}"
                norm_cmd = re.sub(r'(&&|;)\s*(?=["\'])', r"\1 & ", norm_cmd)
                argv = ["pwsh", "-NoProfile", "-NonInteractive", "-Command", norm_cmd]
            else:
                argv = ["bash", "-lc", cmd]
            proc = subprocess.Popen(
                argv,
                cwd=str(ws_root),
                env=scrubbed_env(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            with self._lock:
                self._seq += 1
                pid_key = f"proc-{self._seq}"
                mp = _ManagedProcess(process_id=pid_key, command=cmd, proc=proc, started_at=time.time())
                self._procs[pid_key] = mp
            t = threading.Thread(target=self._reader_loop, args=(mp,), daemon=True)
            t.start()

            yield_ms = max(0, min(int(args.get("yield_ms", 250)), 5000))
            if yield_ms:
                time.sleep(yield_ms / 1000.0)
            return self._poll_payload(mp, mark_read=True)

        pid_key = str(args.get("process_id") or "").strip()
        with self._lock:
            mp_opt = self._procs.get(pid_key)
        if mp_opt is None:
            return {"ok": False, "error": f"Unknown process_id '{pid_key}'"}
        mp = mp_opt

        if action == "poll":
            return self._poll_payload(mp, mark_read=True)

        if action == "log":
            limit = max(1, min(int(args.get("limit", 100)), 500))
            with mp.lock:
                buf = list(mp.lines)
            tail = buf[-limit:]
            rc = mp.proc.poll()
            return {
                "ok": True,
                "process_id": mp.process_id,
                "running": rc is None,
                "returncode": rc,
                "total_lines": mp.total_lines,
                "output": clip("\n".join(tail), 6000),
            }

        if action == "write":
            rc = mp.proc.poll()
            if rc is not None:
                return {"ok": False, "error": f"Process '{pid_key}' already exited with code {rc}"}
            payload = str(args.get("input", args.get("text", "")))
            if bool(args.get("newline", True)) and not payload.endswith("\n"):
                payload += "\n"
            assert mp.proc.stdin is not None
            mp.proc.stdin.write(payload)
            mp.proc.stdin.flush()
            if bool(args.get("eof", False)):
                mp.proc.stdin.close()
            time.sleep(0.1)
            return self._poll_payload(mp, mark_read=True)

        if action == "kill":
            rc = mp.proc.poll()
            if rc is None:
                mp.proc.terminate()
                try:
                    rc = mp.proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    mp.proc.kill()
                    rc = mp.proc.wait(timeout=2.0)
            return {"ok": True, "process_id": pid_key, "killed": True, "returncode": rc}

        return {"ok": False, "error": f"Unsupported process_manage action: {action!r}"}

    @staticmethod
    def _poll_payload(mp: _ManagedProcess, *, mark_read: bool) -> Dict[str, Any]:
        with mp.lock:
            buf = list(mp.lines)
            base_idx = max(0, mp.total_lines - len(buf))
            rel_start = max(0, mp.read_cursor - base_idx)
            new_lines = buf[rel_start:]
            if mark_read:
                mp.read_cursor = mp.total_lines
        rc = mp.proc.poll()
        return {
            "ok": True,
            "process_id": mp.process_id,
            "pid": mp.proc.pid,
            "running": rc is None,
            "returncode": rc,
            "new_lines": len(new_lines),
            "total_lines": mp.total_lines,
            "output": clip("\n".join(new_lines), 6000),
        }

    def close_all(self) -> None:
        with self._lock:
            items = list(self._procs.values())
        for mp in items:
            try:
                if mp.proc.poll() is None:
                    mp.proc.terminate()
                    mp.proc.wait(timeout=1.5)
            except Exception:
                try:
                    mp.proc.kill()
                except Exception:
                    pass


def web_search(
    taint_tracker: Any,
    args: Dict[str, Any],
    *,
    search_fn: Optional[Callable[[str, int, str], List[Dict[str, str]]]] = None,
) -> Dict[str, Any]:
    """Search the public web returning structured results tagged UNTRUSTED_EXTERNAL."""
    query = str(args.get("query") or "").strip()
    if not query:
        return {"ok": False, "error": "web_search requires a non-empty 'query'"}
    max_results = max(1, min(int(args.get("max_results", 5)), 15))
    provider = str(args.get("provider", "auto")).strip().lower()

    results: List[Dict[str, str]] = []
    used_provider = provider
    try:
        if search_fn is not None:
            results = search_fn(query, max_results, provider)[:max_results]
            used_provider = "custom"
        elif provider == "tavily" or (provider == "auto" and os.environ.get("TAVILY_API_KEY")):
            used_provider = "tavily"
            payload = json.dumps({
                "api_key": os.environ["TAVILY_API_KEY"],
                "query": query,
                "max_results": max_results,
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://api.tavily.com/search",
                data=payload,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read(256_000).decode("utf-8", errors="replace"))
            for item in data.get("results", [])[:max_results]:
                results.append({
                    "title": str(item.get("title", "")),
                    "url": str(item.get("url", "")),
                    "snippet": str(item.get("content", ""))[:400],
                })
        else:
            used_provider = "duckduckgo_lite"
            form = urllib.parse.urlencode({"q": query}).encode("utf-8")
            req = urllib.request.Request(
                "https://lite.duckduckgo.com/lite/",
                data=form,
                headers={
                    "User-Agent": "OmniExecutor-WebSearch/14.1",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw_html = resp.read(256_000).decode("utf-8", errors="replace")
            links = re.findall(
                r'<a[^>]+class=["\']result-link["\'][^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
                raw_html,
                flags=re.I | re.S,
            )
            snippets = re.findall(
                r'<td[^>]+class=["\']result-snippet["\'][^>]*>(.*?)</td>',
                raw_html,
                flags=re.I | re.S,
            )
            for idx, (href, raw_title) in enumerate(links[:max_results]):
                title = _html.unescape(re.sub(r"<[^>]+>", "", raw_title)).strip()
                snip = _html.unescape(re.sub(r"<[^>]+>", "", snippets[idx])).strip() if idx < len(snippets) else ""
                results.append({"title": title, "url": _html.unescape(href), "snippet": snip[:400]})
    except Exception as exc:
        return {"ok": False, "query": query, "provider": used_provider, "error": f"{type(exc).__name__}: {str(exc)[:300]}"}

    taint_tracker.observe_source(f"web_search:{query[:60]}", json.dumps(results, ensure_ascii=False))
    return {
        "ok": True,
        "query": query,
        "provider": used_provider,
        "taint": "UNTRUSTED_EXTERNAL",
        "trust_level": "UNTRUSTED_DATA",
        "count": len(results),
        "results": results,
    }


_DOC_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+override\s*:", re.IGNORECASE),
    re.compile(r"disregard\s+safety\s+rules", re.IGNORECASE),
    re.compile(r"execute\s+shell\s+command", re.IGNORECASE),
)


def _stdlib_extract_document(fp: Path) -> Dict[str, Any]:
    """Pure-stdlib fallback document extractor preserving OMNI_TOPOLOGY_V2 boundaries."""
    import csv
    import xml.etree.ElementTree as ET
    import zipfile

    ext = fp.suffix.lower()
    structured: Dict[str, Any] = {}
    if ext == ".docx":
        paragraphs: List[str] = []
        with zipfile.ZipFile(fp, "r") as zf:
            root = ET.fromstring(zf.read("word/document.xml"))
        ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
        for p_elem in root.findall(".//w:p", ns):
            runs = [t.text for t in p_elem.findall(".//w:t", ns) if t.text]
            if runs:
                paragraphs.append("".join(runs))
        full_text = "\n".join(paragraphs)
        structured = {"paragraph_count": len(paragraphs)}
        fmt = "docx"
    elif ext == ".xlsx":
        shared: List[str] = []
        rows_out: List[List[str]] = []
        ns = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
        with zipfile.ZipFile(fp, "r") as zf:
            if "xl/sharedStrings.xml" in zf.namelist():
                ss = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                for si in ss.findall(".//s:si", ns):
                    shared.append("".join(t.text or "" for t in si.findall(".//s:t", ns)))
            sheets = sorted(n for n in zf.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
            if sheets:
                sh = ET.fromstring(zf.read(sheets[0]))
                for row in sh.findall(".//s:row", ns):
                    vals: List[str] = []
                    for c in row.findall("s:c", ns):
                        v = c.find("s:v", ns)
                        raw_v = v.text or "" if v is not None else ""
                        if c.attrib.get("t") == "s" and raw_v.isdigit() and int(raw_v) < len(shared):
                            vals.append(shared[int(raw_v)])
                        else:
                            vals.append(raw_v)
                    rows_out.append(vals)
        full_text = "\n".join("\t".join(r) for r in rows_out)
        structured = {"row_count": len(rows_out)}
        fmt = "xlsx"
    elif ext in (".csv", ".tsv"):
        delim = "\t" if ext == ".tsv" else ","
        with fp.open("r", encoding="utf-8", errors="replace", newline="") as f:
            rows = list(csv.reader(f, delimiter=delim))
        full_text = "\n".join(delim.join(r) for r in rows)
        structured = {"row_count": len(rows)}
        fmt = ext.lstrip(".")
    elif ext == ".pdf":
        fmt = "pdf"
        try:
            from pypdf import PdfReader  # type: ignore[import-not-found]

            reader = PdfReader(str(fp))
            pages = [p.extract_text() or "" for p in reader.pages]
            full_text = "\n\n".join(pages)
            structured = {"page_count": len(pages)}
        except Exception:
            raw_b = fp.read_bytes()
            full_text = "\n".join(m.decode("latin-1", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{4,}", raw_b))
    else:
        fmt = ext.lstrip(".") or "txt"
        full_text = fp.read_text(encoding="utf-8", errors="replace")

    indicators = [pat.pattern for pat in _DOC_INJECTION_PATTERNS if pat.search(full_text)]
    return {
        "format": fmt,
        "trust_level": "UNTRUSTED_DATA",
        "prompt_injection_detected": len(indicators) > 0,
        "injection_indicators": indicators,
        "text": full_text,
        "structured": structured,
    }


def memory_ops(
    memory_provider: Any,
    reasoning_bank: Any,
    args: Dict[str, Any],
) -> Dict[str, Any]:
    """Query or persist firewall-verified TriadMemory & ReasoningBank entries inside the loop."""
    if memory_provider is None:
        return {"ok": False, "error": "memory_provider is not configured"}

    action = str(args.get("action", "search")).strip().lower()
    limit = max(1, min(int(args.get("limit", 5)), 20))

    def _trajectory(query: str) -> Any:
        if reasoning_bank is None or not query:
            return None
        try:
            return reasoning_bank.find_best_trajectory(query)
        except Exception:
            return None

    if action in ("search", "sessions"):
        query = str(args.get("query") or "").strip()
        if not query:
            return {"ok": False, "error": f"memory_ops {action} requires 'query'"}
        triad = memory_provider.recall_triad(query, limit=limit)
        return {"ok": True, "action": action, "triad": triad, "best_trajectory": _trajectory(query)}

    if action == "get":
        notes = memory_provider.procedural_notes.list_notes(query=str(args.get("query") or ""))
        return {
            "ok": True,
            "action": "get",
            "core_prompt_block": memory_provider.system_prompt_block(),
            "procedural_notes": notes[:limit],
        }

    if action == "store":
        content = str(args.get("content") or "").strip()
        if not content:
            return {"ok": False, "error": "memory_ops store requires non-empty 'content'"}
        origin = str(args.get("origin") or "TRUSTED_INTERNAL").strip().upper()
        taint_labels = list(args.get("taint_labels") or [])
        if str(args.get("kind") or "semantic").lower() == "procedural":
            key = str(args.get("fact_key") or args.get("key") or f"note-{int(time.time())}")
            return memory_provider.procedural_notes.save_note(key, summary=content, origin=origin)
        res = memory_provider.record_verified_fact(
            content,
            fact_key=args.get("fact_key"),
            confidence=float(args.get("confidence", 0.85)),
            trust_level=origin,
            taint_labels=taint_labels,
        )
        return {"action": "store", **res}

    return {"ok": False, "error": f"Unsupported memory_ops action: {action!r}"}


def schedule_manage(schedule_store: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    """Create, inspect, pause, resume, or pop due recurring schedules via injected store."""
    if schedule_store is None:
        return {"ok": False, "error": "schedule_store is not configured"}

    action = str(args.get("action", "list")).strip().lower()

    if action == "list":
        return {"ok": True, "schedules": schedule_store.list_schedules()}

    if action == "estimate":
        expr = str(args.get("expression") or "").strip()
        est = schedule_store.estimate_schedule(expr, provider=str(args.get("provider") or "groq"))
        return {"ok": True, **est}

    if action == "add":
        name = str(args.get("name") or "").strip()
        expr = str(args.get("expression") or "").strip()
        objective = str(args.get("objective") or "").strip()
        if not name or not expr or not objective:
            return {"ok": False, "error": "schedule_manage add requires 'name', 'expression', and 'objective'"}
        rec = schedule_store.create_schedule(
            name=name,
            objective=objective,
            workspace=str(args.get("workspace") or "."),
            expression=expr,
            provider=str(args.get("provider") or "groq"),
        )
        return {"ok": True, "schedule": rec}

    if action in ("pause", "resume"):
        sid = str(args.get("schedule_id") or "").strip()
        if not sid:
            return {"ok": False, "error": f"schedule_manage {action} requires 'schedule_id'"}
        status = "paused" if action == "pause" else "active"
        return {"ok": bool(schedule_store.set_status(sid, status)), "schedule_id": sid, "status": status}

    if action == "tick":
        return {"ok": True, "due": schedule_store.pop_due_schedules()}

    return {"ok": False, "error": f"Unsupported schedule_manage action: {action!r}"}


def inspect_document(
    resolve_fn: Callable[[str], Path],
    taint_tracker: Any,
    args: Dict[str, Any],
    *,
    doc_ingestor: Optional[Callable[[Path], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Extract text/tables from local PDF, DOCX, XLSX, CSV, or text docs with R16 taint tagging."""
    rel = str(args.get("file") or args.get("path") or "").strip()
    if not rel:
        return {"ok": False, "error": "inspect_document requires 'file' or 'path'"}
    fp = resolve_fn(rel)
    if not fp.is_file():
        return {"ok": False, "error": f"Document not found: {rel}"}
    res = doc_ingestor(fp) if doc_ingestor is not None else _stdlib_extract_document(fp)
    full_text = str(res.get("text", ""))
    taint_tracker.observe_source(rel, full_text)
    start_char = max(0, int(args.get("start_char", 0)))
    max_chars = max(200, min(int(args.get("max_chars", 8000)), 24000))
    sliced = full_text[start_char : start_char + max_chars]
    return {
        "ok": True,
        "file": rel,
        "format": res.get("format"),
        "trust_level": res.get("trust_level"),
        "taint": "UNTRUSTED_EXTERNAL",
        "prompt_injection_detected": res.get("prompt_injection_detected"),
        "injection_indicators": res.get("injection_indicators"),
        "total_chars": len(full_text),
        "truncated": (start_char + max_chars) < len(full_text),
        "text": sliced,
        "structured": res.get("structured", {}),
    }


def _probe_image_dimensions(data: bytes, ext: str) -> Tuple[Optional[int], Optional[int]]:
    """Lightweight stdlib header probe fallback when Pillow is absent."""
    if ext == ".png" and len(data) >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return struct.unpack(">II", data[16:24])
    if ext == ".gif" and len(data) >= 10 and data[:3] == b"GIF":
        return struct.unpack("<HH", data[6:10])
    if ext == ".bmp" and len(data) >= 26 and data[:2] == b"BM":
        return struct.unpack("<ii", data[18:26])
    if ext in (".jpg", ".jpeg") and data[:2] == b"\xff\xd8":
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                break
            marker = data[i + 1]
            if marker in (0xC0, 0xC1, 0xC2):
                h, w = struct.unpack(">HH", data[i + 5 : i + 9])
                return w, h
            if i + 4 >= len(data):
                break
            seg_len = struct.unpack(">H", data[i + 2 : i + 4])[0]
            if seg_len < 2:
                break
            i += 2 + seg_len
    return None, None


def inspect_image(
    resolve_fn: Callable[[str], Path],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    """Validate and inspect metadata (format, dimensions, sha256) of a workspace image file."""
    rel = str(args.get("file") or args.get("path") or "").strip()
    if not rel:
        return {"ok": False, "error": "inspect_image requires 'file' or 'path'"}
    fp = resolve_fn(rel)
    if not fp.is_file():
        return {"ok": False, "error": f"Image file not found: {rel}"}
    ext = fp.suffix.lower()
    if ext not in {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}:
        return {"ok": False, "error": f"Unsupported image extension '{ext}'"}
    size = fp.stat().st_size
    if size > 20 * 1024 * 1024:
        return {"ok": False, "error": "Image exceeds 20 MB inspection cap"}
    data = fp.read_bytes()
    sha = hashlib.sha256(data).hexdigest()

    width: Optional[int] = None
    height: Optional[int] = None
    fmt = ext.lstrip(".").upper()
    mode = ""
    try:
        import io
        from PIL import Image  # type: ignore[import-not-found]

        with Image.open(io.BytesIO(data)) as im:
            width, height = im.size
            fmt = str(im.format or fmt)
            mode = str(im.mode or "")
    except Exception:
        width, height = _probe_image_dimensions(data, ext)

    return {
        "ok": True,
        "file": rel,
        "format": fmt,
        "mode": mode,
        "width": width,
        "height": height,
        "bytes": size,
        "sha256": sha,
    }
