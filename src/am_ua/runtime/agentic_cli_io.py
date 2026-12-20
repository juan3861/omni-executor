"""Agentic CLI I/O, Semantic Exit Codes, Walk-Up Context & History Refs (`am_ua.runtime.agentic_cli_io`).

Extracted and generalized from ``tripo-cli`` agentic UX patterns:
1. Standardized semantic exit-code catalog (0..9) + retryability matrix.
2. Auto-headless stdout/stderr discipline (single-line NDJSON on stdout when piped,
   human commentary strictly on stderr) + caller host-agent attribution.
3. Typed NDJSON stdin pipe composition with upstream-error short-circuiting.
4. Walk-up project context discovery (``.omni/context.json``).
5. Append-only JSONL task history ledger with ``@last``, ``@N``, and ``@slug`` resolution.
6. Polymorphic CLI input classification failing early on ambiguous or missing paths.

OMNI_TOPOLOGY_V2 compliant: imports stdlib + ``am_ua.contracts`` only.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import IntEnum
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Dict, IO, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

from am_ua.contracts.contracts import EpistemicTag


class CLIExitCode(IntEnum):
    """Stable machine-branchable CLI exit codes."""

    OK = 0
    FATAL = 1
    USAGE = 2
    AUTH = 3
    BUDGET = 4
    POLICY = 5
    TASK_FAILED = 6
    NETWORK = 7
    NOT_FOUND = 8
    RATE_LIMIT = 9


@dataclass(frozen=True)
class ErrorCatalogEntry:
    """Single documented failure mode mapping to retryability and CLI exit code."""

    code: str | int
    message: str
    retryable: bool
    exit_code: CLIExitCode
    suggestion: str = ""


CLI_ERROR_CATALOG: Tuple[ErrorCatalogEntry, ...] = (
    ErrorCatalogEntry("USAGE", "Invalid CLI arguments, playbook variables, or ambiguous reference", False, CLIExitCode.USAGE, "Run 'omni docs --topic exit-codes --llm' or pass '--dry-run' first."),
    ErrorCatalogEntry("AUTH_REQUIRED", "Missing or rejected credential / unauthorized workspace action", False, CLIExitCode.AUTH, "Verify API credentials or run 'omni doctor'."),
    ErrorCatalogEntry("BUDGET_EXHAUSTED", "Credits or USD budget ceiling reached; halting paid execution", False, CLIExitCode.BUDGET, "Top up balance or raise budget limit before resuming."),
    ErrorCatalogEntry("POLICY_BLOCKED", "Action blocked by AgentShield, ConstitutionSealGuard, or domain/policy gate", False, CLIExitCode.POLICY, "Inspect 'omni shield' or adjust allowed policy scope."),
    ErrorCatalogEntry("TASK_FAILED", "Mission, playbook, or batch job execution failed verification", False, CLIExitCode.TASK_FAILED, "Inspect failing step trace before re-running."),
    ErrorCatalogEntry("NETWORK_ERROR", "Upstream transport error, timeout, or HTTP 5xx response", True, CLIExitCode.NETWORK, "Check reachability; avoid blind duplicate mutative submits."),
    ErrorCatalogEntry("NOT_FOUND", "Target resource, file, playbook, or history ref was not found", False, CLIExitCode.NOT_FOUND, "Verify identifier with 'omni history list' or 'omni det list-playbooks'."),
    ErrorCatalogEntry("RATE_LIMIT", "Upstream HTTP 429 or concurrency pool limit exceeded", True, CLIExitCode.RATE_LIMIT, "Retry with exponential backoff or lower concurrency."),
    # HTTP/API wire code compatibility entries
    ErrorCatalogEntry(1000, "Unknown server-side error", True, CLIExitCode.NETWORK),
    ErrorCatalogEntry(1002, "Authentication failed: invalid key or wrong region", False, CLIExitCode.AUTH, "Run 'omni doctor' to inspect key & region configuration."),
    ErrorCatalogEntry(1007, "Rate limit exceeded", True, CLIExitCode.RATE_LIMIT),
    ErrorCatalogEntry(2001, "Task not found", False, CLIExitCode.NOT_FOUND),
    ErrorCatalogEntry(2008, "Input violates content policy", False, CLIExitCode.POLICY),
    ErrorCatalogEntry(2010, "Insufficient credits or balance", False, CLIExitCode.BUDGET),
)

_BY_CODE: Dict[str, ErrorCatalogEntry] = {str(e.code): e for e in CLI_ERROR_CATALOG}


def lookup_error_entry(code: str | int) -> Optional[ErrorCatalogEntry]:
    """Return catalog metadata for a string or numeric error code."""
    return _BY_CODE.get(str(code))


def exit_code_for_error(
    *,
    api_code: str | int | None = None,
    http_status: int | None = None,
    error_kind: str | None = None,
    exc: BaseException | None = None,
) -> int:
    """Map an API code, HTTP status, semantic kind, or Python exception to CLIExitCode."""
    if http_status == 401:
        return int(CLIExitCode.AUTH)
    if http_status == 402:
        return int(CLIExitCode.BUDGET)
    if api_code is not None:
        entry = lookup_error_entry(api_code)
        if entry is not None:
            return int(entry.exit_code)
    if error_kind:
        entry = lookup_error_entry(error_kind.upper())
        if entry is not None:
            return int(entry.exit_code)
    if http_status == 403:
        return int(CLIExitCode.AUTH)
    if http_status == 404:
        return int(CLIExitCode.NOT_FOUND)
    if http_status == 429:
        return int(CLIExitCode.RATE_LIMIT)
    if http_status is not None and http_status >= 500:
        return int(CLIExitCode.NETWORK)
    if http_status is not None and http_status >= 400:
        return int(CLIExitCode.USAGE)
    if exc is not None:
        if isinstance(exc, HistoryRefError):
            return int(CLIExitCode.USAGE if exc.code == "AMBIGUOUS_REF" else CLIExitCode.NOT_FOUND)
        if isinstance(exc, InputDetectError):
            return int(CLIExitCode.USAGE)
        if isinstance(exc, PermissionError):
            return int(CLIExitCode.POLICY)
        if isinstance(exc, (FileNotFoundError, KeyError)):
            return int(CLIExitCode.NOT_FOUND)
        if isinstance(exc, (ValueError, TypeError, json.JSONDecodeError)):
            return int(CLIExitCode.USAGE)
        if isinstance(exc, TimeoutError):
            return int(CLIExitCode.NETWORK)
    return int(CLIExitCode.FATAL)


def is_retryable_error(
    *,
    api_code: str | int | None = None,
    http_status: int | None = None,
    error_kind: str | None = None,
) -> bool:
    """Determine whether an error class is safe to retry automatically."""
    if http_status in (401, 402, 403, 404):
        return False
    if api_code is not None:
        entry = lookup_error_entry(api_code)
        if entry is not None:
            return entry.retryable
    if error_kind:
        entry = lookup_error_entry(error_kind.upper())
        if entry is not None:
            return entry.retryable
    if http_status == 429:
        return True
    if http_status is not None and http_status >= 500:
        return True
    return False


# Explicit host-agent attribution markers (zero model/key guessing).
CALLER_AGENT_MARKERS: Tuple[Tuple[str, str], ...] = (
    ("OMNI_CLIENT_APP", ""),
    ("TRIPO_CLIENT_APP", ""),
    ("ANTIGRAVITY_AGENT", "antigravity"),
    ("CODEX_THREAD_ID", "codex"),
    ("CODEX_SANDBOX", "codex"),
    ("CLAUDE_CODE_ENTRYPOINT", "claude"),
    ("CLAUDECODE", "claude"),
    ("CURSOR_TRACE_ID", "cursor"),
    ("CURSOR_AGENT", "cursor"),
    ("GEMINI_CLI", "gemini"),
    ("HERMES_AGENT", "hermes"),
    ("OPENCODE", "opencode"),
    ("DEEPSEEK_CLI", "deepseek"),
    ("KIMI_CLI", "kimi"),
    ("MINIMAX_CLI", "minimax"),
)


def detect_caller_agent(env: Optional[Mapping[str, str]] = None) -> str:
    """Identify calling AI host/harness via explicit environment markers."""
    source = env if env is not None else os.environ
    for var_name, canonical in CALLER_AGENT_MARKERS:
        val = str(source.get(var_name, "")).strip()
        if not val:
            continue
        if canonical:
            return canonical
        return val.lower()
    return "standalone"


def is_headless_stdout(
    *,
    stdout: Optional[IO[str]] = None,
    ndjson_flag: bool = False,
) -> bool:
    """Return True when output is piped/redirected or NDJSON mode is forced."""
    if ndjson_flag:
        return True
    out = stdout if stdout is not None else sys.stdout
    try:
        return not bool(out.isatty())
    except Exception:
        return True


def log_cli_stderr(message: str, *, stream: Optional[IO[str]] = None) -> None:
    """Emit diagnostic/progress commentary strictly to stderr (never stdout)."""
    err_stream = stream if stream is not None else sys.stderr
    err_stream.write(f"{message}\n")
    err_stream.flush()


def emit_cli_result(
    payload: Any,
    *,
    human_text: Optional[str] = None,
    compact_ndjson: Optional[bool] = None,
    stream: Optional[IO[str]] = None,
) -> None:
    """Write final CLI payload to stdout enforcing single-line NDJSON when piped."""
    out = stream if stream is not None else sys.stdout
    use_compact = is_headless_stdout(stdout=out) if compact_ndjson is None else bool(compact_ndjson)
    if use_compact:
        if isinstance(payload, (dict, list)):
            line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, default=str)
        else:
            line = json.dumps({"ok": True, "result": payload}, separators=(",", ":"), ensure_ascii=False, default=str)
        out.write(line + "\n")
    elif human_text is not None and not isinstance(payload, (dict, list)):
        out.write(human_text.rstrip("\n") + "\n")
    else:
        out.write(json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n")
    out.flush()


def _stdin_has_ready_data(in_stream: IO[str]) -> bool:
    """Return True if reading stdin will not block on an idle open inherited pipe."""
    if type(in_stream).__name__ == "DontReadFromInput":
        return False
    try:
        if in_stream.isatty():
            return False
    except Exception:
        return False
    if not hasattr(in_stream, "fileno"):
        return True
    try:
        fd = in_stream.fileno()
    except Exception:
        return True

    if sys.platform == "win32":
        try:
            import ctypes
            import msvcrt

            handle = msvcrt.get_osfhandle(fd)
            k32 = ctypes.windll.kernel32
            file_type = k32.GetFileType(handle)
            if file_type == 1:  # FILE_TYPE_DISK
                return True
            if file_type != 3:  # Not FILE_TYPE_PIPE
                return False
            avail = ctypes.c_uint32(0)
            ok = k32.PeekNamedPipe(handle, None, 0, None, ctypes.byref(avail), None)
            if not ok:
                # ERROR_BROKEN_PIPE (109) means EOF reached -> safe immediate read
                return k32.GetLastError() == 109
            if avail.value > 0:
                return True
            time.sleep(0.02)
            ok2 = k32.PeekNamedPipe(handle, None, 0, None, ctypes.byref(avail), None)
            if not ok2:
                return k32.GetLastError() == 109
            return avail.value > 0
        except Exception:
            return False

    try:
        import select
        import stat

        if stat.S_ISREG(os.fstat(fd).st_mode):
            return True
        ready, _, _ = select.select([fd], [], [], 0.05)
        return bool(ready)
    except Exception:
        return False


def read_piped_stdin(stdin: Optional[IO[str]] = None) -> Optional[Dict[str, Any]]:
    """Read upstream piped JSON/NDJSON or text when stdin is non-interactive.

    Returns ``None`` on an interactive TTY, empty/idle pipe, or pytest capture stub.
    If the last JSON line encodes an upstream error (``error`` or ``ok is False``),
    returns a structured ``{"kind": "piped_error", ...}`` envelope so callers can
    short-circuit cleanly without executing side effects.
    """
    in_stream = stdin if stdin is not None else sys.stdin
    if not _stdin_has_ready_data(in_stream):
        return None
    try:
        raw = in_stream.read().strip()
    except Exception:
        return None
    if not raw:
        return None

    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    for line in reversed(lines):
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                if obj.get("ok") is False or ("error" in obj and obj["error"]):
                    code = obj.get("exit_code")
                    if not isinstance(code, int) or code <= 0:
                        code = int(CLIExitCode.TASK_FAILED)
                    return {
                        "kind": "piped_error",
                        "upstream_error": obj,
                        "error": str(obj.get("error") or "Upstream pipe command failed"),
                        "exit_code": code,
                    }
                return {
                    "kind": "piped_json",
                    "data": obj,
                    "task_id": obj.get("task_id") or obj.get("mission_id") or obj.get("run_id"),
                    "playbook": obj.get("playbook"),
                    "output_dir": obj.get("output_dir"),
                    "epistemic_tag": EpistemicTag.PROVADO.value,
                }
    return {"kind": "piped_text", "lines": lines, "text": "\n".join(lines)}


def find_omni_context(start_dir: Optional[str | Path] = None, *, max_depth: int = 16) -> Optional[Path]:
    """Walk upward from ``start_dir`` to find nearest ``.omni/context.json``."""
    cur = Path(start_dir or Path.cwd()).resolve()
    if cur.is_file():
        cur = cur.parent
    for _ in range(max_depth):
        candidate = cur / ".omni" / "context.json"
        if candidate.is_file():
            return candidate
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return None


def load_omni_context(start_dir: Optional[str | Path] = None) -> Dict[str, Any]:
    """Load nearest ancestor ``.omni/context.json`` defaults, or empty dict."""
    ctx_path = find_omni_context(start_dir)
    if ctx_path is None:
        return {}
    try:
        data = json.loads(ctx_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if isinstance(data, dict):
        return {**data, "_context_path": str(ctx_path)}
    return {}


def update_omni_context(
    patch: Mapping[str, Any],
    *,
    target_dir: Optional[str | Path] = None,
) -> Path:
    """Merge ``patch`` into existing ``.omni/context.json`` (creating if absent)."""
    existing = find_omni_context(target_dir)
    ctx_path = existing if existing is not None else (Path(target_dir or Path.cwd()).resolve() / ".omni" / "context.json")
    cur: Dict[str, Any] = {}
    if ctx_path.is_file():
        try:
            loaded = json.loads(ctx_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cur = loaded
        except (OSError, json.JSONDecodeError):
            cur = {}
    for k, v in patch.items():
        if v is None:
            cur.pop(k, None)
        else:
            cur[k] = v
    cur["updated_at_epoch_ms"] = int(time.time() * 1000)
    ctx_path.parent.mkdir(parents=True, exist_ok=True)
    ctx_path.write_text(json.dumps(cur, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return ctx_path


def slugify_label(text: str, *, max_len: int = 32) -> str:
    """Normalize a label/objective into a safe lowercase slug for ``@name`` refs."""
    slug = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    slug = slug[:max_len].rstrip("-")
    return slug or "run"


class HistoryRefError(ValueError):
    """Fail-closed error raised when a semantic history reference is missing or ambiguous."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code  # NOT_FOUND | AMBIGUOUS_REF


class TaskHistoryLedger:
    """Append-only JSONL run ledger resolving ``@last``, ``@last:any``, ``@N``, and ``@slug``."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).resolve()

    def append(self, entry: Mapping[str, Any]) -> None:
        """Append a run or status-update event to the JSONL ledger."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        rec = dict(entry)
        rec.setdefault("timestamp_ms", int(time.time() * 1000))
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, separators=(",", ":"), ensure_ascii=False, default=str) + "\n")

    def update_status(
        self,
        task_id: str,
        status: str,
        *,
        output_dir: Optional[str] = None,
        extra: Optional[Mapping[str, Any]] = None,
    ) -> None:
        """Append a mergeable status patch record for ``task_id``."""
        patch: Dict[str, Any] = {
            "task_id": task_id,
            "status": status,
            "timestamp_ms": int(time.time() * 1000),
        }
        if output_dir is not None:
            patch["output_dir"] = output_dir
        if extra:
            patch.update(extra)
        self.append(patch)

    def read_entries(self, *, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Read and merge records by ``task_id``, returned newest-first."""
        if not self.path.is_file():
            return []
        merged: Dict[str, Dict[str, Any]] = {}
        order: List[str] = []
        for raw_line in self.path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict) or not rec.get("task_id"):
                continue
            tid = str(rec["task_id"])
            if tid in merged:
                merged[tid].update(rec)
            else:
                merged[tid] = dict(rec)
                order.append(tid)
        newest_first = [merged[tid] for tid in reversed(order)]
        if limit is not None and limit >= 0:
            return newest_first[:limit]
        return newest_first

    def resolve_reference(self, ref: str) -> Dict[str, Any]:
        """Resolve ``@last``, ``@last:any``, ``@N``, or ``@slug`` deterministically."""
        clean = (ref or "").strip()
        if not clean.startswith("@"):
            raise HistoryRefError("NOT_FOUND", f"Expected '@' prefix in reference: {ref!r}")
        entries = self.read_entries()
        if not entries:
            raise HistoryRefError("NOT_FOUND", f"No task history entries found at {self.path}")

        key = clean[1:].lower()
        if key == "last:any":
            return entries[0]
        if key == "last":
            non_failed = [e for e in entries if str(e.get("status", "")).lower() != "failed"]
            if non_failed:
                return non_failed[0]
            raise HistoryRefError(
                "NOT_FOUND",
                "Most recent task(s) failed; use '@last:any' to inspect or retry a failed entry.",
            )
        if re.fullmatch(r"\d+", key):
            idx = int(key)
            if 1 <= idx <= len(entries):
                return entries[idx - 1]
            raise HistoryRefError("NOT_FOUND", f"History index @{idx} out of range (have {len(entries)} entries)")

        matches = [e for e in entries if str(e.get("slug", "")).lower() == key]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            ids = ", ".join(str(m.get("task_id")) for m in matches[:4])
            raise HistoryRefError(
                "AMBIGUOUS_REF",
                f"Ambiguous history slug '@{key}' matches {len(matches)} runs ({ids}); pass explicit task_id.",
            )
        raise HistoryRefError("NOT_FOUND", f"No history run matching '@{key}'")


class InputDetectError(ValueError):
    """Raised early when polymorphic CLI inputs cannot be classified unambiguously."""


_CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".java", ".c", ".cpp", ".h", ".cs"}
_DOC_EXTS = {".md", ".txt", ".json", ".yaml", ".yml", ".csv", ".pdf", ".docx", ".xlsx"}
_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff", ".tif"}
_MODEL_EXTS = {".glb", ".gltf", ".fbx", ".obj", ".stl", ".usdz", ".3mf"}
_UUID_RX = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_TASK_RX = re.compile(r"^(?:task|mis|run|cli|pb)_[A-Za-z0-9_-]+$")


def _looks_like_path(value: str) -> bool:
    if re.search(r"\s", value):
        return False
    ext = Path(value).suffix.lower()
    known = _CODE_EXTS | _DOC_EXTS | _IMAGE_EXTS | _MODEL_EXTS
    return "/" in value or "\\" in value or ext in known


def detect_single_input(raw: str) -> Dict[str, str]:
    """Classify one CLI input token into a concrete typed descriptor."""
    value = raw.strip()
    if value.startswith("@"):
        return {"kind": "history-ref", "value": value}
    if _TASK_RX.match(value) or _UUID_RX.match(value):
        return {"kind": "task-id", "value": value}
    if re.match(r"^https?://", value, re.I):
        ext = Path(urlparse(value).path).suffix.lower()
        return {"kind": "url-model" if ext in _MODEL_EXTS else "url", "value": value}
    p = Path(value)
    if p.exists() and p.is_file():
        ext = p.suffix.lower()
        if ext in _CODE_EXTS:
            return {"kind": "code-file", "value": value}
        if ext in _DOC_EXTS:
            return {"kind": "doc-file", "value": value}
        if ext in _IMAGE_EXTS:
            return {"kind": "image-file", "value": value}
        if ext in _MODEL_EXTS:
            return {"kind": "model-file", "value": value}
        return {"kind": "file", "value": value}
    if _looks_like_path(value):
        raise InputDetectError(f"Path not found: {value!r} (if you meant text, quote a multi-word objective)")
    return {"kind": "text", "value": value}


def classify_cli_inputs(args: Sequence[str]) -> Dict[str, Any]:
    """Classify one or more polymorphic CLI arguments into a normalized target."""
    if not args:
        raise InputDetectError("No input supplied")
    detected = [detect_single_input(a) for a in args]
    kinds = {d["kind"] for d in detected}
    if len(kinds) == 1:
        kind = detected[0]["kind"]
        if kind == "text":
            return {"kind": "text", "values": [{"kind": "text", "value": " ".join(a.strip() for a in args)}]}
        if kind == "image-file":
            return {"kind": "image" if len(detected) == 1 else "multiview", "values": detected}
        if kind in ("history-ref", "task-id") and len(detected) > 1:
            raise InputDetectError(f"Only one {kind} can be passed per invocation")
        return {"kind": kind, "values": detected}
    if kinds <= {"image-file", "url"}:
        return {"kind": "multiview", "values": detected}
    raise InputDetectError(f"Mixed incompatible input types: {', '.join(sorted(kinds))}")


__all__ = [
    "CALLER_AGENT_MARKERS",
    "CLIExitCode",
    "CLI_ERROR_CATALOG",
    "ErrorCatalogEntry",
    "HistoryRefError",
    "InputDetectError",
    "TaskHistoryLedger",
    "classify_cli_inputs",
    "detect_caller_agent",
    "detect_single_input",
    "emit_cli_result",
    "exit_code_for_error",
    "find_omni_context",
    "is_headless_stdout",
    "is_retryable_error",
    "load_omni_context",
    "log_cli_stderr",
    "lookup_error_entry",
    "read_piped_stdin",
    "slugify_label",
    "update_omni_context",
]
