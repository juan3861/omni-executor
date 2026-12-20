"""Resumable Concurrent Batch Manifest Runner (`am_ua.runtime.batch_manifest`).

Extracted and generalized from ``tripo-cli`` batch manifest execution:
- Concurrent execution from JSON or YAML manifests (zero external YAML dependency).
- Persistent sidecar state file (``<manifest>.state.json``) for clean resume.
- Mutative/paid-task retry guard (``needs_attention`` stops blind duplicate retries
  and prints exact recovery commands instead).
- Immediate fleet-wide halt on ``CLIExitCode.BUDGET`` (insufficient budget/credits).
- Offline ``--dry-run`` validation across all manifest jobs before any execution.

OMNI_TOPOLOGY_V2 compliant: imports stdlib + ``am_ua.runtime.agentic_cli_io`` only.
"""

from __future__ import annotations

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
from pathlib import Path
import re
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from am_ua.runtime.agentic_cli_io import CLIExitCode


def _split_top_level_commas(inner: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    quote: str | None = None
    depth = 0
    escaped = False
    for ch in inner:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote == '"':
            cur.append(ch)
            escaped = True
            continue
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            cur.append(ch)
        elif ch in ("{", "["):
            depth += 1
            cur.append(ch)
        elif ch in ("}", "]"):
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if val.startswith('"') and val.endswith('"'):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return val[1:-1]
    if val.startswith("'") and val.endswith("'"):
        return val[1:-1].replace("''", "'")
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if val.startswith("{") or val.startswith("["):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            if val.startswith("[") and val.endswith("]"):
                inner = val[1:-1].strip()
                return [_parse_yaml_scalar(x) for x in _split_top_level_commas(inner) if x.strip()] if inner else []
            if val.startswith("{") and val.endswith("}"):
                inner = val[1:-1].strip()
                out: Dict[str, Any] = {}
                for part in _split_top_level_commas(inner):
                    if ":" in part:
                        k, v = part.split(":", 1)
                        out[k.strip().strip("\"'")] = _parse_yaml_scalar(v)
                return out
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def parse_manifest_text(raw: str, *, suffix: str = ".json") -> Dict[str, Any]:
    """Parse a JSON or lightweight YAML batch manifest cleanly without third-party libs."""
    stripped = raw.strip()
    if suffix.lower() == ".json" or stripped.startswith("{"):
        doc = json.loads(stripped)
        if not isinstance(doc, dict):
            raise ValueError("Batch manifest root must be a mapping/object")
        return doc

    # Minimal indentation-based YAML subset parser sufficient for batch manifests.
    lines: List[Tuple[int, str]] = []
    for raw_ln in raw.splitlines():
        no_comment = re.sub(r"(?<!\S)#.*$", "", raw_ln).rstrip()
        if not no_comment.strip():
            continue
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        lines.append((indent, no_comment.lstrip(" ")))

    def _parse_block(idx: int, min_indent: int) -> Tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        if lines[idx][1].startswith("- "):
            arr: List[Any] = []
            list_indent = lines[idx][0]
            while idx < len(lines) and lines[idx][0] == list_indent and lines[idx][1].startswith("- "):
                body = lines[idx][1][2:].strip()
                idx += 1
                if not body:
                    child, idx = _parse_block(idx, list_indent + 1)
                    arr.append(child)
                elif ":" in body and not body.startswith("{"):
                    k, v = body.split(":", 1)
                    item: Dict[str, Any] = {}
                    k_clean = k.strip().strip("\"'")
                    v_clean = v.strip()
                    if v_clean:
                        item[k_clean] = _parse_yaml_scalar(v_clean)
                    else:
                        child, idx = _parse_block(idx, list_indent + 2)
                        item[k_clean] = child
                    while idx < len(lines) and lines[idx][0] > list_indent and not lines[idx][1].startswith("- "):
                        sub_k, sub_v = lines[idx][1].split(":", 1)
                        sub_indent = lines[idx][0]
                        idx += 1
                        sub_k_clean = sub_k.strip().strip("\"'")
                        sub_v_clean = sub_v.strip()
                        if sub_v_clean:
                            item[sub_k_clean] = _parse_yaml_scalar(sub_v_clean)
                        else:
                            child2, idx = _parse_block(idx, sub_indent + 1)
                            item[sub_k_clean] = child2
                    arr.append(item)
                else:
                    arr.append(_parse_yaml_scalar(body))
            return arr, idx

        mapping: Dict[str, Any] = {}
        while idx < len(lines) and lines[idx][0] >= min_indent:
            cur_indent, text = lines[idx]
            if cur_indent > min_indent and not mapping:
                min_indent = cur_indent
            elif cur_indent != min_indent:
                break
            if text.startswith("- ") or ":" not in text:
                break
            k, v = text.split(":", 1)
            k_clean = k.strip().strip("\"'")
            v_clean = v.strip()
            idx += 1
            if v_clean:
                mapping[k_clean] = _parse_yaml_scalar(v_clean)
            else:
                child, idx = _parse_block(idx, cur_indent + 1)
                mapping[k_clean] = child
        return mapping, idx

    parsed, _ = _parse_block(0, 0)
    if not isinstance(parsed, dict):
        raise ValueError("Batch manifest root must be a mapping/object")
    return parsed


def may_retry_batch_job(
    *,
    exit_code: int,
    created_tasks: List[Dict[str, Any]],
    submission_uncertain: bool = False,
) -> bool:
    """Only retry when no irreversible/billed external side effect was left behind."""
    if exit_code == int(CLIExitCode.BUDGET):
        return False
    if exit_code in (int(CLIExitCode.USAGE), int(CLIExitCode.AUTH), int(CLIExitCode.POLICY)):
        return False
    if not created_tasks:
        return not submission_uncertain
    # Single created task that cleanly self-terminated as failed/cancelled can be retried;
    # multi-step chains or unclear states stop as needs_attention.
    if len(created_tasks) == 1:
        st = str(created_tasks[0].get("status", "")).lower()
        return st in ("failed", "cancelled", "rolled_back")
    return False


class BatchManifestRunner:
    """Resumable, concurrency-bounded batch executor backed by ``<manifest>.state.json``."""

    def __init__(self, manifest_path: str | Path) -> None:
        self.manifest_path = Path(manifest_path).resolve()
        self.state_path = Path(f"{self.manifest_path}.state.json")
        self._lock = threading.Lock()

    def load_manifest(self) -> Dict[str, Any]:
        if not self.manifest_path.is_file():
            raise FileNotFoundError(f"Batch manifest not found: {self.manifest_path}")
        doc = parse_manifest_text(
            self.manifest_path.read_text(encoding="utf-8"),
            suffix=self.manifest_path.suffix,
        )
        jobs = doc.get("jobs")
        if not isinstance(jobs, list) or not jobs:
            raise ValueError("Batch manifest must contain a non-empty 'jobs' list")
        defaults = doc.get("defaults") or {}
        if not isinstance(defaults, dict):
            raise ValueError("Batch manifest 'defaults' must be an object")

        normalized: List[Dict[str, Any]] = []
        seen_names: set[str] = set()
        for idx, raw_job in enumerate(jobs):
            if not isinstance(raw_job, dict):
                raise ValueError(f"Job #{idx + 1} must be an object")
            key = str(raw_job.get("name") or f"job-{idx + 1}")
            if key in seen_names:
                raise ValueError(f"Duplicate job name {key!r} in manifest")
            seen_names.add(key)
            merged_vars = {
                **(defaults.get("variables") or {}),
                **(raw_job.get("variables") or {}),
            }
            spec = {**defaults, **raw_job, "variables": merged_vars}
            normalized.append({"key": key, "spec": spec})

        return {
            "concurrency": max(1, int(doc.get("concurrency") or 2)),
            "defaults": defaults,
            "jobs": normalized,
        }

    def load_state(self, *, fresh: bool = False) -> Dict[str, Any]:
        if fresh or not self.state_path.is_file():
            return {"jobs": {}}
        try:
            loaded = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("jobs"), dict):
                return loaded
        except (OSError, json.JSONDecodeError):
            pass
        return {"jobs": {}}

    def _save_state(self, state: Dict[str, Any]) -> None:
        with self._lock:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def dry_run(
        self,
        validate_job_fn: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Validate every job statically with zero side effects."""
        manifest = self.load_manifest()
        plans: List[Dict[str, Any]] = []
        all_valid = True
        for item in manifest["jobs"]:
            key, spec = item["key"], item["spec"]
            if validate_job_fn is not None:
                res = validate_job_fn(key, spec)
            else:
                has_target = bool(spec.get("playbook") or spec.get("rail") or spec.get("objective"))
                res = {
                    "valid": has_target,
                    "errors": [] if has_target else [f"Job {key!r} requires playbook, rail, or objective"],
                }
            if not res.get("valid", False):
                all_valid = False
            plans.append({"job": key, "spec": spec, **res})
        return {
            "ok": all_valid,
            "valid": all_valid,
            "dry_run": True,
            "concurrency": manifest["concurrency"],
            "total_jobs": len(manifest["jobs"]),
            "plans": plans,
        }

    def run(
        self,
        execute_job_fn: Callable[[str, Dict[str, Any], Callable[[Dict[str, Any]], None]], Dict[str, Any]],
        *,
        concurrency: Optional[int] = None,
        retries: int = 1,
        fresh: bool = False,
    ) -> Dict[str, Any]:
        """Execute pending/failed jobs concurrently with checkpointed state persistence."""
        manifest = self.load_manifest()
        state = self.load_state(fresh=fresh)
        eff_conc = max(1, int(concurrency if concurrency is not None else manifest["concurrency"]))
        jobs = manifest["jobs"]

        queue: List[Dict[str, Any]] = []
        skipped = 0
        needs_attention_count = 0
        for item in jobs:
            st = state["jobs"].get(item["key"], {})
            status = st.get("status")
            if status == "success":
                skipped += 1
            elif status == "needs_attention":
                needs_attention_count += 1
            else:
                queue.append(item)

        stop_event = threading.Event()
        budget_halt_info: Dict[str, Any] = {}

        def _run_one(item: Dict[str, Any]) -> None:
            key = item["key"]
            spec = item["spec"]
            with self._lock:
                job_state = state["jobs"].setdefault(key, {"status": "pending", "attempts": 0, "tasks": []})
                if job_state.get("status") == "failed":
                    job_state["attempts"] = 0

            max_attempts = 1 + max(0, int(retries))
            for attempt in range(int(job_state.get("attempts", 0)) + 1, max_attempts + 1):
                if stop_event.is_set():
                    return
                with self._lock:
                    job_state["attempts"] = attempt
                created_this_attempt: List[Dict[str, Any]] = []

                def _record_task(task_meta: Dict[str, Any], _created: List[Dict[str, Any]] = created_this_attempt) -> None:
                    _created.append(dict(task_meta))
                    with self._lock:
                        job_state.setdefault("tasks", []).append(dict(task_meta))
                    self._save_state(state)

                try:
                    outcome = execute_job_fn(key, spec, _record_task)
                    if outcome.get("ok") is True:
                        with self._lock:
                            job_state["status"] = "success"
                            job_state["task_id"] = outcome.get("task_id")
                            job_state["output_dir"] = outcome.get("output_dir")
                            job_state["exit_code"] = int(CLIExitCode.OK)
                            job_state.pop("error", None)
                            job_state.pop("suggestion", None)
                        self._save_state(state)
                        return

                    exit_code = int(outcome.get("exit_code") or CLIExitCode.TASK_FAILED)
                    err_msg = str(outcome.get("error") or "Job returned ok=False")
                    retryable = may_retry_batch_job(
                        exit_code=exit_code,
                        created_tasks=created_this_attempt,
                        submission_uncertain=bool(outcome.get("submission_uncertain")),
                    )
                    with self._lock:
                        job_state["status"] = "failed" if retryable else "needs_attention"
                        job_state["error"] = err_msg
                        job_state["exit_code"] = exit_code
                        if outcome.get("suggestion"):
                            job_state["suggestion"] = outcome["suggestion"]
                        elif not retryable:
                            ids = ", ".join(str(t.get("task_id") or "unknown") for t in job_state.get("tasks", [])) or "none"
                            job_state["suggestion"] = (
                                f"Resume/inspect existing task(s) [{ids}] rather than blind rerun; "
                                f"clear entry in {self.state_path} or use --fresh to force restart."
                            )
                        if exit_code == int(CLIExitCode.BUDGET):
                            budget_halt_info["stopped"] = "insufficient_budget"
                            budget_halt_info["suggestion"] = job_state.get("suggestion") or "Budget exhausted."
                            stop_event.set()
                    self._save_state(state)
                    if not retryable or stop_event.is_set():
                        return
                except Exception as exc:
                    retryable = may_retry_batch_job(
                        exit_code=int(CLIExitCode.FATAL),
                        created_tasks=created_this_attempt,
                    )
                    with self._lock:
                        job_state["status"] = "failed" if retryable else "needs_attention"
                        job_state["error"] = f"{type(exc).__name__}: {exc}"
                        job_state["exit_code"] = int(CLIExitCode.FATAL)
                    self._save_state(state)
                    if not retryable:
                        return

        if queue:
            with ThreadPoolExecutor(max_workers=min(eff_conc, len(queue))) as pool:
                pending = {pool.submit(_run_one, item) for item in queue}
                while pending:
                    done, pending = wait(pending, return_when=FIRST_COMPLETED)
                    for fut in done:
                        fut.result()

        values = list(state["jobs"].values())
        success_cnt = sum(1 for j in values if j.get("status") == "success")
        failed_cnt = sum(1 for j in values if j.get("status") == "failed")
        attn_cnt = sum(1 for j in values if j.get("status") == "needs_attention")
        overall_ok = (failed_cnt == 0 and attn_cnt == 0 and not budget_halt_info and success_cnt == len(jobs))
        exit_code = int(CLIExitCode.OK) if overall_ok else int(
            CLIExitCode.BUDGET if budget_halt_info else CLIExitCode.TASK_FAILED
        )
        res: Dict[str, Any] = {
            "ok": overall_ok,
            "exit_code": exit_code,
            "total": len(jobs),
            "success": success_cnt,
            "failed": failed_cnt,
            "needs_attention": attn_cnt,
            "skipped_resume": skipped,
            "prior_needs_attention": needs_attention_count,
            "state_file": str(self.state_path),
            "jobs": state["jobs"],
        }
        if budget_halt_info:
            res.update(budget_halt_info)
        return res


__all__ = [
    "BatchManifestRunner",
    "may_retry_batch_job",
    "parse_manifest_text",
]
