"""File-State Stale-Edit Ledger & Zero-Pollution Shadow Git Checkpoints (`am_ua.execution.file_state_and_shadow`).

Industrial safety & rollback gears inspired by Claude Code / Aider / Codex harnesses:
1. ``FileStateLedger``: tracks ``(mtime_ns, size, sha256)`` on every ``read_file`` and
   aborts writes when an edited file changed externally on disk since it was last read
   (preventing blind/stale overwrites during concurrent or shell-interleaved sessions).
2. ``ShadowGitCheckpointEngine``: snapshots tracked AND untracked workspace files into
   isolated ``refs/omni-checkpoints/<tag>`` using a temporary ``GIT_INDEX_FILE`` without
   modifying ``HEAD``, the user's staging index, or ``git stash`` (falls back cleanly when
   a workspace is not a Git repository).

OMNI_TOPOLOGY_V2 compliant (``execution`` organ): imports stdlib + ``am_ua.contracts`` only.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional
import uuid

from am_ua.contracts.contracts import resolve_omni_temp_dir


@dataclass(frozen=True)
class FileStamp:
    """Point-in-time fingerprint of a workspace file."""

    mtime_ns: int
    size: int
    sha256: str


class FileStateLedger:
    """Tracks read/write stamps per file path to catch stale/blind edits fail-closed."""

    def __init__(self, *, strict_read_before_edit: bool = False) -> None:
        self.strict_read_before_edit = strict_read_before_edit
        self._stamps: Dict[Path, FileStamp] = {}
        self._lock = threading.Lock()

    @staticmethod
    def fingerprint(path: Path) -> FileStamp:
        p = Path(path).resolve()
        st = p.stat()
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        return FileStamp(mtime_ns=int(st.st_mtime_ns), size=int(st.st_size), sha256=h)

    def record_read(self, path: Path) -> Optional[FileStamp]:
        p = Path(path).resolve()
        if not p.is_file():
            return None
        stamp = self.fingerprint(p)
        with self._lock:
            self._stamps[p] = stamp
        return stamp

    def record_write(self, path: Path) -> Optional[FileStamp]:
        return self.record_read(path)

    def check_before_edit(
        self,
        path: Path,
        *,
        require_read_before_edit: Optional[bool] = None,
    ) -> Optional[Dict[str, Any]]:
        """Return structured error dict if edit violates read-before-edit or stale-mtime guard."""
        p = Path(path).resolve()
        if not p.exists():
            return None
        must_read = self.strict_read_before_edit if require_read_before_edit is None else bool(require_read_before_edit)
        with self._lock:
            recorded = self._stamps.get(p)
        if recorded is None:
            if must_read:
                return {
                    "ok": False,
                    "error": "read_before_edit_required",
                    "detail": f"File '{p.name}' must be inspected with read_file before editing.",
                    "path": str(p),
                }
            return None

        current = self.fingerprint(p)
        if current.sha256 != recorded.sha256:
            return {
                "ok": False,
                "error": "stale_file_conflict",
                "detail": (
                    f"File '{p.name}' changed on disk since last read "
                    f"(expected sha256={recorded.sha256[:12]}, actual={current.sha256[:12]}). Re-read before editing."
                ),
                "path": str(p),
                "expected_sha256": recorded.sha256,
                "actual_sha256": current.sha256,
            }
        return None

    def clear(self, path: Optional[Path] = None) -> None:
        with self._lock:
            if path is None:
                self._stamps.clear()
            else:
                self._stamps.pop(Path(path).resolve(), None)

    def snapshot_summary(self) -> Dict[str, Any]:
        with self._lock:
            return {"tracked_files": len(self._stamps), "strict_read_before_edit": self.strict_read_before_edit}


class ShadowGitCheckpointEngine:
    """Capture/restore full working-tree snapshots via isolated GIT_INDEX_FILE & shadow refs."""

    REF_PREFIX = "refs/omni-checkpoints"

    def __init__(self, workspace: Path | str) -> None:
        self.ws = Path(workspace).resolve()
        self._git_exe = shutil.which("git")
        self._lock = threading.Lock()
        self._records: Dict[str, Dict[str, Any]] = {}

    def is_git_repo(self) -> bool:
        if not self._git_exe:
            return False
        return (self.ws / ".git").exists()

    def _run_git(
        self,
        args: List[str],
        *,
        extra_env: Optional[Dict[str, str]] = None,
        timeout_s: float = 15.0,
    ) -> subprocess.CompletedProcess[str]:
        assert self._git_exe is not None
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [self._git_exe, "-C", str(self.ws), *args],
            env=env,
            text=True,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )

    @staticmethod
    def _safe_ref_name(name: str) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", (name or "default").strip()).strip("-")
        return cleaned or "default"

    def capture(self, name: str = "default") -> Optional[Dict[str, Any]]:
        """Create an isolated shadow commit on ``refs/omni-checkpoints/<name>`` (returns None if non-git)."""
        if not self.is_git_repo():
            return None

        safe = self._safe_ref_name(name)
        tmp_dir = resolve_omni_temp_dir("shadow_git")
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tmp_index = tmp_dir / f"idx_{uuid.uuid4().hex[:12]}"
        env_idx = {"GIT_INDEX_FILE": str(tmp_index)}

        try:
            # Stage tracked + untracked (respecting .gitignore) into the isolated temp index ONLY
            add_res = self._run_git(["add", "-A", "--", "."], extra_env=env_idx)
            if add_res.returncode != 0:
                return None
            tree_res = self._run_git(["write-tree"], extra_env=env_idx)
            if tree_res.returncode != 0:
                return None
            tree_oid = tree_res.stdout.strip()

            files_res = self._run_git(["ls-files"], extra_env=env_idx)
            tracked_files = [ln for ln in files_res.stdout.splitlines() if ln.strip()]

            commit_args = ["commit-tree", tree_oid, "-m", f"omni-checkpoint:{safe}"]
            head_res = self._run_git(["rev-parse", "--verify", "HEAD"])
            if head_res.returncode == 0 and head_res.stdout.strip():
                commit_args.extend(["-p", head_res.stdout.strip()])

            c_res = self._run_git(
                commit_args,
                extra_env={
                    "GIT_AUTHOR_NAME": "OmniExecutor",
                    "GIT_AUTHOR_EMAIL": "omni@local",
                    "GIT_COMMITTER_NAME": "OmniExecutor",
                    "GIT_COMMITTER_EMAIL": "omni@local",
                },
            )
            if c_res.returncode != 0:
                return None
            commit_oid = c_res.stdout.strip()
            ref_name = f"{self.REF_PREFIX}/{safe}"
            up_res = self._run_git(["update-ref", ref_name, commit_oid])
            if up_res.returncode != 0:
                return None

            meta = {
                "ok": True,
                "checkpoint": name,
                "backend": "shadow_git",
                "ref": ref_name,
                "commit_oid": commit_oid,
                "tree_oid": tree_oid,
                "files_captured": len(tracked_files),
                "tracked_files": tracked_files,
                "created_at": time.time(),
            }
            with self._lock:
                self._records[name] = meta
            return {k: v for k, v in meta.items() if k != "tracked_files"}
        finally:
            try:
                if tmp_index.exists():
                    tmp_index.unlink()
            except OSError:
                pass

    def restore(self, name: str = "default") -> Optional[Dict[str, Any]]:
        """Restore working tree from shadow ref ``refs/omni-checkpoints/<name>`` (returns None if unknown/non-git)."""
        if not self.is_git_repo():
            return None
        with self._lock:
            rec = self._records.get(name)
        safe = self._safe_ref_name(name)
        ref_name = rec["ref"] if rec else f"{self.REF_PREFIX}/{safe}"

        verify = self._run_git(["rev-parse", "--verify", f"{ref_name}^{{tree}}"])
        if verify.returncode != 0:
            return None
        tree_oid = verify.stdout.strip()

        tmp_dir = resolve_omni_temp_dir("shadow_git")
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tmp_index = tmp_dir / f"restore_{uuid.uuid4().hex[:12]}"
        env_idx = {"GIT_INDEX_FILE": str(tmp_index)}

        try:
            # Record current untracked non-ignored files to clean post-checkpoint extras cleanly
            cur_extra = self._run_git(["ls-files", "--others", "--exclude-standard"])
            untracked_now = {ln.strip() for ln in cur_extra.stdout.splitlines() if ln.strip()}

            rt = self._run_git(["read-tree", tree_oid], extra_env=env_idx)
            if rt.returncode != 0:
                return {"ok": False, "error": f"shadow read-tree failed: {rt.stderr.strip()}"}

            ls = self._run_git(["ls-files"], extra_env=env_idx)
            snap_files = [ln.strip() for ln in ls.stdout.splitlines() if ln.strip()]
            snap_set = set(snap_files)

            co = self._run_git(["checkout-index", "-a", "-f"], extra_env=env_idx)
            if co.returncode != 0:
                return {"ok": False, "error": f"shadow checkout-index failed: {co.stderr.strip()}"}

            removed_extras: List[str] = []
            for rel in sorted(untracked_now - snap_set):
                victim = (self.ws / rel).resolve()
                if victim.is_file() and self.ws in victim.parents:
                    try:
                        victim.unlink()
                        removed_extras.append(rel)
                    except OSError:
                        pass

            return {
                "ok": True,
                "checkpoint": name,
                "backend": "shadow_git",
                "tree_oid": tree_oid,
                "restored_files": snap_files,
                "removed_post_checkpoint_files": removed_extras,
            }
        finally:
            try:
                if tmp_index.exists():
                    tmp_index.unlink()
            except OSError:
                pass


__all__ = [
    "FileStamp",
    "FileStateLedger",
    "ShadowGitCheckpointEngine",
]
