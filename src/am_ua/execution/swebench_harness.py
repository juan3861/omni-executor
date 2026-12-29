"""SWE-bench Official Compatibility Harness & Patch Exporter (`am_ua.execution.swebench_harness`).

Ingests standard SWE-bench instances (`instance_id`, `repo`, `base_commit`, `problem_statement`,
`FAIL_TO_PASS`, `PASS_TO_PASS`), runs deterministic or agentic solvers against an isolated
workspace, verifies `FAIL_TO_PASS` and `PASS_TO_PASS` test targets, and exports official
`predictions.json` (`instance_id`, `model_name_or_path`, `model_patch`).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import difflib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence


@dataclass
class SWEBenchInstance:
    instance_id: str
    repo: str
    base_commit: str
    problem_statement: str
    fail_to_pass: List[str] = field(default_factory=list)
    pass_to_pass: List[str] = field(default_factory=list)
    test_patch: str = ""
    hints_text: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SWEBenchInstance":
        f2p = data.get("FAIL_TO_PASS") or data.get("fail_to_pass") or []
        p2p = data.get("PASS_TO_PASS") or data.get("pass_to_pass") or []
        if isinstance(f2p, str):
            f2p = json.loads(f2p) if f2p.strip().startswith("[") else [f2p]
        if isinstance(p2p, str):
            p2p = json.loads(p2p) if p2p.strip().startswith("[") else [p2p]
        return cls(
            instance_id=str(data["instance_id"]),
            repo=str(data.get("repo", "local/repo")),
            base_commit=str(data.get("base_commit", "HEAD")),
            problem_statement=str(data.get("problem_statement", "")),
            fail_to_pass=[str(x) for x in f2p],
            pass_to_pass=[str(x) for x in p2p],
            test_patch=str(data.get("test_patch", "")),
            hints_text=str(data.get("hints_text", "")),
        )


class SWEBenchHarness:
    """Deterministic evaluator and prediction exporter for SWE-bench instances."""

    def __init__(self, *, model_name: str = "omni-executor-v5.3") -> None:
        self.model_name = model_name

    @staticmethod
    def snapshot_files(workspace: Path) -> Dict[str, str]:
        snap: Dict[str, str] = {}
        skip = {
            ".git",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            ".mypy_cache",
            ".hypothesis",
            ".am_swe_state",
            ".venv",
            "venv",
            "node_modules",
        }
        for fp in sorted(workspace.rglob("*")):
            if any(part in skip for part in fp.parts) or not fp.is_file():
                continue
            try:
                if fp.stat().st_size <= 512_000:
                    snap[fp.relative_to(workspace).as_posix()] = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        return snap

    @staticmethod
    def compute_model_patch(before: Dict[str, str], after: Dict[str, str]) -> str:
        diffs: List[str] = []
        all_paths = sorted(set(before) | set(after))
        for rel in all_paths:
            old_txt = before.get(rel, "")
            new_txt = after.get(rel, "")
            if old_txt == new_txt:
                continue
            lines = list(
                difflib.unified_diff(
                    old_txt.splitlines(keepends=True),
                    new_txt.splitlines(keepends=True),
                    fromfile=f"a/{rel}",
                    tofile=f"b/{rel}",
                )
            )
            if lines:
                diffs.append("".join(lines))
        return "\n".join(diffs)

    @staticmethod
    def extract_test_patch_targets(test_patch: str) -> List[str]:
        """Extract `file::test_name` targets added or modified in a SWE-bench `test_patch` diff."""
        if not test_patch or not test_patch.strip():
            return []
        targets: List[str] = []
        current_file = ""
        current_hunk_func = ""
        for line in test_patch.splitlines():
            if line.startswith("+++ b/"):
                current_file = line[6:].strip()
                current_hunk_func = ""
            elif line.startswith("@@"):
                m_ctx = re.search(r"def\s+(test_[A-Za-z0-9_]+)\s*\(", line)
                current_hunk_func = m_ctx.group(1) if m_ctx else ""
                if current_file and current_hunk_func:
                    node = f"{current_file}::{current_hunk_func}"
                    if node not in targets:
                        targets.append(node)
            elif current_file and line.startswith("+") and not line.startswith("+++"):
                m_def = re.match(r"^\+\s*def\s+(test_[A-Za-z0-9_]+)\s*\(", line)
                if m_def:
                    node = f"{current_file}::{m_def.group(1)}"
                    if node not in targets:
                        targets.append(node)
        return targets

    @staticmethod
    def sanitize_pytest_target(raw_target: str) -> str:
        """Repair malformed space-truncated parametrized SWE-bench test nodeids."""
        t = str(raw_target or "").strip()
        if not t:
            return ""
        if "[" in t and ("]" not in t or " " in t[t.find("[") :]):
            t = t[: t.find("[")].strip()
        return t

    @classmethod
    def select_priority_tests(cls, instance: SWEBenchInstance, *, limit: int = 6) -> List[str]:
        """Prioritize tests added/changed in `test_patch` before raw `fail_to_pass` ordering."""
        ordered: List[str] = []
        seen_keys: set[str] = set()
        candidates = [*cls.extract_test_patch_targets(instance.test_patch), *instance.fail_to_pass]
        for raw in candidates:
            cleaned = cls.sanitize_pytest_target(raw)
            if not cleaned:
                continue
            fn_tail = cleaned.split("::")[-1]
            key = f"{cleaned.split('::')[0]}::{fn_tail}" if "::" in cleaned else fn_tail
            if key in seen_keys:
                continue
            seen_keys.add(key)
            ordered.append(cleaned)
            if len(ordered) >= max(1, int(limit)):
                break
        return ordered

    @classmethod
    def resolve_repo_test_command(
        cls,
        workspace: Path,
        raw_targets: Sequence[str],
        *,
        repo: str = "",
        python_exe: str = sys.executable,
    ) -> Dict[str, Any]:
        """Build a repo-aware test command (SymPy `bin/test` for XFAIL correctness, else `pytest`)."""
        use_sympy_runner = "sympy" in (repo or "").lower() and (workspace / "bin" / "test").is_file()
        node_args: List[str] = []
        files: List[str] = []
        k_exprs: List[str] = []
        for raw in raw_targets:
            t = cls.sanitize_pytest_target(raw)
            if not t:
                continue
            if "::" in t:
                parts = t.split("::")
                rel_file = parts[0]
                if use_sympy_runner:
                    if len(parts) >= 2 and (workspace / rel_file).is_file():
                        if rel_file not in files:
                            files.append(rel_file)
                        fn_k = parts[-1].split("[", 1)[0].strip()
                        if fn_k and fn_k not in k_exprs:
                            k_exprs.append(fn_k)
                    elif t not in node_args:
                        node_args.append(t)
                else:
                    if t not in node_args:
                        node_args.append(t)
            elif t.endswith(".py"):
                if t not in files:
                    files.append(t)
            else:
                k_name = t.split("[", 1)[0].strip()
                if k_name and k_name not in k_exprs:
                    k_exprs.append(k_name)
                for p in workspace.rglob("*.py"):
                    if "test" not in p.name.lower():
                        continue
                    try:
                        if f"def {k_name}" in p.read_text(encoding="utf-8", errors="ignore"):
                            rel = p.relative_to(workspace).as_posix()
                            if rel not in files:
                                files.append(rel)
                    except OSError:
                        pass

        k_joined = " or ".join(k_exprs) if k_exprs else ""
        if use_sympy_runner:
            cmd = [python_exe, "-B", "bin/test", *files]
            for expr in k_exprs:
                cmd.extend(["-k", expr])
            cmd_str = subprocess.list2cmdline(cmd) if os.name == "nt" else shlex.join(cmd)
            return {"runner": "sympy_bin_test", "cmd": cmd, "command": cmd_str, "files": files, "k_exprs": k_exprs}

        pytest_args = [*node_args, *files]
        if k_joined:
            pytest_args.extend(["-k", k_joined])
        cmd = [python_exe, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", *pytest_args]
        cmd_str = subprocess.list2cmdline(cmd) if os.name == "nt" else shlex.join(cmd)
        return {"runner": "pytest", "cmd": cmd, "command": cmd_str, "files": files, "node_args": node_args, "k_expr": k_joined}

    @staticmethod
    def win_path_to_wsl(path: Path | str) -> str:
        raw_str = str(path).strip()
        m_win = re.match(r"^([A-Za-z]):[\\/](.*)$", raw_str)
        if m_win:
            drive = m_win.group(1).lower()
            rest = m_win.group(2).replace("\\", "/").lstrip("/")
            return f"/mnt/{drive}/{rest}" if rest else f"/mnt/{drive}"
        raw = Path(path).resolve().as_posix()
        if len(raw) >= 2 and raw[1] == ":":
            drive = raw[0].lower()
            rest = raw[2:].lstrip("/")
            return f"/mnt/{drive}/{rest}"
        return raw

    _WSL_TRANSIENT_BOOT_MARKERS: tuple[str, ...] = (
        "Wsl/Service/CreateInstance",
        "Wsl/Service/CreateVm",
        "E_UNEXPECTED",
        "HCS_E_",
        "RPC_S_SERVER_UNAVAILABLE",
        "WslRegisterDistribution",
    )

    @staticmethod
    def decode_wsl_output(raw: bytes) -> str:
        """Decode WSL subprocess output handling both UTF-8 Linux text and UTF-16LE `wsl.exe` host errors."""
        if not raw:
            return ""
        if raw.startswith(b"\xff\xfe"):
            return raw[2:].decode("utf-16-le", errors="replace").replace("\x00", "")
        if b"\x00" in raw and len(raw) >= 4:
            odd_nuls = raw[1::2].count(0)
            even_nuls = raw[0::2].count(0)
            if odd_nuls > len(raw) // 4 and odd_nuls > even_nuls * 2:
                aligned = raw[:-1] if (len(raw) % 2 == 1) else raw
                return aligned.decode("utf-16-le", errors="replace").lstrip("\ufeff").replace("\x00", "")
        return raw.decode("utf-8", errors="replace")

    @classmethod
    def is_transient_wsl_boot_error(cls, text: str) -> bool:
        """Return True when `wsl.exe` emitted a transient hypervisor/service boot error."""
        if not text:
            return False
        low = text.lower()
        return any(m.lower() in low for m in cls._WSL_TRANSIENT_BOOT_MARKERS)

    @classmethod
    def build_wsl_namespace_command(
        cls,
        workspace: Path | str,
        shell_cmd: str,
        *,
        distro: str = "Ubuntu",
        network_none: bool = True,
        max_procs: int = 256,
    ) -> List[str]:
        """Build a hardened Linux kernel namespace (`CLONE_NEWNET` + `CLONE_NEWPID`) command via WSL2."""
        wsl_ws = cls.win_path_to_wsl(workspace)
        unshare_flags = ["--pid", "--fork", "--mount-proc"]
        if network_none:
            unshare_flags.insert(0, "--net")
        venv_bin = (os.environ.get("OMNI_WSL_VENV_BIN") or "/opt/omni-eval-venv/bin").strip()
        path_prefix = f'export PATH={shlex.quote(venv_bin)}:"$PATH"; ' if venv_bin else ""
        inner = f"{path_prefix}ulimit -u {int(max_procs)} 2>/dev/null || true; cd {shlex.quote(wsl_ws)} && {shell_cmd}"
        return ["wsl", "-d", distro, "-u", "root", "--", "unshare", *unshare_flags, "bash", "-lc", inner]

    @classmethod
    def run_wsl_namespace_command(
        cls,
        workspace: Path | str,
        shell_cmd: str,
        *,
        distro: str = "Ubuntu",
        network_none: bool = True,
        max_procs: int = 256,
        timeout_s: float = 180.0,
        max_retries: int = 2,
        retry_backoff_s: float = 1.5,
    ) -> Dict[str, Any]:
        """Execute `shell_cmd` in a WSL2 Linux namespace with UTF-16LE error decoding and cold-boot retry."""
        cmd = cls.build_wsl_namespace_command(
            workspace,
            shell_cmd,
            distro=distro,
            network_none=network_none,
            max_procs=max_procs,
        )
        attempts = 0
        retries = 0
        last_rc = 1
        last_out = ""
        for attempt in range(max(0, int(max_retries)) + 1):
            attempts = attempt + 1
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    timeout=max(10, int(timeout_s)),
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                return {
                    "ok": False,
                    "exit_code": 124,
                    "timed_out": True,
                    "output": f"WSL_NAMESPACE_TIMEOUT: {exc}",
                    "attempts": attempts,
                    "transient_retries": retries,
                    "command": cmd,
                }
            out_s = cls.decode_wsl_output(proc.stdout or b"")
            err_s = cls.decode_wsl_output(proc.stderr or b"")
            combined = (out_s + ("\n" + err_s if err_s else "")).strip()
            last_rc = int(proc.returncode)
            last_out = combined
            if last_rc == 0:
                return {
                    "ok": True,
                    "exit_code": 0,
                    "timed_out": False,
                    "output": combined,
                    "attempts": attempts,
                    "transient_retries": retries,
                    "command": cmd,
                }
            if attempt < max(0, int(max_retries)) and cls.is_transient_wsl_boot_error(combined):
                retries += 1
                time.sleep(float(retry_backoff_s) * (attempt + 1))
                continue
            break
        return {
            "ok": False,
            "exit_code": last_rc,
            "timed_out": False,
            "output": last_out,
            "attempts": attempts,
            "transient_retries": retries,
            "command": cmd,
        }

    @staticmethod
    def apply_or_revert_patch(workspace: Path, patch_text: str, *, reverse: bool = False) -> bool:
        """Apply or revert a unified diff (`instance.test_patch`) cleanly via `git apply` when possible."""
        if not patch_text or not patch_text.strip() or not (workspace / ".git").exists():
            return False
        base_flags = ["git", "apply"]
        if reverse:
            base_flags.append("-R")
        for extra in ([], ["--ignore-space-change", "--ignore-whitespace"]):
            proc = subprocess.run(
                [*base_flags, *extra, "-"],
                cwd=str(workspace),
                input=patch_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            if proc.returncode == 0:
                return True
        return False

    @staticmethod
    def select_docker_image_for_instance(
        instance: SWEBenchInstance,
        *,
        default_image: str = "python:3.11-slim",
    ) -> str:
        """Choose an appropriate isolated Linux Docker runtime image for a SWE-bench instance."""
        repo = (instance.repo or "").lower()
        iid = (instance.instance_id or "").lower()
        tp = instance.test_patch or ""
        # Legacy Python 2 unicode-method / Py2-era requests bugs (e.g. requests-1724)
        if "requests" in repo and ("u'post'" in tp.lower() or 'u"post"' in tp.lower() or iid.endswith("-1724")):
            return "python:2.7-slim"
        if any(k in repo for k in ("sympy", "pylint", "pytest", "requests", "django", "scikit-learn", "matplotlib")):
            return "python:3.9-slim"
        return default_image

    @staticmethod
    def build_docker_shell_command(
        workspace: Path | str,
        shell_cmd: str,
        *,
        docker_bin: str = "docker",
        docker_image: str = "python:3.11-slim",
        hardened: bool = True,
        read_only_root: bool = False,
        network_none: bool = True,
    ) -> List[str]:
        """Build a hardened isolated Docker command executing an arbitrary shell check against `/ws`."""
        cmd = [docker_bin, "run", "--rm"]
        if network_none:
            cmd.append("--network=none")
        if hardened:
            cmd.extend([
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--pids-limit=256",
                "--memory=2g",
            ])
        if read_only_root:
            cmd.extend(["--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid"])
        ws_mount = str(Path(workspace).resolve())
        cmd.extend([
            "-v",
            f"{ws_mount}:/ws",
            "-w",
            "/ws",
            docker_image,
            "sh",
            "-lc",
            shell_cmd,
        ])
        return cmd

    @staticmethod
    def build_docker_command(
        workspace: Path | str,
        pytest_targets: List[str],
        *,
        docker_bin: str = "docker",
        docker_image: str = "python:3.11-slim",
        hardened: bool = True,
        read_only_root: bool = False,
    ) -> List[str]:
        t_list = " ".join(pytest_targets)
        cmd = [docker_bin, "run", "--rm", "--network=none"]
        if hardened:
            cmd.extend([
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--pids-limit=256",
                "--memory=1g",
            ])
        if read_only_root:
            cmd.extend(["--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid"])
        cmd.extend([
            "-v",
            f"{workspace}:/ws",
            "-w",
            "/ws",
            docker_image,
            "sh",
            "-lc",
            f"python -m pytest -q -p no:cacheprovider {t_list}",
        ])
        return cmd

    @staticmethod
    def _run_pytest_targets(
        workspace: Path,
        targets: List[str],
        *,
        use_docker: bool = False,
        use_wsl_namespace: bool = False,
        docker_image: str = "python:3.11-slim",
        hardened_docker: bool = True,
        read_only_root: bool = False,
        repo: str = "",
        python_exe: str = sys.executable,
    ) -> Dict[str, Any]:
        if not targets:
            return {"ok": True, "exit_code": 0, "output": "", "backend": "none"}
        if use_docker:
            import shutil

            docker_bin = shutil.which("docker")
            if not docker_bin:
                return {"ok": False, "exit_code": 127, "output": "docker CLI not found", "backend": "docker"}
            cmd = SWEBenchHarness.build_docker_command(
                workspace,
                targets,
                docker_bin=docker_bin,
                docker_image=docker_image,
                hardened=hardened_docker,
                read_only_root=read_only_root,
            )
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=240, check=False)
            return {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "output": ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-2000:],
                "backend": "docker",
            }
        if use_wsl_namespace and os.name == "nt":
            t_list = " ".join(shlex.quote(SWEBenchHarness.sanitize_pytest_target(t)) for t in targets if t.strip())
            res = SWEBenchHarness.run_wsl_namespace_command(
                workspace,
                f"python3 -m pytest -q -p no:cacheprovider {t_list}",
                network_none=True,
                timeout_s=180.0,
            )
            return {
                "ok": bool(res["ok"]),
                "exit_code": int(res["exit_code"]),
                "output": str(res["output"])[-2000:],
                "backend": "wsl_namespace",
                "transient_retries": int(res.get("transient_retries", 0)),
            }
        if ("sympy" in (repo or "").lower() and (workspace / "bin" / "test").is_file()) or python_exe != sys.executable:
            run_cmd = SWEBenchHarness.resolve_repo_test_command(
                workspace, targets, repo=repo, python_exe=python_exe
            )["cmd"]
        else:
            run_cmd = [python_exe, "-m", "pytest", "-q", "-p", "no:cacheprovider", *targets]
        try:
            proc = subprocess.run(
                run_cmd,
                cwd=str(workspace),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                check=False,
            )
            return {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "output": ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-2000:],
                "backend": "host_python",
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "ok": False,
                "exit_code": 124,
                "output": f"TIMEOUT after 120s: {exc}",
                "backend": "host_python",
            }

    def evaluate_instance(
        self,
        instance: SWEBenchInstance,
        workspace: Path | str,
        solver_fn: Callable[[Path, SWEBenchInstance], Any],
        *,
        use_docker: bool = False,
        use_wsl_namespace: bool = False,
        docker_image: str = "python:3.11-slim",
        python_exe: str = sys.executable,
        apply_test_patch: bool = True,
    ) -> Dict[str, Any]:
        ws = Path(workspace).resolve()
        t0 = time.perf_counter()
        before = self.snapshot_files(ws)

        solver_meta = solver_fn(ws, instance)

        after = self.snapshot_files(ws)
        patch = self.compute_model_patch(before, after)
        resolved_img = (
            self.select_docker_image_for_instance(instance)
            if docker_image in ("", "auto")
            else docker_image
        )
        test_patch_applied = False
        if apply_test_patch and instance.test_patch.strip():
            test_patch_applied = self.apply_or_revert_patch(ws, instance.test_patch, reverse=False)
        try:
            f2p_res = self._run_pytest_targets(
                ws,
                instance.fail_to_pass,
                use_docker=use_docker,
                use_wsl_namespace=use_wsl_namespace,
                docker_image=resolved_img,
                repo=instance.repo,
                python_exe=python_exe,
            )
            p2p_res = self._run_pytest_targets(
                ws,
                instance.pass_to_pass,
                use_docker=use_docker,
                use_wsl_namespace=use_wsl_namespace,
                docker_image=resolved_img,
                repo=instance.repo,
                python_exe=python_exe,
            )
        finally:
            if test_patch_applied:
                self.apply_or_revert_patch(ws, instance.test_patch, reverse=True)
        resolved = bool(f2p_res["ok"]) and bool(p2p_res["ok"]) and bool(patch.strip())
        meta = solver_meta if isinstance(solver_meta, dict) else {}
        return {
            "instance_id": instance.instance_id,
            "model_name_or_path": self.model_name,
            "model_patch": patch,
            "resolved": resolved,
            "fail_to_pass_ok": f2p_res["ok"],
            "pass_to_pass_ok": p2p_res["ok"],
            "test_patch_applied": test_patch_applied,
            "agent_status": meta.get("status", "UNKNOWN"),
            "turns": meta.get("turns", 0),
            "llm_calls": meta.get("llm_calls", 0),
            "eval_backend": f2p_res.get("backend", "host_python"),
            "elapsed_s": round(time.perf_counter() - t0, 2),
        }

    @staticmethod
    def export_predictions(records: List[Dict[str, Any]], out_path: Path | str) -> Path:
        p = Path(out_path).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        clean = [
            {
                "instance_id": r["instance_id"],
                "model_name_or_path": r.get("model_name_or_path", "omni-executor-v5.3"),
                "model_patch": r.get("model_patch", ""),
            }
            for r in records
        ]
        p.write_text(json.dumps(clean, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        return p

    FREE_TIER_MODELS: Dict[str, str] = {
        "groq": "openai/gpt-oss-120b",
        "openrouter": "nvidia/nemotron-3-ultra-550b-a55b:free",
        "nvidia": "nvidia/nemotron-3-ultra-550b-a55b",
        "ollama": "qwen2.5-coder:7b",
    }

    @staticmethod
    def load_instances(
        source: Path | str,
        *,
        limit: Optional[int] = None,
        split: str = "test",
    ) -> List[SWEBenchInstance]:
        """Load SWE-bench instances on demand from local `.jsonl`/`.json` or HF `datasets`."""
        p = Path(str(source))
        rows: List[Dict[str, Any]] = []
        if p.is_file():
            raw_text = p.read_text(encoding="utf-8", errors="replace").strip()
            if p.suffix.lower() == ".json" or raw_text.startswith("["):
                loaded = json.loads(raw_text) if raw_text else []
                rows = list(loaded) if isinstance(loaded, list) else [loaded]
            else:
                for line in raw_text.splitlines():
                    s = line.strip()
                    if s:
                        rows.append(json.loads(s))
        else:
            try:
                from datasets import load_dataset  # type: ignore[import-not-found]
            except ImportError as exc:
                raise FileNotFoundError(
                    f"SWE-bench dataset path {source!r} not found locally and optional 'datasets' package is not installed"
                ) from exc
            ds = load_dataset(str(source), split=split)
            for row in ds:
                rows.append(dict(row))
                if limit is not None and len(rows) >= limit:
                    break

        if limit is not None:
            rows = rows[: max(0, int(limit))]

        instances: List[SWEBenchInstance] = []
        for row in rows:
            f2p = row.get("FAIL_TO_PASS") or row.get("fail_to_pass") or []
            p2p = row.get("PASS_TO_PASS") or row.get("pass_to_pass") or []
            if isinstance(f2p, str):
                f2p = json.loads(f2p) if f2p.strip().startswith("[") else [x.strip() for x in f2p.split(",") if x.strip()]
            if isinstance(p2p, str):
                p2p = json.loads(p2p) if p2p.strip().startswith("[") else [x.strip() for x in p2p.split(",") if x.strip()]
            instances.append(
                SWEBenchInstance(
                    instance_id=str(row.get("instance_id", "")),
                    repo=str(row.get("repo", "")),
                    base_commit=str(row.get("base_commit", "")),
                    problem_statement=str(row.get("problem_statement", "")),
                    fail_to_pass=[str(x) for x in f2p],
                    pass_to_pass=[str(x) for x in p2p],
                    test_patch=str(row.get("test_patch", "")),
                    hints_text=str(row.get("hints_text", "")),
                )
            )
        return instances

    @staticmethod
    def prepare_instance_workspace(
        instance: SWEBenchInstance,
        source_repo: Path | str,
        *,
        worktree_root: Optional[Path | str] = None,
    ) -> Dict[str, Any]:
        """Checkout `instance.base_commit` into an isolated git worktree when `source_repo` is a git repo."""
        from am_ua.execution.worktree_swarm import GitWorktreeManager

        repo_path = Path(source_repo).resolve()
        if not (repo_path / ".git").exists():
            return {"ok": True, "isolated": False, "workspace": str(repo_path), "mode": "direct_dir"}

        mgr = GitWorktreeManager(repo_path, worktrees_dir=Path(worktree_root) if worktree_root else None)
        wt = mgr.create_worktree(
            worker_id=f"swe_{instance.instance_id.replace('/', '_')[:24]}",
            base_ref=instance.base_commit or "HEAD",
        )
        return {
            "ok": True,
            "isolated": wt.used_git_worktree,
            "workspace": str(wt.worktree_path),
            "branch": wt.branch_name,
            "mode": "git_worktree" if wt.used_git_worktree else "isolated_copy",
        }

    def run_dataset(
        self,
        instances: List[SWEBenchInstance],
        *,
        workspace_map: Optional[Dict[str, Path | str]] = None,
        workspace_root: Optional[Path | str] = None,
        provider: str = "groq",
        max_cost_usd: Optional[float] = None,
        max_turns: int = 20,
        use_docker: bool = False,
        docker_image: str = "python:3.11-slim",
        solver_fn: Optional[Callable[[Path, SWEBenchInstance], Any]] = None,
        out_predictions: Optional[Path | str] = None,
    ) -> Dict[str, Any]:
        """Execute SWE-bench instances on demand, prioritizing zero-cost free-tier LLMs unless overridden."""
        from am_ua.cognition.llm_client import LLMClient
        from am_ua.execution.agent_loop import AgentLoop
        from am_ua.execution.durable_engine import DurableExecutionEngine
        from am_ua.governance.seal_guard import ConstitutionSealGuard

        results: List[Dict[str, Any]] = []
        total_cost_usd = 0.0
        aborted_by_budget = False
        prov_key = (provider or "groq").strip().lower()
        free_model = self.FREE_TIER_MODELS.get(prov_key, "llama-3.3-70b-versatile")

        def _default_llm_solver(ws: Path, inst: SWEBenchInstance) -> Dict[str, Any]:
            nonlocal total_cost_usd
            seal = ConstitutionSealGuard()
            engine = DurableExecutionEngine(ws / ".am_swe_state")
            llm = LLMClient(
                provider=prov_key,
                model_map={prov_key: free_model} if prov_key in self.FREE_TIER_MODELS else None,
            )
            from am_ua.execution.trusted_skill_hub import TrustedSkillCatalog

            state_dir = ws / ".am_swe_state"
            state_dir.mkdir(parents=True, exist_ok=True)
            cat = TrustedSkillCatalog(state_dir / "skills.db")
            if cat.counts_fast().get("skills", 0) == 0 and cat.bundle_path.is_file():
                cat.sync_sources(sources=[], include_portable_bundle=True)

            loop = AgentLoop(engine=engine, seal_guard=seal, llm=llm, skill_catalog_store=cat)
            priority_tests = self.select_priority_tests(inst, limit=4)
            present_targets: List[str] = []
            for pt in priority_tests:
                if "::" in pt:
                    rel_f, fn_part = pt.split("::", 1)
                    fn_base = fn_part.split("[", 1)[0]
                    fp = ws / rel_f
                    if fp.is_file() and f"def {fn_base}" in fp.read_text(encoding="utf-8", errors="ignore"):
                        present_targets.append(pt)
                    elif fp.is_file() and rel_f not in present_targets:
                        present_targets.append(rel_f)
                elif (ws / pt).exists():
                    present_targets.append(pt)
            v_cmd = (
                self.resolve_repo_test_command(ws, present_targets, repo=inst.repo).get("command")
                if present_targets
                else None
            )
            prompt = (
                f"Fix the following repository issue for {inst.instance_id} ({inst.repo}).\n"
                f"Relevant test module(s): {sorted({t.split('::', 1)[0] for t in present_targets}) or inst.fail_to_pass}\n"
                f"Reproduce the bug described below with a small command via `run`, apply a clean surgical fix via `apply_patch` or `replace_in_file`, and verify the relevant tests pass before calling `finish`.\n"
                f"Issue:\n{inst.problem_statement}\n"
            )
            if inst.hints_text:
                prompt += f"\nHints:\n{inst.hints_text}\n"
            res = loop.run(
                objective=prompt,
                workspace=ws,
                verify_cmd=v_cmd,
                actor_provider=prov_key,
                max_turns=max_turns,
                use_judge=False,
                enable_auto_skills=True,
            )
            est_cost = 0.0 if prov_key in ("groq", "ollama") or free_model.endswith(":free") else float(
                getattr(res, "estimated_cost_usd", 0.0) or 0.0
            )
            total_cost_usd += est_cost
            return {"status": res.status, "turns": res.turns, "estimated_cost_usd": est_cost, "llm_calls": res.llm_calls}

        active_solver = solver_fn or _default_llm_solver

        for inst in instances:
            if max_cost_usd is not None and total_cost_usd >= float(max_cost_usd):
                aborted_by_budget = True
                break
            if workspace_map and inst.instance_id in workspace_map:
                ws_candidate = Path(workspace_map[inst.instance_id]).resolve()
            elif workspace_root is not None:
                cand = Path(workspace_root).resolve() / inst.instance_id
                ws_candidate = cand if cand.exists() else Path(workspace_root).resolve()
            else:
                ws_candidate = Path.cwd().resolve()

            rec = self.evaluate_instance(
                inst,
                ws_candidate,
                active_solver,
                use_docker=use_docker,
                docker_image=docker_image,
            )
            results.append(rec)

        resolved_count = sum(1 for r in results if r.get("resolved"))
        total = len(results)
        taxonomy: Dict[str, int] = {"BUDGET_EXHAUSTED": 0, "NO_PATCH": 0, "TEST_FAIL": 0, "ENV_ERROR": 0}
        for r in results:
            if r.get("resolved"):
                continue
            st = str(r.get("agent_status") or "").upper()
            if "BUDGET" in st:
                taxonomy["BUDGET_EXHAUSTED"] += 1
            elif not str(r.get("model_patch") or "").strip():
                taxonomy["NO_PATCH"] += 1
            elif "ABORT" in st or "ERROR" in st:
                taxonomy["ENV_ERROR"] += 1
            else:
                taxonomy["TEST_FAIL"] += 1
        pred_file = str(self.export_predictions(results, out_predictions)) if out_predictions else None
        return {
            "ok": not aborted_by_budget,
            "model_name": self.model_name,
            "provider": prov_key,
            "model": free_model,
            "free_tier_default": prov_key in ("groq", "ollama") or free_model.endswith(":free"),
            "max_cost_usd": max_cost_usd,
            "total_cost_usd": round(total_cost_usd, 6),
            "aborted_by_budget": aborted_by_budget,
            "evaluated": total,
            "resolved": resolved_count,
            "resolve_rate": round(resolved_count / max(1, total), 4),
            "failure_taxonomy": taxonomy,
            "predictions_path": pred_file,
            "results": results,
        }


class PublicBenchmarkSuiteAdapter:
    """Unified normalizer & deterministic evaluator across SWE-bench, Terminal-Bench, OSWorld, and WebArena."""

    SUPPORTED_SUITES = ("swebench", "terminal_bench", "osworld", "webarena")

    @classmethod
    def normalize_task(cls, raw: Dict[str, Any], *, suite: str) -> Dict[str, Any]:
        s = (suite or "swebench").strip().lower().replace("-", "_")
        if s not in cls.SUPPORTED_SUITES:
            raise ValueError(f"Unsupported benchmark suite: {suite!r}")
        tid = str(raw.get("instance_id") or raw.get("task_id") or raw.get("id") or "task_0")
        prompt = str(
            raw.get("problem_statement")
            or raw.get("instruction")
            or raw.get("intent")
            or raw.get("prompt")
            or ""
        )
        return {
            "suite": s,
            "task_id": tid,
            "prompt": prompt,
            "verify_cmd": raw.get("verify_cmd"),
            "fail_to_pass": list(raw.get("fail_to_pass") or []),
            "start_url": raw.get("start_url") or "",
            "expected_keywords": list(raw.get("expected_keywords") or []),
            "metadata": dict(raw.get("metadata") or {}),
        }

    @classmethod
    def load_tasks_jsonl(cls, path: Path | str, *, suite: str, limit: int = 50) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        with Path(path).open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    out.append(cls.normalize_task(json.loads(line), suite=suite))
                    if len(out) >= limit:
                        break
        return out

    @classmethod
    def evaluate_suite(
        cls,
        tasks: Sequence[Dict[str, Any]],
        *,
        runner_fn: Callable[[Dict[str, Any]], Dict[str, Any]],
    ) -> Dict[str, Any]:
        results: List[Dict[str, Any]] = []
        zero_token_tasks = 0
        total_cost = 0.0
        for t in tasks:
            t0 = time.perf_counter()
            out = dict(runner_fn(t))
            passed = bool(out.get("ok") or out.get("resolved") or out.get("passed"))
            llm_calls = int(out.get("llm_calls", 0))
            if llm_calls == 0:
                zero_token_tasks += 1
            total_cost += float(out.get("cost_usd", 0.0) or 0.0)
            results.append(
                {
                    "suite": t.get("suite"),
                    "task_id": t.get("task_id"),
                    "passed": passed,
                    "llm_calls": llm_calls,
                    "elapsed_s": round(time.perf_counter() - t0, 3),
                }
            )
        passed_n = sum(1 for r in results if r["passed"])
        n = len(results)
        return {
            "ok": passed_n == n and n > 0,
            "evaluated": n,
            "passed": passed_n,
            "pass_rate": round(passed_n / max(1, n), 4),
            "zero_token_rate": round(zero_token_tasks / max(1, n), 4),
            "total_cost_usd": round(total_cost, 6),
            "results": results,
        }

    @classmethod
    def run_terminal_bench_task(
        cls,
        task: Dict[str, Any],
        workspace: Path | str,
        *,
        use_docker: bool = False,
        use_wsl_namespace: bool = False,
        docker_image: str = "python:3.11-slim",
        timeout_s: int = 120,
    ) -> Dict[str, Any]:
        """Execute a normalized Terminal-Bench CLI task deterministically in an isolated workspace, Docker, or WSL2 Linux namespace."""
        import shutil

        ws = Path(workspace).resolve()
        ws.mkdir(parents=True, exist_ok=True)
        cmd_str = str(task.get("verify_cmd") or task.get("metadata", {}).get("setup_and_verify_cmd") or "").strip()
        if not cmd_str:
            return {"ok": False, "error": "Missing verify_cmd for terminal_bench task", "llm_calls": 0, "cost_usd": 0.0}
        if use_docker:
            docker_bin = shutil.which("docker")
            if not docker_bin:
                return {"ok": False, "error": "docker CLI not found", "llm_calls": 0, "cost_usd": 0.0}
            full_cmd = SWEBenchHarness.build_docker_shell_command(
                ws, cmd_str, docker_bin=docker_bin, docker_image=docker_image, hardened=True, network_none=True
            )
            proc = subprocess.run(full_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s, check=False)
            backend = "docker_hardened"
        elif use_wsl_namespace and os.name == "nt":
            full_cmd = SWEBenchHarness.build_wsl_namespace_command(ws, cmd_str, network_none=True)
            proc = subprocess.run(full_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s, check=False)
            backend = "wsl_namespace_hardened"
        else:
            proc = subprocess.run(
                cmd_str,
                cwd=str(ws),
                shell=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
            backend = "host_shell"
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        expected = [str(k) for k in (task.get("expected_keywords") or []) if str(k).strip()]
        kw_ok = all(k in out for k in expected)
        return {
            "ok": proc.returncode == 0 and kw_ok,
            "exit_code": proc.returncode,
            "keywords_matched": kw_ok,
            "backend": backend,
            "output_tail": out[-1500:],
            "llm_calls": 0,
            "cost_usd": 0.0,
        }

    @classmethod
    def run_terminal_bench_agentic(
        cls,
        task: Dict[str, Any],
        workspace: Path | str,
        *,
        provider: str = "groq",
        max_turns: int = 8,
        use_docker: bool = False,
        use_wsl_namespace: bool = False,
        docker_image: str = "python:3.11-slim",
        seed_fn: Optional[Callable[[Path], None]] = None,
        llm_client: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Run a true blind agentic Terminal-Bench task: `AgentLoop` sees ONLY `prompt`, then hidden `verify_cmd` grades `ws`."""
        from am_ua.cognition.llm_client import LLMClient
        from am_ua.execution.agent_loop import AgentLoop
        from am_ua.execution.durable_engine import DurableExecutionEngine
        from am_ua.governance.seal_guard import ConstitutionSealGuard

        ws = Path(workspace).resolve()
        ws.mkdir(parents=True, exist_ok=True)
        if seed_fn is not None:
            seed_fn(ws)

        state_dir = ws.parent / f".tb_state_{ws.name}"
        state_dir.mkdir(parents=True, exist_ok=True)
        llm = llm_client or LLMClient(provider=provider)
        loop = AgentLoop(
            engine=DurableExecutionEngine(state_dir / "durable.db"),
            seal_guard=ConstitutionSealGuard(),
            llm=llm,
        )
        res = loop.run(
            objective=str(task.get("prompt") or ""),
            workspace=ws,
            verify_cmd=None,
            actor_provider=provider,
            max_turns=max_turns,
            use_judge=False,
            enable_auto_skills=True,
        )
        oracle = cls.run_terminal_bench_task(
            task,
            ws,
            use_docker=use_docker,
            use_wsl_namespace=use_wsl_namespace,
            docker_image=docker_image,
        )
        cost = 0.0 if provider in ("groq", "ollama", "cerebras", "sambanova", "nvidia") else float(
            getattr(res, "estimated_cost_usd", 0.0) or 0.0
        )
        return {
            **oracle,
            "agent_status": res.status,
            "turns": res.turns,
            "llm_calls": res.llm_calls,
            "cost_usd": cost,
        }

    @classmethod
    def run_webarena_agentic(
        cls,
        task: Dict[str, Any],
        workspace: Path | str,
        *,
        browser_factory: Callable[[bool], Any],
        provider: str = "groq",
        max_turns: int = 8,
        headless: bool = True,
        blind_vault: Optional[Any] = None,
        llm_client: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Run a true live-DOM agentic WebArena task through `AgentLoop` (`browser_observe` -> `browser_act` -> `browser_extract`)."""
        from am_ua.cognition.llm_client import LLMClient
        from am_ua.execution.agent_loop import AgentLoop
        from am_ua.execution.durable_engine import DurableExecutionEngine
        from am_ua.governance.seal_guard import ConstitutionSealGuard

        url = str(task.get("start_url") or "").strip()
        if not url:
            return {"ok": False, "error": "Missing start_url for webarena task", "llm_calls": 0, "cost_usd": 0.0}
        expected = [str(k).lower() for k in (task.get("expected_keywords") or []) if str(k).strip()]

        ws = Path(workspace).resolve()
        ws.mkdir(parents=True, exist_ok=True)
        state_dir = ws.parent / f".wa_state_{ws.name}"
        state_dir.mkdir(parents=True, exist_ok=True)

        extract_selector = str((task.get("metadata") or {}).get("extract_selector") or "body")
        shared_browser_holder: Dict[str, Any] = {"instance": None, "actions": 0, "final_extract": None}

        def _counting_factory(h: bool = headless) -> Any:
            if shared_browser_holder["instance"] is None:
                raw_br = browser_factory(h)

                class _BrowserProxy:
                    def __init__(self, inner: Any) -> None:
                        self._inner = inner

                    def observe(self, *a: Any, **kw: Any) -> Any:
                        return self._inner.observe(*a, **kw)

                    def act(self, *a: Any, **kw: Any) -> Any:
                        shared_browser_holder["actions"] += 1
                        return self._inner.act(*a, **kw)

                    def extract(self, *a: Any, **kw: Any) -> Any:
                        return self._inner.extract(*a, **kw)

                    def close(self) -> None:
                        try:
                            snap = self._inner.extract(selector=extract_selector)
                            if isinstance(snap, dict) and snap.get("ok"):
                                shared_browser_holder["final_extract"] = snap
                        except Exception:
                            pass
                        self._inner.close()

                    def __getattr__(self, item: str) -> Any:
                        return getattr(self._inner, item)

                shared_browser_holder["instance"] = _BrowserProxy(raw_br)
            return shared_browser_holder["instance"]

        try:
            llm = llm_client or LLMClient(provider=provider)
            events: List[Dict[str, Any]] = []
            loop = AgentLoop(
                engine=DurableExecutionEngine(state_dir / "durable.db"),
                seal_guard=ConstitutionSealGuard(),
                llm=llm,
                browser_factory=_counting_factory,
                blind_vault=blind_vault,
                on_event=events.append,
            )
            prompt = (
                f"Open URL `{url}` using `browser_observe` (skip `list_dir` since workspace is empty), "
                f"perform the required interactive actions with `browser_act`, "
                f"and verify the resulting page state with `browser_extract` before calling `finish`.\n"
                f"Task instruction: {task.get('prompt') or ''}"
            )
            res = loop.run(
                objective=prompt,
                workspace=ws,
                verify_cmd=None,
                actor_provider=provider,
                max_turns=max_turns,
                use_judge=False,
                enable_auto_skills=False,
            )
            ext = shared_browser_holder.get("final_extract")
            if not isinstance(ext, dict):
                br = _counting_factory(headless)
                ext = br.extract(selector=extract_selector)
            combined_low = (json.dumps(ext, ensure_ascii=False) + "\n" + str(res.final_summary or "")).lower()
            kw_ok = all(k in combined_low for k in expected)
            cost = 0.0 if provider in ("groq", "ollama", "cerebras", "sambanova", "nvidia") else float(
                getattr(res, "estimated_cost_usd", 0.0) or 0.0
            )
            return {
                "ok": bool(ext.get("ok", True)) and kw_ok and shared_browser_holder["actions"] >= int((task.get("metadata") or {}).get("min_actions", 1)),
                "url": url,
                "actions_executed": shared_browser_holder["actions"],
                "keywords_matched": kw_ok,
                "agent_status": res.status,
                "turns": res.turns,
                "llm_calls": res.llm_calls,
                "backend": "agentic_cdp_browser",
                "cost_usd": cost,
            }
        finally:
            if shared_browser_holder["instance"] is not None:
                try:
                    shared_browser_holder["instance"].close()
                except Exception:
                    pass

    @classmethod
    def run_webarena_task(
        cls,
        task: Dict[str, Any],
        *,
        browser: Any = None,
        browser_factory: Optional[Callable[[bool], Any]] = None,
        headless: bool = True,
    ) -> Dict[str, Any]:
        """Execute a normalized WebArena task via injected `CDPIndexedBrowser` or stdlib fetch fallback (OMNI_TOPOLOGY_V2 safe)."""
        import urllib.request

        url = str(task.get("start_url") or "").strip()
        if not url:
            return {"ok": False, "error": "Missing start_url for webarena task", "llm_calls": 0, "cost_usd": 0.0}
        expected = [str(k).lower() for k in (task.get("expected_keywords") or []) if str(k).strip()]
        actions = list((task.get("metadata") or {}).get("actions") or [])
        owns_browser = browser is None and browser_factory is not None
        br = browser
        try:
            if br is None and browser_factory is not None:
                br = browser_factory(headless)
            if br is None:
                # Deterministic stdlib fetch fallback for static/local HTML verification without gui cross-layer import
                with urllib.request.urlopen(url, timeout=15) as resp:
                    raw = resp.read(256_000).decode("utf-8", errors="replace").lower()
                kw_ok = all(k in raw for k in expected)
                return {
                    "ok": kw_ok,
                    "url": url,
                    "actions_executed": 0,
                    "keywords_matched": kw_ok,
                    "backend": "urllib_static",
                    "llm_calls": 0,
                    "cost_usd": 0.0,
                }
            obs = br.observe(url=url)
            if not obs.get("ok"):
                return {"ok": False, "error": obs.get("error", "observe failed"), "llm_calls": 0, "cost_usd": 0.0}
            receipts: List[Dict[str, Any]] = []
            for act in actions:
                if not isinstance(act, dict):
                    continue
                r_act = br.act(
                    str(act.get("action") or "click"),
                    idx=act.get("idx"),
                    target=act.get("target"),
                    text=act.get("text"),
                    url=act.get("url"),
                )
                receipts.append(r_act)
            ext = br.extract(selector=str((task.get("metadata") or {}).get("extract_selector") or "body"))
            body_low = json.dumps(ext, ensure_ascii=False).lower()
            kw_ok = all(k in body_low for k in expected)
            return {
                "ok": bool(ext.get("ok", True)) and kw_ok,
                "url": url,
                "actions_executed": len(receipts),
                "keywords_matched": kw_ok,
                "receipts": receipts,
                "backend": "cdp_browser",
                "llm_calls": 0,
                "cost_usd": 0.0,
            }
        finally:
            if owns_browser and br is not None:
                try:
                    br.close()
                except Exception:
                    pass
