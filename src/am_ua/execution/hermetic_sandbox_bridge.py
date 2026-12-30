"""Fail-Closed Sandbox Policy Engine & Hermetic MicroVM Bridge (`am_ua.execution.hermetic_sandbox_bridge`, v16.5.0).

Provides:
  1. `SandboxIsolationRequiredError`: Raised fail-closed whenever `policy="strict"` is
     requested and no real kernel/container isolation backend is alive on the host
     (ZERO silent fallback to unsandboxed host execution).
  2. `HermeticSandboxBridge`: Probing and governed execution across hardened Docker
     (`--network=none --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=256`),
     WSL2 Linux namespaces (`unshare --net --pid --fork --mount-proc`), vendored
     Hermetic MicroVM (`vendor/hermetic_sandbox`), E2B MicroVM detection, and Wasmtime.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SANDBOX_POLICY_STRICT = "strict"
SANDBOX_POLICY_PREFER_ISOLATED = "prefer_isolated"
SANDBOX_POLICY_HOST_ALLOWED = "host_allowed"
VALID_SANDBOX_POLICIES: Tuple[str, ...] = (
    SANDBOX_POLICY_STRICT,
    SANDBOX_POLICY_PREFER_ISOLATED,
    SANDBOX_POLICY_HOST_ALLOWED,
)


class SandboxIsolationRequiredError(PermissionError):
    """Raised fail-closed when strict isolation is requested and no sandbox backend is live."""


class HermeticSandboxBridge:
    """Fail-closed isolation broker and lazy-loading adapter around `vendor/hermetic_sandbox`."""

    def __init__(self, vendor_dir: Optional[Path | str] = None) -> None:
        root = Path(__file__).resolve().parents[3]
        self.vendor_dir = Path(vendor_dir or (root / "vendor" / "hermetic_sandbox")).resolve()
        self._sandbox_cls: Any = None

    def _ensure_import_path(self) -> None:
        v_str = str(self.vendor_dir)
        if self.vendor_dir.is_dir():
            if v_str in sys.path:
                sys.path.remove(v_str)
            sys.path.insert(0, v_str)

    def _load_sandbox_cls(self) -> Any:
        if self._sandbox_cls is not None:
            return self._sandbox_cls
        self._ensure_import_path()
        prefixes = ("core", "sdk", "engines", "security", "silicon_core", "hermetic_sandbox")
        stashed: Dict[str, Any] = {}
        for k in list(sys.modules.keys()):
            if k in prefixes or any(k.startswith(p + ".") for p in prefixes):
                mod = sys.modules.get(k)
                mod_file = getattr(mod, "__file__", "") or ""
                if str(self.vendor_dir) not in mod_file:
                    stashed[k] = sys.modules.pop(k)
        try:
            import hermetic_sandbox  # type: ignore[import-not-found]

            self._sandbox_cls = getattr(hermetic_sandbox, "Sandbox", None)
            return self._sandbox_cls
        finally:
            for k, mod in stashed.items():
                sys.modules[k] = mod

    def is_installed(self) -> bool:
        if not (self.vendor_dir / "hermetic_sandbox.py").is_file():
            return False
        try:
            return self._load_sandbox_cls() is not None
        except Exception:
            return False

    @staticmethod
    def wsl_namespace_ready(*, timeout_s: float = 5.0) -> bool:
        """Probe whether WSL2 with an installed Linux distro is ready on Windows."""
        if sys.platform != "win32":
            return False
        wsl = shutil.which("wsl.exe") or shutil.which("wsl")
        if not wsl:
            return False
        try:
            proc = subprocess.run(
                [wsl, "-l", "-q"],
                capture_output=True,
                timeout=timeout_s,
                check=False,
            )
            return proc.returncode == 0 and bool(proc.stdout.strip())
        except Exception:
            return False

    def is_runtime_ready(self) -> bool:
        if not self.is_installed():
            return False
        if sys.platform == "win32":
            return self.wsl_namespace_ready()
        return Path("/dev/shm").is_dir()

    @staticmethod
    def docker_daemon_alive(*, timeout_s: float = 4.0) -> bool:
        """Probe whether the local Docker daemon is actively responding."""
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return False
        try:
            proc = subprocess.run(
                [docker_bin, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            return proc.returncode == 0 and bool((proc.stdout or "").strip())
        except Exception:
            return False

    @staticmethod
    def e2b_configured() -> bool:
        return bool((os.environ.get("E2B_API_KEY") or "").strip())

    def probe_isolation_backends(self) -> Dict[str, Any]:
        """Return live availability of all isolation backends plus recommended backend order."""
        from am_ua.execution.os_kernel_sandbox import OSKernelSandbox

        docker_alive = self.docker_daemon_alive()
        wsl_ready = self.wsl_namespace_ready()
        hermetic_installed = self.is_installed()
        hermetic_ready = self.is_runtime_ready() if hermetic_installed else False
        native_probe = OSKernelSandbox.probe()
        native_ready = bool(native_probe.get("native_kernel_available"))
        e2b_ready = self.e2b_configured()

        available: List[str] = []
        if docker_alive:
            available.append("docker_hardened")
        if wsl_ready:
            available.append("wsl_namespace_hermetic")
        if hermetic_ready:
            available.append("hermetic_microvm")
        if native_ready:
            available.append("os_kernel_sandbox")
        if e2b_ready:
            available.append("e2b_microvm")

        return {
            "strict_isolation_available": len(available) > 0,
            "recommended_backend": available[0] if available else None,
            "available_backends": available,
            "docker_daemon_alive": docker_alive,
            "wsl_namespace_ready": wsl_ready,
            "hermetic_installed": hermetic_installed,
            "hermetic_runtime_ready": hermetic_ready,
            "native_kernel_ready": native_ready,
            "native_kernel_backend": str(native_probe.get("backend", "none")),
            "native_kernel_probe": native_probe,
            "e2b_configured": e2b_ready,
            "vendor_dir": str(self.vendor_dir),
        }

    def status(self) -> Dict[str, Any]:
        probe = self.probe_isolation_backends()
        return {
            "installed": probe["hermetic_installed"],
            "runtime_ready": probe["hermetic_runtime_ready"],
            "docker_daemon_alive": probe["docker_daemon_alive"],
            "wsl_namespace_ready": probe["wsl_namespace_ready"],
            "native_kernel_ready": probe["native_kernel_ready"],
            "native_kernel_backend": probe["native_kernel_backend"],
            "strict_isolation_available": probe["strict_isolation_available"],
            "recommended_backend": probe["recommended_backend"],
            "vendor_dir": probe["vendor_dir"],
        }

    def resolve_backend(
        self,
        *,
        policy: str = SANDBOX_POLICY_STRICT,
        prefer_docker: bool = True,
        prefer_wsl: bool = True,
        prefer_native_kernel: bool = False,
        probe_override: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Deterministically choose an execution backend under `policy`, failing closed on `strict`."""
        pol = (policy or SANDBOX_POLICY_STRICT).strip().lower()
        if pol not in VALID_SANDBOX_POLICIES:
            raise ValueError(f"Invalid sandbox policy {policy!r}; expected one of {VALID_SANDBOX_POLICIES}")

        probe = probe_override if probe_override is not None else self.probe_isolation_backends()
        if prefer_native_kernel and probe.get("native_kernel_ready"):
            return {"allowed": True, "backend": "os_kernel_sandbox", "isolated": True, "policy": pol, "fallback_used": False}
        if prefer_docker and probe.get("docker_daemon_alive"):
            return {"allowed": True, "backend": "docker_hardened", "isolated": True, "policy": pol, "fallback_used": False}
        if prefer_wsl and probe.get("wsl_namespace_ready"):
            return {"allowed": True, "backend": "wsl_namespace_hermetic", "isolated": True, "policy": pol, "fallback_used": False}
        if probe.get("hermetic_runtime_ready"):
            return {"allowed": True, "backend": "hermetic_microvm", "isolated": True, "policy": pol, "fallback_used": False}
        if probe.get("native_kernel_ready"):
            return {"allowed": True, "backend": "os_kernel_sandbox", "isolated": True, "policy": pol, "fallback_used": False}

        if pol == SANDBOX_POLICY_STRICT:
            raise SandboxIsolationRequiredError(
                "Fail-closed sandbox policy='strict': no isolated backend (Docker daemon, WSL2 namespace, Hermetic MicroVM, or Native OS Kernel Sandbox) "
                "is alive on this host; refusing silent fallback to host shell."
            )
        return {
            "allowed": True,
            "backend": "host_shell",
            "isolated": False,
            "policy": pol,
            "fallback_used": pol == SANDBOX_POLICY_PREFER_ISOLATED,
        }

    def run_governed_command(
        self,
        command: str,
        *,
        workspace: Optional[Path | str] = None,
        policy: str = SANDBOX_POLICY_STRICT,
        timeout_s: float = 60.0,
        memory_mb: int = 512,
        docker_image: str = "python:3.11-slim",
        prefer_native_kernel: bool = False,
        allow_network: bool = False,
        network_policy: Optional[Any] = None,
        raise_on_strict_block: bool = False,
        probe_override: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Execute `command` strictly honoring `policy` (`strict` never falls back to host)."""
        ws_p = Path(workspace or Path.cwd()).resolve()
        try:
            decision = self.resolve_backend(
                policy=policy,
                prefer_native_kernel=prefer_native_kernel,
                probe_override=probe_override,
            )
        except SandboxIsolationRequiredError as exc:
            if raise_on_strict_block:
                raise
            return {
                "ok": False,
                "exit_code": 126,
                "output": "",
                "error": str(exc),
                "sandbox": "blocked_fail_closed",
                "sandbox_policy": policy,
                "isolated": False,
                "blocked_fail_closed": True,
            }

        backend = str(decision["backend"])
        t0 = time.perf_counter()
        if backend == "docker_hardened":
            from am_ua.execution.swebench_harness import SWEBenchHarness

            cmd = SWEBenchHarness.build_docker_shell_command(
                ws_p, command, docker_image=docker_image, hardened=True, network_none=True
            )
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(10, int(timeout_s)),
                check=False,
            )
            return {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "output": ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip(),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "sandbox": "docker_hardened",
                "sandbox_policy": policy,
                "isolated": True,
                "blocked_fail_closed": False,
                "docker_image": docker_image,
            }

        if backend == "wsl_namespace_hermetic":
            from am_ua.execution.swebench_harness import SWEBenchHarness

            wsl_res = SWEBenchHarness.run_wsl_namespace_command(
                ws_p,
                command,
                network_none=True,
                timeout_s=max(10.0, float(timeout_s)),
            )
            return {
                "ok": bool(wsl_res["ok"]),
                "exit_code": int(wsl_res["exit_code"]),
                "output": str(wsl_res["output"]),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "sandbox": "wsl_namespace_hermetic",
                "sandbox_policy": policy,
                "isolated": True,
                "blocked_fail_closed": False,
                "transient_retries": int(wsl_res.get("transient_retries", 0)),
            }

        if backend == "os_kernel_sandbox":
            from am_ua.execution.os_kernel_sandbox import OSKernelSandbox

            k_res = OSKernelSandbox.run(
                command,
                workspace=ws_p,
                allow_network=allow_network,
                network_policy=network_policy,
                memory_mb=memory_mb,
                timeout_s=max(5.0, float(timeout_s)),
            )
            return {
                **k_res,
                "sandbox": f"os_kernel:{k_res.get('backend', 'none')}",
                "sandbox_policy": policy,
                "blocked_fail_closed": False,
            }

        if backend == "hermetic_microvm":
            Sandbox = self._load_sandbox_cls()
            with Sandbox(template="base", timeout=max(5, int(timeout_s)), memory_mb=memory_mb) as sb:
                res = sb.commands.run(command, timeout=max(5, int(timeout_s)))
                out = (res.stdout or "") + (("\n" + res.stderr) if res.stderr else "")
                return {
                    "ok": int(res.exit_code) == 0,
                    "exit_code": int(res.exit_code),
                    "output": out.strip(),
                    "elapsed_ms": float(res.elapsed_ms),
                    "sandbox": "hermetic_microvm",
                    "sandbox_policy": policy,
                    "isolated": True,
                    "blocked_fail_closed": False,
                    "session_id": sb.id,
                }

        # Explicit host_allowed / prefer_isolated fallback (NEVER reached under strict)
        proc = subprocess.run(
            command,
            cwd=str(ws_p),
            shell=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(5, int(timeout_s)),
            check=False,
        )
        return {
            "ok": proc.returncode == 0,
            "exit_code": proc.returncode,
            "output": ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip(),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "sandbox": "host_shell",
            "sandbox_policy": policy,
            "isolated": False,
            "fallback_used": bool(decision.get("fallback_used", False)),
            "blocked_fail_closed": False,
        }

    def run_command(
        self,
        command: str,
        *,
        timeout_s: float = 60.0,
        memory_mb: int = 512,
        workspace: Optional[Path | str] = None,
        fallback_docker: bool = True,
        docker_image: str = "python:3.11-slim",
    ) -> Dict[str, Any]:
        if not self.is_installed() or not self.is_runtime_ready():
            if fallback_docker and self.docker_daemon_alive():
                return self.run_governed_command(
                    command,
                    workspace=workspace,
                    policy=SANDBOX_POLICY_STRICT,
                    timeout_s=timeout_s,
                    memory_mb=memory_mb,
                    docker_image=docker_image,
                )
            if not self.is_installed():
                return {"ok": False, "error": "Hermetic MicroVM Sandbox is not installed in vendor/hermetic_sandbox"}
            return {"ok": False, "error": "Hermetic MicroVM runtime (WSL2 / /dev/shm) is not ready on this host"}
        if workspace is not None and sys.platform == "win32" and shutil.which("wsl"):
            return self.run_governed_command(
                command,
                workspace=workspace,
                policy=SANDBOX_POLICY_STRICT,
                timeout_s=timeout_s,
                memory_mb=memory_mb,
                docker_image=docker_image,
            )
        Sandbox = self._load_sandbox_cls()
        with Sandbox(template="base", timeout=max(5, int(timeout_s)), memory_mb=memory_mb) as sb:
            res = sb.commands.run(command, timeout=max(5, int(timeout_s)))
            out = (res.stdout or "") + (("\n" + res.stderr) if res.stderr else "")
            return {
                "ok": int(res.exit_code) == 0,
                "exit_code": int(res.exit_code),
                "output": out.strip(),
                "elapsed_ms": float(res.elapsed_ms),
                "sandbox": "hermetic_microvm",
                "session_id": sb.id,
            }

    def run_code(
        self,
        code: str,
        *,
        timeout_s: float = 60.0,
        memory_mb: int = 512,
    ) -> Dict[str, Any]:
        if not self.is_installed():
            return {"ok": False, "error": "Hermetic MicroVM Sandbox is not installed in vendor/hermetic_sandbox"}
        if not self.is_runtime_ready():
            return {"ok": False, "error": "Hermetic MicroVM runtime (WSL2 / /dev/shm) is not ready on this host"}
        Sandbox = self._load_sandbox_cls()
        with Sandbox(template="base", timeout=max(5, int(timeout_s)), memory_mb=memory_mb) as sb:
            res = sb.run_code(code)
            return {
                "ok": bool(getattr(res, "success", True)),
                "stdout": getattr(res, "stdout", ""),
                "stderr": getattr(res, "stderr", ""),
                "result": getattr(res, "result", None),
                "sandbox": "hermetic_microvm",
                "session_id": sb.id,
            }


__all__ = [
    "HermeticSandboxBridge",
    "SANDBOX_POLICY_HOST_ALLOWED",
    "SANDBOX_POLICY_PREFER_ISOLATED",
    "SANDBOX_POLICY_STRICT",
    "SandboxIsolationRequiredError",
    "VALID_SANDBOX_POLICIES",
]
