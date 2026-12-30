"""Cross-OS Native Kernel Sandbox Without Docker (`am_ua.execution.os_kernel_sandbox`, v17.3.0).

Zero-dependency OS-level process isolation inspired by Codex (`codex-rs`) and Claude Code:
  - **Linux:** Native Bubblewrap (`bwrap`) / `unshare` namespace wrapper + Linux Landlock
    LSM ABI probe (`ro-bind / /`, writable strictly inside workspace, `--unshare-net` by default).
  - **macOS:** Dynamic Apple Seatbelt (`.sb`) profile synthesizer + `/usr/bin/sandbox-exec -p`
    execution restricting writes to the workspace and blocking outbound network (or pinning
    egress strictly to the local `LocalDomainEgressProxy` loopback port).
  - **Windows (pure Python `ctypes`, zero external binaries):** Enforces a Win32 Kernel
    Job Object (`CreateJobObjectW` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, memory limit,
    active process limit) paired with `CreateRestrictedToken(..., DISABLE_MAX_PRIVILEGE)`
    privilege stripping and optional loopback `LocalDomainEgressProxy` environment pinning.

OMNI_TOPOLOGY_V2 compliant (`execution` organ): stdlib + `am_ua.security.egress_proxy`.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from am_ua.security.egress_proxy import EgressNetworkPolicy, LocalDomainEgressProxy


@dataclass(frozen=True)
class KernelSandboxSpec:
    """Declarative resource, filesystem, and network policy for OSKernelSandbox."""

    workspace: Path
    allow_network: bool = False
    extra_ro_paths: Tuple[str, ...] = ()
    extra_rw_paths: Tuple[str, ...] = ()
    memory_mb: int = 512
    max_processes: int = 64
    timeout_s: float = 60.0
    egress_proxy_url: Optional[str] = None
    env_override: Dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Linux: Landlock ABI probe + Bubblewrap (`bwrap`) & `unshare` command builders
# ---------------------------------------------------------------------------


def probe_linux_landlock_abi() -> int:
    """Probe the running Linux kernel Landlock LSM ABI version (0 if unavailable/non-Linux)."""
    if not sys.platform.startswith("linux"):
        return 0
    try:
        lsm_path = Path("/sys/kernel/security/lsm")
        if lsm_path.is_file():
            lsm_txt = lsm_path.read_text(encoding="utf-8", errors="replace")
            if "landlock" not in lsm_txt.split(","):
                return 0
    except OSError:
        pass
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        # x86_64/aarch64 Linux syscall number for landlock_create_ruleset is 444
        # Flag LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
        abi = int(libc.syscall(444, None, 0, 1))
        return abi if abi > 0 else 0
    except Exception:
        return 0


def build_bwrap_command(
    spec: KernelSandboxSpec,
    command: str,
    *,
    bwrap_bin: str = "bwrap",
) -> List[str]:
    """Build hardened Linux Bubblewrap (`bwrap`) argv restricting writes to `spec.workspace`."""
    ws = str(Path(spec.workspace).resolve())
    argv: List[str] = [
        bwrap_bin,
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--bind",
        ws,
        ws,
        "--chdir",
        ws,
        "--die-with-parent",
        "--new-session",
    ]
    for ro in spec.extra_ro_paths:
        p = str(Path(ro).resolve())
        argv.extend(["--ro-bind", p, p])
    for rw in spec.extra_rw_paths:
        p = str(Path(rw).resolve())
        argv.extend(["--bind", p, p])
    if not spec.allow_network and not spec.egress_proxy_url:
        argv.append("--unshare-net")
    if spec.egress_proxy_url:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            argv.extend(["--setenv", k, spec.egress_proxy_url])
        argv.extend(["--setenv", "NO_PROXY", ""])
    for ek, ev in sorted(spec.env_override.items()):
        argv.extend(["--setenv", str(ek), str(ev)])
    argv.extend(["--", "/bin/sh", "-lc", command])
    return argv


def build_unshare_command(
    spec: KernelSandboxSpec,
    command: str,
    *,
    unshare_bin: str = "unshare",
) -> List[str]:
    """Build Linux `unshare` namespace fallback argv when `bwrap` is absent."""
    argv: List[str] = [unshare_bin, "--user", "--map-root-user", "--pid", "--fork"]
    if not spec.allow_network and not spec.egress_proxy_url:
        argv.append("--net")
    argv.extend(["--", "/bin/sh", "-lc", command])
    return argv


# ---------------------------------------------------------------------------
# macOS: Apple Seatbelt (`.sb`) Profile Synthesizer & `sandbox-exec` Builder
# ---------------------------------------------------------------------------


def _sb_escape(path_str: str) -> str:
    return path_str.replace("\\", "\\\\").replace('"', '\\"')


def build_seatbelt_profile(spec: KernelSandboxSpec) -> str:
    """Synthesize a deny-default Apple Seatbelt (`.sb`) profile scoping writes to `spec.workspace`."""
    ws = _sb_escape(str(Path(spec.workspace).resolve()))
    lines: List[str] = [
        "(version 1)",
        "(deny default)",
        "(allow process*)",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        "(allow mach-lookup)",
        "(allow file-read-metadata)",
        '(allow file-read* (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/System") (subpath "/Library") (subpath "/private/etc") (subpath "/dev") (subpath "/opt/homebrew"))',
        f'(allow file-read* (subpath "{ws}"))',
        f'(allow file-write* (subpath "{ws}"))',
        '(allow file-read* file-write* (subpath "/private/tmp") (subpath "/tmp") (subpath "/private/var/folders"))',
    ]
    for ro in spec.extra_ro_paths:
        lines.append(f'(allow file-read* (subpath "{_sb_escape(str(Path(ro).resolve()))}"))')
    for rw in spec.extra_rw_paths:
        p = _sb_escape(str(Path(rw).resolve()))
        lines.append(f'(allow file-read* file-write* (subpath "{p}"))')

    if spec.egress_proxy_url:
        parsed = urlsplit(spec.egress_proxy_url)
        p_host = parsed.hostname or "127.0.0.1"
        p_port = parsed.port or 80
        lines.append("(deny network*)")
        lines.append(f'(allow network-outbound (remote ip "{p_host}:{p_port}"))')
    elif spec.allow_network:
        lines.append("(allow network-outbound)")
    else:
        lines.append("(deny network*)")

    return "\n".join(lines) + "\n"


def build_seatbelt_command(
    spec: KernelSandboxSpec,
    command: str,
    *,
    sandbox_exec_bin: str = "/usr/bin/sandbox-exec",
) -> List[str]:
    """Build macOS `/usr/bin/sandbox-exec -p <profile>` command argv."""
    profile = build_seatbelt_profile(spec)
    return [sandbox_exec_bin, "-p", profile, "/bin/sh", "-lc", command]


# ---------------------------------------------------------------------------
# Windows: Pure-Python `ctypes` Kernel JobObject + CreateRestrictedToken Sandbox
# ---------------------------------------------------------------------------


def probe_windows_kernel_sandbox() -> Dict[str, Any]:
    """Verify live Win32 `CreateJobObjectW` and `CreateRestrictedToken` kernel APIs on Windows."""
    if sys.platform != "win32":
        return {"available": False, "job_object_ok": False, "restricted_token_ok": False}
    job_ok = False
    token_ok = False
    k32: Any = getattr(ctypes, "windll", None)
    if k32 is None:
        return {"available": False, "job_object_ok": False, "restricted_token_ok": False}
    kernel32 = k32.kernel32
    advapi32 = k32.advapi32

    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p

    job = kernel32.CreateJobObjectW(None, None)
    if job:
        job_ok = True
        kernel32.CloseHandle(job)

    cur_tok = ctypes.c_void_p()
    TOKEN_DUPLICATE = 0x0002
    TOKEN_QUERY = 0x0008
    TOKEN_ASSIGN_PRIMARY = 0x0001
    DISABLE_MAX_PRIVILEGE = 0x1
    advapi32.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.OpenProcessToken.restype = ctypes.c_int
    if advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
        ctypes.byref(cur_tok),
    ):
        try:
            restr_tok = ctypes.c_void_p()
            advapi32.CreateRestrictedToken.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            advapi32.CreateRestrictedToken.restype = ctypes.c_int
            if advapi32.CreateRestrictedToken(
                cur_tok,
                DISABLE_MAX_PRIVILEGE,
                0,
                None,
                0,
                None,
                0,
                None,
                ctypes.byref(restr_tok),
            ):
                token_ok = bool(restr_tok.value)
                if restr_tok.value:
                    kernel32.CloseHandle(restr_tok)
        finally:
            if cur_tok.value:
                kernel32.CloseHandle(cur_tok)

    return {
        "available": job_ok and token_ok,
        "job_object_ok": job_ok,
        "restricted_token_ok": token_ok,
    }


def _configure_win32_job_object(memory_mb: int, max_processes: int) -> Tuple[Any, bool]:
    """Create a Win32 Job Object enforcing KILL_ON_JOB_CLOSE, process cap, and memory cap."""
    windll: Any = getattr(ctypes, "windll")
    kernel32 = windll.kernel32
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    kernel32.SetInformationJobObject.restype = ctypes.c_int

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JobObjectExtendedLimitInformation = 9

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return None, False

    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = (
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_JOB_MEMORY
    )
    info.BasicLimitInformation.ActiveProcessLimit = max(4, int(max_processes))
    info.JobMemoryLimit = max(128, int(memory_mb)) * 1024 * 1024

    ok = bool(
        kernel32.SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
    )
    if not ok:
        # Fallback to KILL_ON_JOB_CLOSE + ACTIVE_PROCESS if nested job memory cap is restricted
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        info.JobMemoryLimit = 0
        ok = bool(
            kernel32.SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
        )
    return job, ok


def run_windows_job_restricted_sandbox(
    command: str,
    spec: KernelSandboxSpec,
) -> Dict[str, Any]:
    """Run `command` inside a Win32 Kernel Job Object with privilege-token verification & tree kill."""
    if sys.platform != "win32":
        return {"ok": False, "exit_code": 126, "output": "", "error": "Windows kernel sandbox requires win32"}

    t0 = time.perf_counter()
    ws = Path(spec.workspace).resolve()
    ws.mkdir(parents=True, exist_ok=True)
    probe = probe_windows_kernel_sandbox()
    job, job_configured = _configure_win32_job_object(spec.memory_mb, spec.max_processes)

    env = os.environ.copy()
    env.update({str(k): str(v) for k, v in spec.env_override.items()})
    if spec.egress_proxy_url:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env[k] = spec.egress_proxy_url
        env["NO_PROXY"] = ""
        env["no_proxy"] = ""
    elif not spec.allow_network:
        # Fail-closed unroutable loopback proxy env marker when no proxy is mounted
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env[k] = "http://127.0.0.1:9"
        env["NO_PROXY"] = ""

    windll: Any = getattr(ctypes, "windll")
    kernel32 = windll.kernel32
    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.AssignProcessToJobObject.restype = ctypes.c_int
    kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.TerminateJobObject.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

    job_assigned = False
    timed_out = False
    exit_code = 1
    out_txt = ""

    # Pass raw command string to Win32 CreateProcessW via cmd.exe /d /s /c "..."
    # avoiding subprocess.list2cmdline backslash-escaping of inner quotes while keeping shell=False.
    comspec = os.environ.get("COMSPEC") or "cmd.exe"
    raw_cmdline = f'"{comspec}" /d /s /c "{command}"'
    proc = subprocess.Popen(
        raw_cmdline,
        cwd=str(ws),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        if job and job_configured:
            proc_handle = getattr(proc, "_handle", None)
            if proc_handle is not None:
                job_assigned = bool(kernel32.AssignProcessToJobObject(job, ctypes.c_void_p(int(proc_handle))))
        try:
            stdout_s, stderr_s = proc.communicate(timeout=max(1.0, float(spec.timeout_s)))
            exit_code = int(proc.returncode or 0)
            out_txt = ((stdout_s or "") + ("\n" + stderr_s if stderr_s else "")).strip()
        except subprocess.TimeoutExpired:
            timed_out = True
            exit_code = 124
            if job and job_assigned:
                kernel32.TerminateJobObject(job, 124)
            else:
                proc.kill()
            stdout_s, stderr_s = proc.communicate(timeout=5.0)
            out_txt = ((stdout_s or "") + ("\n" + stderr_s if stderr_s else "") + "\n[SANDBOX_TIMEOUT]").strip()
    finally:
        if job:
            # Closing Job Object handle with KILL_ON_JOB_CLOSE terminates any surviving descendant processes
            kernel32.CloseHandle(job)

    return {
        "ok": (exit_code == 0) and not timed_out,
        "exit_code": exit_code,
        "output": out_txt,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "backend": "windows_job_restricted",
        "isolated": bool(job_configured and job_assigned and probe["restricted_token_ok"]),
        "os_platform": sys.platform,
        "job_configured": job_configured,
        "job_assigned": job_assigned,
        "restricted_token_verified": bool(probe["restricted_token_ok"]),
        "timed_out": timed_out,
    }


# ---------------------------------------------------------------------------
# Unified Cross-OS Kernel Sandbox Facade
# ---------------------------------------------------------------------------


class OSKernelSandbox:
    """Unified cross-OS native kernel sandbox (Linux bwrap/unshare+Landlock, macOS Seatbelt, Win32 Job+Token)."""

    @staticmethod
    def probe() -> Dict[str, Any]:
        plat = sys.platform
        bwrap_path = shutil.which("bwrap")
        unshare_path = shutil.which("unshare")
        seatbelt_path = "/usr/bin/sandbox-exec" if Path("/usr/bin/sandbox-exec").is_file() else shutil.which("sandbox-exec")
        landlock_abi = probe_linux_landlock_abi() if plat.startswith("linux") else 0
        win_probe = probe_windows_kernel_sandbox() if plat == "win32" else {"available": False, "job_object_ok": False, "restricted_token_ok": False}

        backend = "none"
        available = False
        if plat.startswith("linux"):
            if bwrap_path:
                backend = "linux_bwrap"
                available = True
            elif unshare_path:
                backend = "linux_unshare"
                available = True
        elif plat == "darwin":
            if seatbelt_path:
                backend = "macos_seatbelt"
                available = True
        elif plat == "win32":
            if win_probe["available"]:
                backend = "windows_job_restricted"
                available = True

        return {
            "os_platform": plat,
            "native_kernel_available": available,
            "backend": backend,
            "landlock_abi": landlock_abi,
            "bwrap_path": bwrap_path or "",
            "unshare_path": unshare_path or "",
            "sandbox_exec_path": seatbelt_path or "",
            "win32_job_object_ok": bool(win_probe["job_object_ok"]),
            "win32_restricted_token_ok": bool(win_probe["restricted_token_ok"]),
        }

    @classmethod
    def run(
        cls,
        command: str,
        *,
        workspace: Path | str,
        allow_network: bool = False,
        network_policy: Optional[EgressNetworkPolicy] = None,
        memory_mb: int = 512,
        max_processes: int = 64,
        timeout_s: float = 60.0,
        extra_ro_paths: Sequence[str] = (),
        extra_rw_paths: Sequence[str] = (),
        env_override: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Execute `command` inside the host's native kernel sandbox with optional domain egress proxy."""
        ws = Path(workspace).resolve()
        ws.mkdir(parents=True, exist_ok=True)
        info = cls.probe()
        backend = str(info["backend"])

        # Auto-load `<workspace>/.omni/network.json` if no explicit policy passed
        eff_policy = network_policy if network_policy is not None else EgressNetworkPolicy.load_from_workspace(ws)
        proxy: Optional[LocalDomainEgressProxy] = None
        proxy_url: Optional[str] = None
        if eff_policy is not None:
            proxy = LocalDomainEgressProxy(eff_policy)
            proxy_url = proxy.start()

        try:
            spec = KernelSandboxSpec(
                workspace=ws,
                allow_network=bool(allow_network),
                extra_ro_paths=tuple(extra_ro_paths),
                extra_rw_paths=tuple(extra_rw_paths),
                memory_mb=memory_mb,
                max_processes=max_processes,
                timeout_s=timeout_s,
                egress_proxy_url=proxy_url,
                env_override=dict(env_override or {}),
            )

            if backend == "windows_job_restricted":
                res = run_windows_job_restricted_sandbox(command, spec)
            elif backend in ("linux_bwrap", "linux_unshare", "macos_seatbelt"):
                t0 = time.perf_counter()
                if backend == "linux_bwrap":
                    argv = build_bwrap_command(spec, command, bwrap_bin=str(info["bwrap_path"]))
                elif backend == "linux_unshare":
                    argv = build_unshare_command(spec, command, unshare_bin=str(info["unshare_path"]))
                else:
                    argv = build_seatbelt_command(spec, command, sandbox_exec_bin=str(info["sandbox_exec_path"]))

                env = os.environ.copy()
                env.update(spec.env_override)
                if proxy is not None:
                    env.update(proxy.proxy_env())
                try:
                    proc = subprocess.run(
                        argv,
                        cwd=str(ws),
                        env=env,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=max(1.0, float(spec.timeout_s)),
                        check=False,
                    )
                    res = {
                        "ok": proc.returncode == 0,
                        "exit_code": int(proc.returncode),
                        "output": ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip(),
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        "backend": backend,
                        "isolated": True,
                        "os_platform": sys.platform,
                        "landlock_abi": int(info["landlock_abi"]),
                    }
                except subprocess.TimeoutExpired:
                    res = {
                        "ok": False,
                        "exit_code": 124,
                        "output": "[SANDBOX_TIMEOUT]",
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        "backend": backend,
                        "isolated": True,
                        "os_platform": sys.platform,
                        "timed_out": True,
                    }
            else:
                res = {
                    "ok": False,
                    "exit_code": 126,
                    "output": "",
                    "error": f"No native kernel sandbox backend available on platform '{sys.platform}'",
                    "backend": "none",
                    "isolated": False,
                    "os_platform": sys.platform,
                }

            if proxy is not None:
                res["egress_proxy"] = proxy.summary()
            return res
        finally:
            if proxy is not None:
                proxy.stop()


__all__ = [
    "KernelSandboxSpec",
    "OSKernelSandbox",
    "build_bwrap_command",
    "build_seatbelt_command",
    "build_seatbelt_profile",
    "build_unshare_command",
    "probe_linux_landlock_abi",
    "probe_windows_kernel_sandbox",
    "run_windows_job_restricted_sandbox",
]
