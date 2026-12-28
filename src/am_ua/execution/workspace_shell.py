"""Isolated shell execution, SSRF-hardened web fetch, restricted AST code sandbox & post-edit diagnostics.

Extracted from `workspace_tools.py` (v16.0.0) for industrial modularity.
Part of the Execution Organ (OMNI_TOPOLOGY_V2 compliant).
"""

from __future__ import annotations

import ast
import gzip
import html as _html
import ipaddress
import json
import math
import os
import queue
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from am_ua.execution.loop_prompts_and_scopes import (
    DANGEROUS_CMD_RE,
    clip,
    scrubbed_env,
)
from am_ua.governance.seal_guard import ConstitutionalViolationError


def run_post_edit_diagnostics(p: Path, *, workspace: Optional[Path] = None) -> Dict[str, Any]:
    """Run immediate AST syntax verification + fast Ruff/Typecheck semantic checks right after file mutation."""
    ext = p.suffix.lower()
    if ext == ".py":
        try:
            ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=str(p))
        except SyntaxError as exc:
            return {
                "ok": False,
                "semantic_ok": False,
                "kind": "python_ast",
                "errors": [{"line": exc.lineno or 0, "col": exc.offset or 0, "msg": exc.msg}],
                "semantic_diagnostics": [],
            }
        semantic_diags: List[Dict[str, Any]] = []
        backends_used: List[str] = ["python_ast"]
        ws_root = workspace or p.parent
        try:
            from am_ua.execution.native_backends import NativeBackendRouter

            ruff_res = NativeBackendRouter.ruff_diagnostics(ws_root, p, timeout_s=3.5)
            has_ruff = ruff_res.get("backend") not in (None, "none")
            if has_ruff:
                backends_used.append(str(ruff_res["backend"]))
                semantic_diags.extend(ruff_res.get("diagnostics") or [])
            if (not has_ruff) or os.environ.get("AM_UA_POST_EDIT_TYPECHECK", "0") == "1":
                tc_res = NativeBackendRouter.typecheck_file(ws_root, p, timeout_s=5.0)
                if tc_res.get("backend") not in (None, "none", "python_ast"):
                    backends_used.append(str(tc_res["backend"]))
                    semantic_diags.extend(tc_res.get("diagnostics") or [])
        except Exception:
            pass
        return {
            "ok": True,
            "semantic_ok": not any(d.get("severity") == "error" for d in semantic_diags),
            "kind": "python_ast",
            "backends": backends_used,
            "errors": [],
            "semantic_diagnostics": semantic_diags[:15],
        }
    if ext == ".json":
        try:
            json.loads(p.read_text(encoding="utf-8", errors="replace"))
            return {"ok": True, "kind": "json", "errors": []}
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "kind": "json",
                "errors": [{"line": exc.lineno, "col": exc.colno, "msg": exc.msg}],
            }
    return {"ok": True, "kind": "none", "errors": []}


def translate_windows_heredoc(cmd: str) -> str:
    """Translate POSIX bash heredocs and MSYS drive prefixes for portable PowerShell execution."""
    heredoc_match = re.match(
        r"^(?P<prefix>[^\n]*?)\s*<<-?\s*['\"]?(?P<tag>[A-Za-z_][A-Za-z0-9_]*)['\"]?(?P<suffix>[^\n]*)\r?\n(?P<body>.*)\r?\n(?P=tag)\s*$",
        cmd,
        re.DOTALL,
    )
    if heredoc_match:
        prefix = heredoc_match.group("prefix").strip()
        suffix = heredoc_match.group("suffix").strip()
        body = heredoc_match.group("body")
        target_pipe = f"{prefix} {suffix}".strip()
        cat_match = re.match(r"^(?:cat|tee)\s*>\s*(?P<out>\S+)$", target_pipe)
        if cat_match:
            out_file = cat_match.group("out")
            cmd = f"@'\n{body}\n'@ | Set-Content -Encoding utf8 -Path {out_file}"
        else:
            if re.match(r"^python3(\s|$)", target_pipe):
                target_pipe = re.sub(r"^python3\b", "python", target_pipe, count=1)
            cmd = f"@'\n{body}\n'@ | {target_pipe}"
    cmd = re.sub(r'(^|\s|&&|;)(["\']?)/([A-Za-z])/', r'\1\2\3:/', cmd)
    if cmd.startswith(('"', "'")) and not cmd.startswith("&"):
        cmd = f"& {cmd}"
    cmd = re.sub(r'(&&|;)\s*(?=["\'])', r'\1 & ', cmd)
    return cmd


def _kill_process_tree(proc: subprocess.Popen[str]) -> None:
    """Terminate `proc` and all its child processes cleanly across Windows and POSIX."""
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=3.0,
                check=False,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=2.0)
    except Exception:
        pass


class PersistentShellSession:
    """Warm persistent PowerShell/bash worker eliminating cold shell startup latency (~1.5s -> ~0.15s).

    Thread-safe with strict timeout enforcement (kills & respawns on timeout or broken pipe).
    """

    def __init__(self, cwd: Path) -> None:
        self.cwd = cwd.resolve()
        self._lock = threading.RLock()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._queue: queue.Queue[Optional[str]] = queue.Queue()
        self._reader: Optional[threading.Thread] = None
        self._closed = False

    def _start(self) -> None:
        self._terminate_proc()
        self._queue = queue.Queue()
        if os.name == "nt":
            argv = ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-NoExit", "-Command", "-"]
        else:
            argv = ["bash", "--norc", "--noprofile", "-s"]
        proc = subprocess.Popen(
            argv,
            cwd=str(self.cwd),
            env=scrubbed_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=(os.name != "nt"),
        )
        self._proc = proc

        def _pump(p: subprocess.Popen[str], q: queue.Queue[Optional[str]]) -> None:
            assert p.stdout is not None
            try:
                for line in p.stdout:
                    q.put(line)
            except Exception:
                pass
            finally:
                q.put(None)

        t = threading.Thread(target=_pump, args=(proc, self._queue), daemon=True)
        t.start()
        self._reader = t
        if os.name == "nt" and proc.stdin is not None:
            proc.stdin.write("$ErrorActionPreference = 'Continue'\n$ProgressPreference = 'SilentlyContinue'\n")
            proc.stdin.flush()

    def _ensure_started(self) -> subprocess.Popen[str]:
        if self._proc is None or self._proc.poll() is not None or self._proc.stdin is None:
            self._start()
        assert self._proc is not None and self._proc.stdin is not None
        return self._proc

    def _terminate_proc(self) -> None:
        p = self._proc
        self._proc = None
        if p is not None:
            try:
                if p.stdin:
                    p.stdin.close()
            except Exception:
                pass
            _kill_process_tree(p)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._terminate_proc()

    def run(
        self,
        cmd: str,
        *,
        timeout_s: float = 120.0,
        on_output_line: Optional[Callable[[str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Tuple[int, str]:
        with self._lock:
            if self._closed:
                raise RuntimeError("PersistentShellSession is closed")
            if cancel_event is not None and cancel_event.is_set():
                return 130, "[CANCELLED_BY_OPERATOR]"
            proc = self._ensure_started()
            assert proc.stdin is not None
            tok = secrets.token_hex(8)
            marker_prefix = f"__OMNI_SH_DONE_{tok}:"
            if os.name == "nt":
                wrapped = (
                    "$LASTEXITCODE = 0\n"
                    f"Set-Location -LiteralPath '{str(self.cwd).replace(chr(39), chr(39)*2)}'\n"
                    f"{cmd}\n"
                    "$__omni_ok = $?\n"
                    "$__omni_rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } elseif ($__omni_ok) { 0 } else { 1 }\n"
                    f"Write-Output ('{marker_prefix}' + $__omni_rc)\n"
                )
            else:
                wrapped = (
                    f"cd '{str(self.cwd).replace(chr(39), chr(39) + chr(92) + chr(39) + chr(39))}'\n"
                    f"{cmd}\n"
                    "__omni_rc=$?\n"
                    f"printf '{marker_prefix}%s\\n' \"$__omni_rc\"\n"
                )
            try:
                proc.stdin.write(wrapped)
                proc.stdin.flush()
            except OSError:
                self._start()
                proc = self._ensure_started()
                assert proc.stdin is not None
                proc.stdin.write(wrapped)
                proc.stdin.flush()

            lines: List[str] = []
            deadline = time.perf_counter() + float(timeout_s)
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    self._terminate_proc()
                    return 130, "".join(lines) + "\n[CANCELLED_BY_OPERATOR]"
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    self._terminate_proc()
                    return 124, f"TIMEOUT after {timeout_s}s\n" + "".join(lines)
                try:
                    line = self._queue.get(timeout=min(0.15, remaining))
                except queue.Empty:
                    if proc.poll() is not None:
                        self._terminate_proc()
                        return 1, "".join(lines)
                    continue
                if line is None:
                    self._terminate_proc()
                    return 1, "".join(lines)
                if marker_prefix in line:
                    idx = line.find(marker_prefix)
                    if idx > 0:
                        prefix_seg = line[:idx]
                        lines.append(prefix_seg)
                        if on_output_line is not None:
                            try:
                                on_output_line(prefix_seg)
                            except Exception:
                                pass
                    rc_str = line[idx + len(marker_prefix):].strip().split()[0]
                    try:
                        rc = int(rc_str)
                    except ValueError:
                        rc = 0
                    return rc, "".join(lines)
                lines.append(line)
                if on_output_line is not None:
                    try:
                        on_output_line(line)
                    except Exception:
                        pass


def _run_streaming_oneshot(
    argv: List[str],
    *,
    cwd: Path,
    timeout_s: float,
    on_output_line: Optional[Callable[[str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[int, str]:
    if cancel_event is not None and cancel_event.is_set():
        return 130, "[CANCELLED_BY_OPERATOR]"
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=scrubbed_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        start_new_session=(os.name != "nt"),
    )
    q: queue.Queue[Optional[str]] = queue.Queue()

    def _pump() -> None:
        assert proc.stdout is not None
        try:
            for ln in proc.stdout:
                q.put(ln)
        except Exception:
            pass
        finally:
            q.put(None)

    threading.Thread(target=_pump, daemon=True).start()
    lines: List[str] = []
    deadline = time.perf_counter() + float(timeout_s)
    while True:
        if cancel_event is not None and cancel_event.is_set():
            _kill_process_tree(proc)
            return 130, "".join(lines) + "\n[CANCELLED_BY_OPERATOR]"
        rem = deadline - time.perf_counter()
        if rem <= 0:
            _kill_process_tree(proc)
            return 124, f"TIMEOUT after {timeout_s}s\n" + "".join(lines)
        try:
            ln = q.get(timeout=min(0.15, rem))
        except queue.Empty:
            continue
        if ln is None:
            break
        lines.append(ln)
        if on_output_line is not None:
            try:
                on_output_line(ln)
            except Exception:
                pass
    try:
        rc = proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = 124
    return rc, "".join(lines)


def run_shell_command(
    ws: Path,
    args: Dict[str, Any],
    *,
    default_timeout_s: float = 120.0,
    shell_session: Optional[PersistentShellSession] = None,
    on_output_line: Optional[Callable[[str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """Execute a policy-checked command inside `ws` (host, hermetic microVM/sandbox, or docker)."""
    from am_ua.execution.openhands_organs import ShellSemanticPolicyRails

    cmd = str(args["command"]).strip()
    if DANGEROUS_CMD_RE.search(cmd):
        raise ConstitutionalViolationError(f"Command blocked by agent denylist: {cmd[:120]}")
    policy_verdict = ShellSemanticPolicyRails.analyze_command(cmd)
    if not policy_verdict.get("ok") and policy_verdict.get("risk") == "HIGH":
        raise ConstitutionalViolationError(
            f"Command blocked by ShellSemanticPolicyRails ({policy_verdict.get('matched_rail')}): {policy_verdict.get('reason')}"
        )
    timeout = min(float(args.get("timeout_s", default_timeout_s)), 600.0)
    sandbox_mode = str(args.get("sandbox") or ("hermetic" if args.get("hermetic") else "")).strip().lower()
    targets_windows_host = os.name == "nt" and bool(re.search(r'(?:[A-Za-z]:[/\\]|\.exe\b)', cmd))
    sandbox_note = ""
    if sandbox_mode in ("hermetic", "docker") and targets_windows_host:
        sandbox_note = f"host_fallback_from_{sandbox_mode}_for_windows_binary"
        sandbox_mode = ""
    if sandbox_mode == "hermetic":
        from am_ua.execution.hermetic_sandbox_bridge import HermeticSandboxBridge

        return HermeticSandboxBridge().run_command(cmd, timeout_s=timeout, workspace=ws)
    if sandbox_mode == "docker":
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return {"exit_code": 127, "output": "docker binary not found on host", "elapsed_s": 0.0}
        t0_d = time.perf_counter()
        d_proc = subprocess.run(
            [docker_bin, "run", "--rm", "--network=none", "-v", f"{ws}:/ws", "-w", "/ws", "python:3.11-slim", "sh", "-lc", cmd],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
        d_out = (d_proc.stdout or "") + (("\n[stderr]\n" + d_proc.stderr) if d_proc.stderr else "")
        if d_proc.returncode != 0 and "dockerDesktopLinuxEngine" in d_out:
            sandbox_note = "host_fallback_docker_daemon_stopped"
            sandbox_mode = ""
        else:
            return {
                "exit_code": d_proc.returncode,
                "output": clip(str(d_out)),
                "elapsed_s": round(time.perf_counter() - t0_d, 2),
                "sandbox": "docker",
            }
    if os.name == "nt":
        cmd = translate_windows_heredoc(cmd)
        argv = ["pwsh", "-NoProfile", "-NonInteractive", "-Command", cmd]
    else:
        argv = ["bash", "-lc", cmd]
    use_persistent = (
        shell_session is not None
        and bool(args.get("persistent", True))
        and "\n" not in cmd
        and not re.search(r"(?<![.\w])exit(?:\s|$|;)", cmd, re.IGNORECASE)
    )
    t0 = time.perf_counter()
    if use_persistent and shell_session is not None:
        code, out = shell_session.run(
            cmd,
            timeout_s=timeout,
            on_output_line=on_output_line,
            cancel_event=cancel_event,
        )
    elif on_output_line is not None or cancel_event is not None:
        code, out = _run_streaming_oneshot(
            argv,
            cwd=ws,
            timeout_s=timeout,
            on_output_line=on_output_line,
            cancel_event=cancel_event,
        )
    else:
        try:
            proc = subprocess.run(
                argv,
                cwd=str(ws),
                env=scrubbed_env(),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            code = proc.returncode
            out = (proc.stdout or "") + (("\n[stderr]\n" + proc.stderr) if proc.stderr else "")
        except subprocess.TimeoutExpired as exc:
            code = 124
            raw_out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            out = f"TIMEOUT after {timeout}s\n{raw_out}"
    res: Dict[str, Any] = {
        "exit_code": code,
        "output": clip(str(out)),
        "elapsed_s": round(time.perf_counter() - t0, 2),
    }
    if use_persistent:
        res["persistent_shell"] = True
    if sandbox_note:
        res["sandbox_note"] = sandbox_note
    return res


def validate_ssrf_url(url: str) -> Optional[str]:
    """Return an error string if `url` targets loopback/private/metadata IPs, else None."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "file":
        return None
    if parsed.scheme not in ("http", "https"):
        return "Only http://, https://, or file:// URLs are permitted"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return "Missing hostname in URL"
    if host in ("localhost", "metadata.google.internal", "metadata"):
        return f"Host '{host}' blocked (SSRF protection)"

    def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return True
        if isinstance(ip_obj, ipaddress.IPv4Address):
            if ip_obj in ipaddress.IPv4Network("100.64.0.0/10"):
                return True
            if ip_obj in ipaddress.IPv4Network("169.254.0.0/16"):
                return True
        return False

    try:
        literal_ip = ipaddress.ip_address(host)
        if _is_blocked_ip(literal_ip):
            return f"IP '{host}' blocked (SSRF protection)"
        return None
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(
            host,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM,
        )
    except OSError:
        return None

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        addr_str = str(sockaddr[0]).split("%")[0]
        try:
            resolved_ip = ipaddress.ip_address(addr_str)
            if _is_blocked_ip(resolved_ip):
                return f"Resolved IP '{addr_str}' for '{host}' blocked (SSRF protection)"
        except ValueError:
            continue
    return None


def fetch_web_url(
    args: Dict[str, Any],
    *,
    ssrf_validator: Callable[[str], Optional[str]] = validate_ssrf_url,
) -> Dict[str, Any]:
    """Lightweight HTML/Text-to-Markdown fetcher (Crawl4AI/Agent-Reach style, R16 tainted)."""
    url = str(args.get("url", "")).strip()
    ssrf_err = ssrf_validator(url)
    if ssrf_err:
        return {"ok": False, "url": url, "error": ssrf_err}
    max_chars = min(int(args.get("max_chars", 6000)), 20_000)
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "OmniExecutor-WebFetch/16.0",
                "Accept-Encoding": "identity, gzip",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw_bytes = resp.read(256_000)
            enc = (resp.headers.get("Content-Encoding") or "").lower()
            if "gzip" in enc:
                try:
                    raw_bytes = gzip.decompress(raw_bytes)
                except OSError:
                    pass
            raw = raw_bytes.decode("utf-8", errors="replace")
        extracted: Optional[str] = None
        if not url.startswith("file://"):
            try:
                import trafilatura  # type: ignore[import-not-found]

                extracted = trafilatura.extract(raw, output_format="markdown")
            except Exception:
                extracted = None
        if extracted:
            cleaned = extracted.strip()
        else:
            cleaned = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", raw)
            cleaned = re.sub(
                r"(?is)<h([1-4])[^>]*>(.*?)</h\1>",
                lambda m: f"\n{'#' * int(m.group(1))} {re.sub(r'<[^>]+>', '', m.group(2)).strip()}\n",
                cleaned,
            )
            cleaned = re.sub(r"(?is)<[^>]+>", " ", cleaned)
            cleaned = _html.unescape(re.sub(r"[ \t]+", " ", re.sub(r"\n{3,}", "\n\n", cleaned))).strip()
        return {
            "ok": True,
            "url": url,
            "taint": "UNTRUSTED_EXTERNAL",
            "content": clip(cleaned, max_chars),
        }
    except Exception as exc:
        return {"ok": False, "url": url, "error": f"{type(exc).__name__}: {str(exc)[:300]}"}


def eval_code_sandbox(args: Dict[str, Any]) -> Dict[str, Any]:
    """Pure-Python restricted AST evaluator for deterministic math, JSON, and assertions (~1 ms)."""
    code = str(args.get("code", "")).strip()
    if not code:
        return {"ok": False, "error": "missing required 'code'"}
    if len(code) > 8000:
        return {"ok": False, "error": "code exceeds 8000 char sandbox limit"}

    allowed_builtins: Dict[str, Any] = {
        "abs": abs, "all": all, "any": any, "bool": bool, "dict": dict,
        "enumerate": enumerate, "float": float, "int": int, "len": len,
        "list": list, "max": max, "min": min, "pow": pow, "range": range,
        "round": round, "set": set, "sorted": sorted, "str": str,
        "sum": sum, "tuple": tuple, "zip": zip, "True": True, "False": False, "None": None,
    }
    allowed_modules: Dict[str, Any] = {"math": math, "json": json}

    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        return {"ok": False, "error": f"SyntaxError: {exc}"}

    forbidden_nodes = (
        ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.With, ast.AsyncWith,
        ast.Try, ast.Raise, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.While,
    )
    for node in ast.walk(tree):
        if isinstance(node, forbidden_nodes):
            return {"ok": False, "error": f"Forbidden AST construct: {type(node).__name__}"}
        if isinstance(node, ast.Name) and node.id.startswith("__"):
            return {"ok": False, "error": f"Forbidden dunder name: {node.id}"}
        if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            return {"ok": False, "error": f"Forbidden private attribute: {node.attr}"}
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in ("open", "eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr", "globals", "locals"):
                return {"ok": False, "error": f"Forbidden call: {node.func.id}"}

    def _safe_range(*r_args: int) -> range:
        r = range(*r_args)
        if len(r) > 5000:
            raise ValueError("range exceeds 5000 step sandbox limit")
        return r

    env_globals: Dict[str, Any] = {
        "__builtins__": {**allowed_builtins, "range": _safe_range},
        **allowed_modules,
    }
    env_locals: Dict[str, Any] = {}
    try:
        last_expr = None
        if tree.body and isinstance(tree.body[-1], ast.Expr):
            expr_stmt = tree.body.pop()
            if isinstance(expr_stmt, ast.Expr):
                last_expr = ast.Expression(body=expr_stmt.value)
        if tree.body:
            exec(compile(tree, "<code_sandbox>", "exec"), env_globals, env_locals)
        val = eval(compile(last_expr, "<code_sandbox>", "eval"), env_globals, env_locals) if last_expr is not None else env_locals.get("result")
        return {"ok": True, "result": val, "locals": {k: v for k, v in env_locals.items() if not k.startswith("_")}}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


__all__ = [
    "PersistentShellSession",
    "eval_code_sandbox",
    "fetch_web_url",
    "run_post_edit_diagnostics",
    "run_shell_command",
    "translate_windows_heredoc",
    "validate_ssrf_url",
]
