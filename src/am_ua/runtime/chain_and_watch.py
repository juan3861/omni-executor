"""Adaptive Watch, Concurrent Endpoint Prober, Typed Chain DSL & Plan Cards (`am_ua.runtime.chain_and_watch`).

Second wave of architectural gears extracted from ``tripo-cli``:
1. ``AdaptiveTaskPoller``: ETA-guided polling + capped exponential backoff + MCP deadline race.
2. ``EndpointRegionProber``: concurrent multi-endpoint probing separating ``rejected`` (401/403)
   from ``unreachable`` (network/DNS/firewall), plus HTTP(S)_PROXY / NO_PROXY helpers.
3. ``ChainStepRegistry`` & ``parse_chain_expression``: compact ``--then`` style DSL with
   pre-execution typed artifact compatibility validation & experimental opt-in gates.
4. ``UnifiedPlanCard``: single transparent plan card shared by deterministic & LLM modes.
5. ``generate_shell_completion`` (bash/zsh/fish/pwsh) & ``print_terminal_inline_image`` (OSC 1337).

OMNI_TOPOLOGY_V2 compliant: imports stdlib + ``am_ua.contracts`` + intra-``runtime`` only.
"""

from __future__ import annotations

import base64
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

from am_ua.contracts.contracts import EpistemicTag
from am_ua.runtime.agentic_cli_io import CLIExitCode


# ---------------------------------------------------------------------------
# 1. Adaptive ETA-Guided Polling + Deadline-Bounded MCP Race
# ---------------------------------------------------------------------------

TERMINAL_TASK_STATES = frozenset({"success", "failed", "cancelled", "banned", "expired", "verified", "halted"})


@dataclass
class PollResult:
    """Result from adaptive task polling."""

    status: str
    task: Optional[Dict[str, Any]]
    timed_out: bool = False
    polls: int = 0
    elapsed_s: float = 0.0
    epistemic_tag: str = EpistemicTag.PROVADO.value


class AdaptiveTaskPoller:
    """ETA-guided + exponential backoff poller modeled after ``tripo-cli/core/watch.js``."""

    def __init__(
        self,
        *,
        min_interval_s: float = 2.0,
        max_backoff_s: float = 30.0,
        backoff_factor: float = 1.5,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.min_interval_s = max(0.0, float(min_interval_s))
        self.max_backoff_s = max(self.min_interval_s, float(max_backoff_s))
        self.backoff_factor = max(1.0, float(backoff_factor))
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn

    def next_delay(self, task: Mapping[str, Any], current_backoff_s: float) -> Tuple[float, float]:
        """Compute next wait interval & updated backoff from optional server ETA."""
        eta = task.get("running_left_time")
        if eta is None and isinstance(task.get("output"), Mapping):
            eta = task["output"].get("running_left_time")
        if isinstance(eta, (int, float)) and eta > 0:
            delay = max(self.min_interval_s, float(eta) * 0.5)
            return delay, self.min_interval_s
        next_backoff = min(current_backoff_s * self.backoff_factor, self.max_backoff_s)
        return current_backoff_s, next_backoff

    def poll_up_to(
        self,
        fetch_fn: Callable[[], Dict[str, Any]],
        *,
        timeout_s: float = 55.0,
        on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> PollResult:
        """Poll until terminal status OR ``timeout_s`` elapses, returning latest known state."""
        start = self._monotonic()
        deadline = start + max(0.0, float(timeout_s))
        backoff = max(self.min_interval_s, 0.001 if self.min_interval_s == 0 else self.min_interval_s)
        latest: Optional[Dict[str, Any]] = None
        polls = 0

        while True:
            remaining = deadline - self._monotonic()
            if polls > 0 and remaining <= 0:
                status = str(latest.get("status", "unknown")) if latest else "timeout"
                return PollResult(
                    status=status,
                    task=latest,
                    timed_out=True,
                    polls=polls,
                    elapsed_s=round(self._monotonic() - start, 4),
                    epistemic_tag=EpistemicTag.NAO_VERIFICADO.value if latest is None else EpistemicTag.PROVADO.value,
                )

            task = dict(fetch_fn())
            polls += 1
            latest = task
            if on_progress is not None:
                on_progress(task)

            status = str(task.get("status", "")).lower()
            if status in TERMINAL_TASK_STATES:
                return PollResult(
                    status=status,
                    task=task,
                    timed_out=False,
                    polls=polls,
                    elapsed_s=round(self._monotonic() - start, 4),
                )

            now = self._monotonic()
            rem_after = deadline - now
            if rem_after <= 0:
                return PollResult(
                    status=status or "running",
                    task=latest,
                    timed_out=True,
                    polls=polls,
                    elapsed_s=round(now - start, 4),
                )

            delay, backoff = self.next_delay(task, backoff)
            wait_s = min(delay, rem_after)
            if wait_s > 0:
                self._sleep(wait_s)


# ---------------------------------------------------------------------------
# 2. Concurrent Endpoint/Region Prober + Env Proxy Awareness
# ---------------------------------------------------------------------------

def resolve_proxy_env(url: str = "", env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Resolve active HTTP(S)_PROXY while honoring NO_PROXY exclusions."""
    src = env if env is not None else os.environ
    https_proxy = str(src.get("HTTPS_PROXY") or src.get("https_proxy") or "").strip()
    http_proxy = str(src.get("HTTP_PROXY") or src.get("http_proxy") or "").strip()
    no_proxy_raw = str(src.get("NO_PROXY") or src.get("no_proxy") or "").strip()
    bypass_hosts = [h.strip().lower() for h in no_proxy_raw.split(",") if h.strip()]

    host = (urlparse(url).hostname or "").lower() if url else ""
    bypassed = False
    if host and bypass_hosts:
        for pat in bypass_hosts:
            if pat == "*" or host == pat or (pat.startswith(".") and host.endswith(pat)) or host.endswith("." + pat.lstrip(".")):
                bypassed = True
                break

    scheme = (urlparse(url).scheme or "https").lower() if url else "https"
    selected = "" if bypassed else (https_proxy if scheme == "https" else http_proxy) or https_proxy or http_proxy
    return {
        "configured": bool(https_proxy or http_proxy),
        "selected_proxy": selected or None,
        "bypassed_by_no_proxy": bypassed,
        "no_proxy_rules": bypass_hosts,
    }


def probe_endpoints_concurrently(
    endpoints: Mapping[str, str],
    probe_fn: Callable[[str, str], Dict[str, Any]],
) -> Dict[str, Any]:
    """Probe regional/provider endpoints concurrently without delaying on blocked hosts.

    ``probe_fn(region, base_url)`` returns ``{"ok": True, ...}`` on acceptance, or
    ``{"ok": False, "exit_code": CLIExitCode.AUTH | CLIExitCode.NETWORK, "error": "..."}``.
    First healthy endpoint wins immediately; if all fail, separates ``rejected`` (explicit
    server 401/403 auth failure) from ``unreachable`` (DNS/firewall/timeout).
    """
    if not endpoints:
        return {"ok": False, "failures": {}, "error": "No endpoints provided"}

    failures: Dict[str, str] = {}
    details: Dict[str, Dict[str, Any]] = {}
    pool = ThreadPoolExecutor(max_workers=len(endpoints))
    try:
        future_map = {pool.submit(probe_fn, name, url): name for name, url in endpoints.items()}
        pending = set(future_map.keys())
        while pending:
            done, pending = wait(pending, return_when=FIRST_COMPLETED)
            for fut in done:
                region = future_map[fut]
                try:
                    res = dict(fut.result())
                except Exception as exc:
                    res = {"ok": False, "exit_code": int(CLIExitCode.NETWORK), "error": str(exc)}
                details[region] = res
                if res.get("ok") is True:
                    # Cancel pending futures best-effort without blocking return
                    for rem in pending:
                        rem.cancel()
                    return {
                        "ok": True,
                        "selected_region": region,
                        "selected_url": endpoints[region],
                        "probe_result": res,
                        "prior_failures": failures,
                    }
                ec = int(res.get("exit_code") or CLIExitCode.NETWORK)
                failures[region] = "rejected" if ec == int(CLIExitCode.AUTH) else "unreachable"
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    return {"ok": False, "failures": failures, "details": details}


# ---------------------------------------------------------------------------
# 3. Typed Artifact Chain DSL (`--then "step1,step2:arg,k=v"`)
# ---------------------------------------------------------------------------

class ChainValidationError(ValueError):
    """Raised locally when a step expression violates type contracts or feature gates."""


@dataclass(frozen=True)
class ChainStepDef:
    """Typed capability step for compact ``--then`` chain composition."""

    name: str
    produces: str
    accepts: Tuple[str, ...] | str  # "*" / "any-artifact" or tuple of artifact types
    primary_arg: str = "target"
    passthrough: bool = False
    experimental_env: str = ""
    aliases: Tuple[str, ...] = ()
    describe: str = ""


class ChainStepRegistry:
    """Pre-execution typed chain parser & compatibility validator."""

    def __init__(self, steps: Optional[Sequence[ChainStepDef]] = None, *, env: Optional[Mapping[str, str]] = None) -> None:
        self._env = env
        self._defs: Dict[str, ChainStepDef] = {}
        self._aliases: Dict[str, ChainStepDef] = {}
        for st in steps or DEFAULT_OMNI_CHAIN_STEPS:
            self.register(st)

    def register(self, step_def: ChainStepDef) -> None:
        self._defs[step_def.name] = step_def
        self._aliases[step_def.name] = step_def
        for al in step_def.aliases:
            self._aliases[al] = step_def

    def _is_enabled(self, step_def: ChainStepDef) -> bool:
        if not step_def.experimental_env:
            return True
        src = self._env if self._env is not None else os.environ
        return str(src.get(step_def.experimental_env, "")).strip() == "1"

    def get(self, name: str) -> Optional[ChainStepDef]:
        step_def = self._aliases.get((name or "").strip().lower())
        if step_def is None or not self._is_enabled(step_def):
            return None
        return step_def

    def available_steps(self) -> List[ChainStepDef]:
        return [s for s in self._defs.values() if self._is_enabled(s)]

    @staticmethod
    def _coerce_scalar(raw: str) -> Any:
        low = raw.lower()
        if low == "true":
            return True
        if low == "false":
            return False
        if raw.isdigit() or (raw.startswith("-") and raw[1:].isdigit()):
            return int(raw)
        try:
            if "." in raw:
                return float(raw)
        except ValueError:
            pass
        return raw

    def parse_expression(self, expr: str) -> List[Dict[str, Any]]:
        """Parse compact ``step1,step2:bare_val,key=val`` chain syntax."""
        raw_parts = [p.strip() for p in (expr or "").split(",") if p.strip()]
        if not raw_parts:
            raise ChainValidationError("Empty chain expression")

        parsed: List[Dict[str, Any]] = []
        for part in raw_parts:
            head, sep, rest = part.partition(":")
            candidate_name = head.strip().lower()
            step_def = self.get(candidate_name)
            if step_def is None:
                if "=" in part and parsed:
                    k, v = part.split("=", 1)
                    parsed[-1]["args"][k.strip()] = self._coerce_scalar(v.strip())
                    continue
                valid_names = ", ".join(s.name for s in self.available_steps())
                raise ChainValidationError(f"Unknown or disabled chain step {candidate_name!r} (valid: {valid_names})")

            args: Dict[str, Any] = {}
            if sep and rest.strip():
                arg_str = rest.strip()
                if "=" in arg_str:
                    k, v = arg_str.split("=", 1)
                    args[k.strip()] = self._coerce_scalar(v.strip())
                else:
                    args[step_def.primary_arg] = self._coerce_scalar(arg_str)
            parsed.append({"step": step_def.name, "args": args, "def": step_def})
        return parsed

    def validate_chain(self, parsed_steps: Sequence[Mapping[str, Any]], *, initial_artifact: str = "code_workspace") -> Dict[str, Any]:
        """Reject incompatible artifact-type transitions locally before Step 1 runs."""
        cur_type = initial_artifact
        summary: List[Dict[str, Any]] = []
        for idx, item in enumerate(parsed_steps, start=1):
            step_def = item.get("def") or self.get(str(item.get("step", "")))
            if step_def is None:
                raise ChainValidationError(f"Step #{idx} ({item.get('step')}) is not registered/enabled")
            accepts = step_def.accepts
            compatible = (
                accepts == "*"
                or accepts == "any-artifact"
                or (isinstance(accepts, tuple) and cur_type in accepts)
            )
            if not compatible:
                raise ChainValidationError(
                    f"Type mismatch at step #{idx} '{step_def.name}': requires {accepts}, got '{cur_type}' from upstream"
                )
            next_type = cur_type if step_def.passthrough else step_def.produces
            summary.append(
                {
                    "index": idx,
                    "step": step_def.name,
                    "passthrough": step_def.passthrough,
                    "input_type": cur_type,
                    "output_type": next_type,
                    "args": dict(item.get("args") or {}),
                }
            )
            cur_type = next_type
        return {"valid": True, "final_artifact": cur_type, "steps": summary}


DEFAULT_OMNI_CHAIN_STEPS: Tuple[ChainStepDef, ...] = (
    ChainStepDef("preflight", produces="repo_inventory", accepts="*", primary_arg="max_chars", passthrough=True, describe="Collect repository inventory/preflight"),
    ChainStepDef("lint", produces="lint_report", accepts=("code_workspace", "patch_diff", "repo_inventory"), primary_arg="target", passthrough=True, aliases=("ruff",), describe="Static lint & syntax gate"),
    ChainStepDef("typecheck", produces="type_diagnostics", accepts=("code_workspace", "patch_diff", "repo_inventory"), primary_arg="target", passthrough=True, aliases=("lsp", "pyright"), describe="Semantic typecheck gate"),
    ChainStepDef("patch", produces="patch_diff", accepts=("code_workspace", "repo_inventory"), primary_arg="file", describe="Apply deterministic AST/fuzzy patch"),
    ChainStepDef("test", produces="verification_receipt", accepts=("code_workspace", "patch_diff"), primary_arg="verify_cmd", aliases=("verify", "pytest"), describe="Run acceptance verification command"),
    ChainStepDef("package", produces="bundle_archive", accepts=("code_workspace", "patch_diff", "verification_receipt"), primary_arg="format", aliases=("convert", "export"), describe="Export build/handoff artifact"),
    ChainStepDef("canary", produces="canary_probe", accepts="*", primary_arg="url", passthrough=True, experimental_env="OMNI_EXPERIMENTAL_CANARY", describe="Experimental canary health gate"),
)


# ---------------------------------------------------------------------------
# 4. Unified Transparent Plan Card
# ---------------------------------------------------------------------------

def build_unified_plan_card(
    *,
    input_summary: str,
    steps: Sequence[Mapping[str, Any]],
    resolved_task_id: Optional[str] = None,
    resolved_source_type: Optional[str] = None,
    deliverables: Optional[Sequence[str]] = None,
    estimated_tokens_saved: int = 0,
    estimated_cost_usd: Optional[float] = None,
    warnings: Optional[Sequence[str]] = None,
    notes: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Build a single shared pre-execution plan card for both wizard & LLM flows."""
    display_input = input_summary
    if resolved_task_id and resolved_task_id != input_summary:
        display_input += f" -> {resolved_task_id}" + (f" ({resolved_source_type})" if resolved_source_type else "")

    card_steps: List[Dict[str, Any]] = []
    rendered_lines: List[str] = [f"Input: {display_input}"]
    for idx, st in enumerate(steps, start=1):
        name = str(st.get("step_id") or st.get("step") or st.get("name") or f"step_{idx}")
        tool = str(st.get("tool") or st.get("endpoint") or "")
        is_gate = bool(st.get("is_gate") or st.get("passthrough"))
        gate_note = " [GATE: downstream choice resolved after check]" if is_gate and st.get("deferred_dynamic") else (" [GATE]" if is_gate else "")
        card_steps.append(
            {
                "index": idx,
                "name": name,
                "tool": tool,
                "is_gate": is_gate,
                "args": dict(st.get("args") or {}),
                "describe": str(st.get("describe") or ""),
            }
        )
        rendered_lines.append(f"  {idx}. {name}{gate_note} ({tool})" if tool else f"  {idx}. {name}{gate_note}")

    out_deliverables = list(dict.fromkeys(str(d) for d in (deliverables or []) if str(d)))
    if out_deliverables:
        rendered_lines.append(f"Deliverables: {', '.join(out_deliverables)}")
    if estimated_cost_usd is not None:
        rendered_lines.append(f"Estimated Cost: ${float(estimated_cost_usd):.4f}")
    elif estimated_tokens_saved > 0:
        rendered_lines.append(f"Estimated Tokens Saved: ~{int(estimated_tokens_saved)}")

    return {
        "input_summary": display_input,
        "steps": card_steps,
        "deliverables": out_deliverables,
        "estimated_tokens_saved": int(estimated_tokens_saved),
        "estimated_cost_usd": estimated_cost_usd,
        "warnings": list(warnings or []),
        "notes": list(notes or []),
        "rendered_text": "\n".join(rendered_lines),
    }


# ---------------------------------------------------------------------------
# 5. Terminal Inline Image (OSC 1337) & Shell Completion Generator
# ---------------------------------------------------------------------------

def supports_inline_images(*, stdout: Any = None, env: Optional[Mapping[str, str]] = None) -> bool:
    """Detect terminals honoring OSC 1337 inline images (iTerm2 / WezTerm / Kitty)."""
    import sys

    out = stdout if stdout is not None else sys.stdout
    try:
        if not bool(out.isatty()):
            return False
    except Exception:
        return False
    src = env if env is not None else os.environ
    term_program = str(src.get("TERM_PROGRAM", ""))
    term = str(src.get("TERM", ""))
    return term_program in ("iTerm.app", "WezTerm") or "kitty" in term.lower()


def print_terminal_inline_image(
    file_path: str | Path,
    *,
    stream: Any = None,
    env: Optional[Mapping[str, str]] = None,
    force: bool = False,
) -> bool:
    """Emit an OSC 1337 inline image escape sequence to stderr on capable TTYs."""
    import sys

    out = stream if stream is not None else sys.stderr
    if not force and not supports_inline_images(stdout=sys.stdout, env=env):
        return False
    p = Path(file_path)
    if not p.is_file():
        return False
    data = p.read_bytes()
    b64_data = base64.b64encode(data).decode("ascii")
    b64_name = base64.b64encode(p.name.encode("utf-8")).decode("ascii")
    out.write(f"\x1b]1337;File=name={b64_name};size={len(data)};inline=1;width=40%:{b64_data}\x07\n")
    out.flush()
    return True


def generate_shell_completion(
    shell: str,
    commands: Sequence[str],
    subactions: Optional[Mapping[str, Sequence[str]]] = None,
    *,
    prog: str = "omni-executor",
) -> str:
    """Generate static shell completions for bash, zsh, fish, or pwsh."""
    sh = (shell or "").strip().lower()
    cmd_list = list(dict.fromkeys(str(c) for c in commands))
    sub_map = {k: list(v) for k, v in (subactions or {}).items() if v}

    if sh == "bash":
        cases = "\n".join(
            f'    {cmd}) COMPREPLY=($(compgen -W "{" ".join(subs)}" -- "$cur"));;'
            for cmd, subs in sub_map.items()
        )
        return (
            f"# {prog} bash completion\n"
            f"_omni_completions() {{\n"
            f'  local cur prev\n  cur="${{COMP_WORDS[COMP_CWORD]}}"\n  prev="${{COMP_WORDS[1]}}"\n'
            f'  if [ "$COMP_CWORD" -eq 1 ]; then\n'
            f'    COMPREPLY=($(compgen -W "{" ".join(cmd_list)}" -- "$cur"))\n    return\n  fi\n'
            f'  case "$prev" in\n{cases}\n  esac\n}}\n'
            f"complete -F _omni_completions {prog}\ncomplete -F _omni_completions omni\n"
        )
    if sh == "zsh":
        cases = "\n".join(f"      {cmd}) compadd {' '.join(subs)};;" for cmd, subs in sub_map.items())
        return (
            f"#compdef {prog} omni\n"
            f"_omni() {{\n  local -a cmds\n  cmds=({' '.join(cmd_list)})\n"
            f"  if (( CURRENT == 2 )); then\n    compadd -a cmds\n  else\n    case $words[2] in\n{cases}\n    esac\n  fi\n}}\n"
            f"compdef _omni {prog} omni\n"
        )
    if sh == "fish":
        lines = [
            f"complete -c {prog} -f -n '__fish_use_subcommand' -a '{' '.join(cmd_list)}'",
            f"complete -c omni -f -n '__fish_use_subcommand' -a '{' '.join(cmd_list)}'",
        ]
        for cmd, subs in sub_map.items():
            lines.append(f"complete -c {prog} -f -n '__fish_seen_subcommand_from {cmd}' -a '{' '.join(subs)}'")
            lines.append(f"complete -c omni -f -n '__fish_seen_subcommand_from {cmd}' -a '{' '.join(subs)}'")
        return "\n".join(lines) + "\n"
    if sh == "pwsh":
        words_ps = ", ".join(f"'{c}'" for c in cmd_list)
        return (
            f"# {prog} PowerShell completion\n"
            f"Register-ArgumentCompleter -Native -CommandName @('{prog}', 'omni') -ScriptBlock {{\n"
            f"    param($wordToComplete, $commandAst, $cursorPosition)\n"
            f"    $cmds = @({words_ps})\n"
            f"    $cmds | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n"
            f"        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n"
            f"    }}\n}}\n"
        )
    raise ValueError(f"Unsupported shell {shell!r}; choose from: bash, zsh, fish, pwsh")


__all__ = [
    "AdaptiveTaskPoller",
    "ChainStepDef",
    "ChainStepRegistry",
    "ChainValidationError",
    "DEFAULT_OMNI_CHAIN_STEPS",
    "PollResult",
    "TERMINAL_TASK_STATES",
    "build_unified_plan_card",
    "generate_shell_completion",
    "print_terminal_inline_image",
    "probe_endpoints_concurrently",
    "resolve_proxy_env",
    "supports_inline_images",
]
