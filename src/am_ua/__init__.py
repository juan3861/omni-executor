"""OmniExecutor Agent (package `am_ua`): autonomous coding, browser and desktop automation harness."""

from __future__ import annotations

import os
from typing import Any

# Enforce safe temporary directory on F:\ across all imports on Windows
# (protects C:\ with ~2 GB free and E:\rotor_tmp with ~80 MB free).
if os.name == "nt":
    _SAFE_TEMP = r"F:\AetherMind_Temp"
    if os.path.isdir("F:\\"):
        os.makedirs(_SAFE_TEMP, exist_ok=True)
        os.environ["TMP"] = _SAFE_TEMP
        os.environ["TEMP"] = _SAFE_TEMP
        os.environ["TMPDIR"] = _SAFE_TEMP

def _resolve_package_version() -> str:
    pyproject = os.path.join(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")), "pyproject.toml")
    if os.path.isfile(pyproject):
        try:
            import tomllib

            with open(pyproject, "rb") as fh:
                ver = tomllib.load(fh).get("project", {}).get("version")
            if isinstance(ver, str) and ver.strip():
                return ver.strip()
        except Exception:
            pass
    try:
        from importlib.metadata import version

        return version("omni-executor")
    except Exception:
        return "16.8.0"


__version__ = _resolve_package_version()
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def __getattr__(name: str) -> Any:
    """Lazy public entry point: `from am_ua import OmniExecutorAgent` (avoids importing the kernel eagerly)."""
    if name == "OmniExecutorAgent":
        from am_ua.agent_kernel import AetherMindUniversalAgent as _Kernel

        cls = type(
            "OmniExecutorAgent",
            (_Kernel,),
            {"__doc__": "OmniExecutor Agent: public facade over the agent kernel.", "__module__": __name__},
        )
        globals()["OmniExecutorAgent"] = cls
        return cls
    raise AttributeError(f"module 'am_ua' has no attribute {name!r}")
