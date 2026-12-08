"""SOTA Browser Reliability Gears (`am_ua.gui.browser_enhancements`).

Extracted & adapted from mature patterns in ``browser-use/browser-use``:
1. ``SmartNetworkIdleTracker``: ignores Web Worker scripts (``loaderId == ""``) and
   out-of-process iframe swaps (``Page.frameDetached(reason=="swap")``), preventing
   10s hangs on modern SPAs / embedded chat / ad frames.
2. ``wait_for_document_root`` & ``capture_page_info``: polls until ``document.documentElement``
   exists (eliminating post-navigation ``scrollWidth`` null race).
3. ``format_accessibility_snapshot`` & ``capture_ax_summary``: compact ARIA/AX tree
   representation (``[nodeId] role "name" = value (states)``) for Shadow/React DOMs.
4. ``BrowserTabDownloadCoordinator``: isolated multi-tab switching + SHA-256 download capture.

OMNI_TOPOLOGY_V2 compliant (``gui`` organ): imports stdlib + ``am_ua.contracts`` only.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple


_AX_CONTROLS = frozenset({
    "button", "link", "textbox", "searchbox", "combobox", "listbox", "option",
    "checkbox", "radio", "switch", "slider", "spinbutton", "tab", "menuitem",
    "menuitemcheckbox", "menuitemradio", "treeitem",
})
_AX_HEADINGS = frozenset({"heading", "StaticText", "InlineTextBox", "paragraph"})


class SmartNetworkIdleTracker:
    """Tracks CDP Network.* + Page.frame* events filtering workers & out-of-process iframes."""

    def __init__(self, *, session_id: Optional[str] = None, idle_ms: int = 500) -> None:
        self.session_id = session_id
        self.idle_ms = max(50, int(idle_ms))
        self.inflight: Dict[str, Optional[str]] = {}  # requestId -> frameId
        self.remote_frames: set[str] = set()
        self.last_activity: float = time.monotonic()

    def process_event(self, event: Mapping[str, Any], *, now: Optional[float] = None) -> None:
        """Consume a single CDP event envelope ``{"method": ..., "params": ..., ["session_id": ...]}``."""
        if self.session_id is not None and event.get("session_id") != self.session_id:
            return
        t = time.monotonic() if now is None else float(now)
        method = str(event.get("method", ""))
        params = event.get("params") or {}
        if method == "Network.requestWillBeSent":
            loader_id = params.get("loaderId")
            frame_id = params.get("frameId")
            # Worker scripts send loaderId == ""; swapped out-of-process frames finish on another target.
            if loader_id != "" and frame_id not in self.remote_frames:
                req_id = params.get("requestId")
                if req_id:
                    self.inflight[str(req_id)] = str(frame_id) if frame_id is not None else None
            self.last_activity = t
        elif method in ("Network.loadingFinished", "Network.loadingFailed"):
            req_id = params.get("requestId")
            if req_id is not None:
                self.inflight.pop(str(req_id), None)
            self.last_activity = t
        elif method.startswith("Network."):
            self.last_activity = t
        elif method == "Page.frameDetached" and params.get("reason") == "swap":
            fid = params.get("frameId")
            if fid is not None:
                fid_s = str(fid)
                self.remote_frames.add(fid_s)
                self.inflight = {r: f for r, f in self.inflight.items() if f != fid_s}
        elif method == "Page.frameAttached":
            fid = params.get("frameId")
            if fid is not None:
                self.remote_frames.discard(str(fid))

    def is_idle(self, *, now: Optional[float] = None) -> bool:
        t = time.monotonic() if now is None else float(now)
        return len(self.inflight) == 0 and ((t - self.last_activity) * 1000.0 >= self.idle_ms)

    def wait_with_poller(
        self,
        drain_events_fn: Callable[[], Iterable[Mapping[str, Any]]],
        *,
        timeout_s: float = 10.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> bool:
        """Block until network idle window succeeds or ``timeout_s`` expires."""
        deadline = monotonic_fn() + max(0.05, float(timeout_s))
        self.last_activity = monotonic_fn()
        while monotonic_fn() < deadline:
            now_t = monotonic_fn()
            for ev in drain_events_fn():
                self.process_event(ev, now=now_t)
            if self.is_idle(now=monotonic_fn()):
                return True
            sleep_fn(0.05)
        return False


def wait_for_document_root(
    eval_fn: Callable[[str], Any],
    *,
    timeout_s: float = 5.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> bool:
    """Poll until ``document.documentElement`` exists (prevents scrollWidth-on-null races)."""
    deadline = monotonic_fn() + max(0.1, float(timeout_s))
    while monotonic_fn() < deadline:
        try:
            ready = bool(eval_fn("() => Boolean(document && document.documentElement)"))
            if ready:
                return True
        except Exception:
            pass
        sleep_fn(0.05)
    return False


def capture_page_info(page: Any, *, root_timeout_s: float = 5.0) -> Dict[str, Any]:
    """Capture viewport + scroll geometry safely after ensuring document root exists."""
    wait_for_document_root(lambda js: page.evaluate(js), timeout_s=root_timeout_s)
    info = page.evaluate(
        """() => {
            const de = document.documentElement;
            return {
                url: window.location.href,
                title: document.title || '',
                innerWidth: window.innerWidth || 0,
                innerHeight: window.innerHeight || 0,
                scrollX: window.scrollX || 0,
                scrollY: window.scrollY || 0,
                scrollWidth: de ? de.scrollWidth : 0,
                scrollHeight: de ? de.scrollHeight : 0,
            };
        }"""
    )
    return dict(info or {"url": getattr(page, "url", "")})


def format_accessibility_snapshot(ax_nodes: Iterable[Mapping[str, Any]], *, max_lines: int = 120) -> List[str]:
    """Render raw CDP ``Accessibility.getFullAXTree`` nodes into compact agent-readable lines."""
    lines: List[str] = []
    for node in ax_nodes:
        if node.get("ignored"):
            continue
        role_val = node.get("role", {})
        role = str(role_val.get("value") if isinstance(role_val, dict) else role_val or "").strip()
        if not role or role in ("none", "generic", "RootWebArea"):
            continue
        name_val = node.get("name", {})
        name = re.sub(r"\s+", " ", str(name_val.get("value") if isinstance(name_val, dict) else name_val or "")).strip()
        val_obj = node.get("value")
        raw_val = val_obj.get("value") if isinstance(val_obj, dict) else val_obj
        cur_val = "" if raw_val is None else str(raw_val).strip()

        if role not in _AX_CONTROLS and not name:
            continue
        if role not in _AX_CONTROLS and role not in _AX_HEADINGS and len(name) < 2:
            continue

        nid = node.get("backendDOMNodeId") or node.get("nodeId") or "?"
        states: List[str] = []
        for prop in node.get("properties") or ():
            pname = str(prop.get("name", ""))
            pval = (prop.get("value") or {}).get("value") if isinstance(prop.get("value"), dict) else prop.get("value")
            if pname in ("disabled", "checked", "expanded", "selected", "required", "focused") and pval is True:
                states.append(pname)
        label = f'"{name[:100]}"' if name else '""'
        val_part = f" = {cur_val[:60]!r}" if cur_val else ""
        st_part = f" ({', '.join(states)})" if states else ""
        lines.append(f"[{nid}] {role} {label}{val_part}{st_part}")
        if len(lines) >= max_lines:
            break
    return lines


def capture_ax_summary(page: Any, *, max_lines: int = 120) -> Dict[str, Any]:
    """Capture CDP Accessibility tree via Playwright ``new_cdp_session`` cleanly."""
    try:
        ctx = page.context
        cdp = ctx.new_cdp_session(page)
        try:
            res = cdp.send("Accessibility.getFullAXTree")
            nodes = list((res or {}).get("nodes") or [])
            formatted = format_accessibility_snapshot(nodes, max_lines=max_lines)
            return {"ok": True, "node_count": len(nodes), "lines": formatted}
        finally:
            try:
                cdp.detach()
            except Exception:
                pass
    except Exception as exc:
        return {"ok": False, "error": str(exc), "lines": []}


class BrowserTabDownloadCoordinator:
    """Multi-tab state & download SHA-256 ledger bounded inside ``artifact_dir``."""

    def __init__(self, artifact_dir: Path | str) -> None:
        self.downloads_dir = Path(artifact_dir).resolve() / "downloads"
        self.downloads_dir.mkdir(parents=True, exist_ok=True)
        self.downloads: List[Dict[str, Any]] = []

    @staticmethod
    def list_tabs(context: Any, active_page: Any) -> List[Dict[str, Any]]:
        pages = list(getattr(context, "pages", []) or [])
        tabs: List[Dict[str, Any]] = []
        for idx, p in enumerate(pages):
            try:
                title = p.title()
            except Exception:
                title = ""
            tabs.append({
                "idx": idx,
                "url": str(getattr(p, "url", "") or ""),
                "title": str(title),
                "active": p is active_page,
            })
        return tabs

    def record_download(self, download_obj: Any) -> Dict[str, Any]:
        """Save a Playwright Download inside ``downloads_dir`` and compute SHA-256."""
        suggested = re.sub(r"[^A-Za-z0-9._-]+", "_", str(getattr(download_obj, "suggested_filename", "download.bin")))
        dest = (self.downloads_dir / f"{int(time.time() * 1000)}_{suggested}").resolve()
        if self.downloads_dir not in dest.parents:
            raise PermissionError("Download destination escapes artifact sandbox")
        download_obj.save_as(str(dest))
        sha = hashlib.sha256(dest.read_bytes()).hexdigest() if dest.is_file() else ""
        rec = {"filename": dest.name, "path": str(dest), "bytes": dest.stat().st_size, "sha256": sha}
        self.downloads.append(rec)
        return rec


__all__ = [
    "BrowserTabDownloadCoordinator",
    "SmartNetworkIdleTracker",
    "capture_ax_summary",
    "capture_page_info",
    "format_accessibility_snapshot",
    "wait_for_document_root",
]
