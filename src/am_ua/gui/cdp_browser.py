"""CDP Interactive DOM-Indexed Browser Organ — browser-use & Stagehand Architecture (F7).

Assimilates `browser-use/browser-use` + `browserbase/stagehand` under AetherMind Isolation & Triple-Proof Laws:
1. Isolated Browser Context Law:
   - Always launches a dedicated, isolated Chromium instance/context (`playwright.chromium.launch`)
     with its own user-data/temp directory under `F:\\AetherMind_Temp\\cdp_browser`, never polluting
     or closing the user's personal browser session.
2. Interactive DOM Tree Indexing (`DOM_INDEXER_JS`):
   - Injects a lightweight DOM/AXTree scanner into the live page that tags every visible interactive
     element (`button`, `a`, `input`, `select`, `textarea`, `[role=button]`, etc.) with
     `data-am-idx="1..N"` and extracts compact metadata (`idx`, `tag`, `type`, `text`, `label`, `bbox`).
3. Stagehand Primitives (`observe`, `act`, `extract`) + Self-Healing Selector Recovery:
   - `observe(url)`: Navigates/refreshes, indexes interactive elements, and saves BOTH the F12 DOM
     HTML dump (`dom_f12_<ts>.html`) and Visual PNG screenshot (`browser_view_<ts>.png`).
   - `act(action, idx, selector, text)`: Interacts by numeric `[idx]` or selector; if a selector breaks,
     self-heals by fuzzy-matching element text/labels from the live DOM index.
   - `extract(selector_or_mode)`: Extracts structured text, tables, links, or inputs from the live DOM.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import difflib
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from am_ua.gui.browser_enhancements import (
    BrowserTabDownloadCoordinator,
    capture_ax_summary,
    capture_page_info,
    wait_for_document_root,
)


PAYMENT_TRIGGER_RE = re.compile(
    r"\b(pay\s+now|place\s+order|complete\s+purchase|confirm\s+payment|submit\s+payment|"
    r"buy\s+now|checkout\s+now|pagar\s+agora|finalizar\s+compra|confirmar\s+pagamento|"
    r"pix\s+copia|credit\s*card|cvv|card\s*number)\b",
    re.IGNORECASE,
)


DOM_INDEXER_JS = """
() => {
    const INTERACTIVE_SELECTOR = [
        'a[href]', 'button', 'input:not([type="hidden"])', 'textarea', 'select',
        '[role="button"]', '[role="link"]', '[role="checkbox"]', '[role="menuitem"]',
        '[role="tab"]', '[onclick]'
    ].join(',');

    const nodes = Array.from(document.querySelectorAll(INTERACTIVE_SELECTOR));
    const results = [];
    let counter = 1;

    for (const el of nodes) {
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        if (rect.width < 4 || rect.height < 4) continue;
        if (style.visibility === 'hidden' || style.display === 'none' || parseFloat(style.opacity || '1') < 0.05) continue;

        const idx = counter++;
        el.setAttribute('data-am-idx', String(idx));

        const tag = el.tagName.toLowerCase();
        const type = (el.getAttribute('type') || '').toLowerCase();
        const role = el.getAttribute('role') || tag;
        const ariaLabel = el.getAttribute('aria-label') || '';
        const placeholder = el.getAttribute('placeholder') || '';
        const nameAttr = el.getAttribute('name') || el.id || '';
        const safeVal = (tag === 'input' && type === 'password') ? '' : (el.value || '');
        const rawText = (el.innerText || safeVal || ariaLabel || placeholder || nameAttr || '').trim().replace(/\\s+/g, ' ');

        results.push({
            idx: idx,
            tag: tag,
            type: type,
            role: role,
            name: nameAttr.slice(0, 80),
            text: rawText.slice(0, 140),
            placeholder: placeholder.slice(0, 80),
            href: (el.getAttribute('href') || '').slice(0, 160),
            bbox: [Math.round(rect.left), Math.round(rect.top), Math.round(rect.right), Math.round(rect.bottom)]
        });
        if (results.length >= 120) break;
    }
    return results;
}
"""


@dataclass
class IndexedDOMElement:
    """Single interactive element indexed in the live browser DOM."""

    idx: int
    tag: str
    type: str
    role: str
    name: str
    text: str
    placeholder: str
    href: str
    bbox: List[int]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class CDPIndexedBrowser:
    """Isolated Playwright/CDP Browser with `browser-use` DOM indexing and Stagehand `observe`/`act`/`extract`."""

    def __init__(
        self,
        artifact_dir: Optional[Path | str] = None,
        *,
        headless: bool = True,
        block_on_payment: bool = True,
        allowed_domains: Optional[Sequence[str]] = None,
        prohibited_domains: Optional[Sequence[str]] = None,
        block_ip_addresses: bool = False,
    ) -> None:
        from am_ua.contracts.contracts import resolve_omni_temp_dir

        self.artifact_dir = (
            Path(artifact_dir) if artifact_dir else resolve_omni_temp_dir("cdp_browser_artifacts")
        ).resolve()
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        self.headless = bool(headless)
        self.block_on_payment = bool(block_on_payment)
        self.allowed_domains = [str(d).strip().lower() for d in (allowed_domains or []) if str(d).strip()]
        self.prohibited_domains = [str(d).strip().lower() for d in (prohibited_domains or []) if str(d).strip()]
        self.block_ip_addresses = bool(block_ip_addresses)
        self._pw: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None
        self.last_elements: Dict[int, IndexedDOMElement] = {}
        self.last_observation: Optional[Dict[str, Any]] = None
        self.receipts: List[Dict[str, Any]] = []
        self._blind_secret_masks: List[str] = []
        from am_ua.execution.playbook_compiler import SelfHealingSelectorCache

        self.selector_cache = SelfHealingSelectorCache(self.artifact_dir / "healed_selectors.json")
        self._tab_dl = BrowserTabDownloadCoordinator(self.artifact_dir)

    def heal_selector_from_elements(
        self,
        scope: str,
        intent: str,
        *,
        primary_selector: str = "",
        elements: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Resolve or self-heal a CSS/ARIA selector against indexed or supplied DOM elements."""
        cand = elements
        if cand is None:
            cand = [
                {
                    "idx": el.idx,
                    "tag": el.tag,
                    "role": el.role,
                    "name": el.name,
                    "text": el.text,
                    "placeholder": el.placeholder,
                    "selector": f'[data-am-idx="{el.idx}"]',
                }
                for el in self.last_elements.values()
            ]
        return self.selector_cache.resolve_or_heal(
            scope,
            intent,
            candidate_elements=cand,
            primary_selector=primary_selector,
        )

    def _ensure_page(self) -> Any:
        if self._page is not None:
            return self._page
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        self._browser = self._pw.chromium.launch(
            headless=self.headless,
            args=["--disable-blink-features=AutomationControlled"],
        )
        self._context = self._browser.new_context(viewport={"width": 1280, "height": 800}, accept_downloads=True)
        self._page = self._context.new_page()
        try:
            self._page.on("download", lambda d: self._tab_dl.record_download(d))
        except Exception:
            pass
        return self._page

    @staticmethod
    def _domain_matches(host: str, pattern: str) -> bool:
        p = pattern.strip().lower()
        h = host.strip().lower()
        if p.startswith("*."):
            base = p[2:]
            return h == base or h.endswith("." + base)
        if p.count(".") == 1 and not h.startswith("www.") and p == h:
            return True
        if p.count(".") == 1 and h == f"www.{p}":
            return True
        return h == p

    def is_url_allowed(self, url: str) -> Tuple[bool, str]:
        """Check URL against block_ip_addresses, allowed_domains, and prohibited_domains (`browser-use` policy)."""
        raw = (url or "").strip()
        low = raw.lower()
        if low in ("about:blank",) or low.startswith(("data:", "blob:")):
            return True, ""
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        if scheme == "file":
            if self.allowed_domains:
                return False, "file:// URLs are blocked when allowed_domains is enforced"
            return True, ""
        if scheme not in ("http", "https"):
            return False, f"Blocked non-web URL scheme: {scheme!r}"

        host = (parsed.hostname or "").strip().lower()
        if not host:
            return False, "URL missing hostname"
        if self.block_ip_addresses:
            try:
                ipaddress.ip_address(host)
                return False, f"Direct IP navigation blocked by domain guard: {host}"
            except ValueError:
                pass
        if self.allowed_domains:
            if not any(self._domain_matches(host, pat) for pat in self.allowed_domains):
                return False, f"Host '{host}' is not in allowed_domains"
            return True, ""
        if self.prohibited_domains:
            for pat in self.prohibited_domains:
                if self._domain_matches(host, pat) or (pat.count(".") == 1 and host.endswith("." + pat)):
                    return False, f"Host '{host}' is blocked by prohibited_domains ('{pat}')"
        return True, ""

    def observe(self, url: Optional[str] = None, *, wait_ms: int = 200, force_reload: bool = False, include_ax: bool = False) -> Dict[str, Any]:
        """Navigate (if `url` given and not already at destination), index all interactive DOM elements `[1..N]`, and save F12 + Visual proof."""
        if url:
            allowed, reason = self.is_url_allowed(str(url).strip())
            if not allowed:
                return {"ok": False, "blocked_by_domain_guard": True, "url": str(url).strip(), "error": reason}
        page = self._ensure_page()
        if url:
            cur_url = getattr(page, "url", "") or ""
            target_url = str(url).strip()

            def _norm(u: str) -> str:
                s = u.lower().rstrip("/").replace("\\", "/")
                if s.startswith("file:///"):
                    s = "file://" + s[7:].lstrip("/")
                return s

            should_navigate = force_reload or not cur_url or (_norm(cur_url) != _norm(target_url))
            if should_navigate:
                page.goto(target_url, wait_until="domcontentloaded", timeout=30000)
                wait_for_document_root(lambda js: page.evaluate(js), timeout_s=4.0)
        if wait_ms > 0:
            page.wait_for_timeout(wait_ms)

        raw_items = page.evaluate(DOM_INDEXER_JS) or []
        indexed: List[IndexedDOMElement] = [
            IndexedDOMElement(
                idx=int(item["idx"]),
                tag=str(item.get("tag", "")),
                type=str(item.get("type", "")),
                role=str(item.get("role", "")),
                name=str(item.get("name", "")),
                text=str(item.get("text", "")),
                placeholder=str(item.get("placeholder", "")),
                href=str(item.get("href", "")),
                bbox=list(item.get("bbox", [0, 0, 0, 0])),
            )
            for item in raw_items
        ]
        self.last_elements = {el.idx: el for el in indexed}

        ts = int(time.time() * 1000)
        html_path = self.artifact_dir / f"dom_f12_{ts}.html"
        png_path = self.artifact_dir / f"browser_view_{ts}.png"

        html_content = page.content()
        for mask_s in self._blind_secret_masks:
            if mask_s and mask_s in html_content:
                html_content = html_content.replace(mask_s, "[REDACTED_SECRET]")
        html_path.write_text(html_content, encoding="utf-8", errors="replace")
        page.screenshot(path=str(png_path), full_page=False)

        for el in indexed:
            for mask_s in self._blind_secret_masks:
                if mask_s and mask_s in el.text:
                    el.text = el.text.replace(mask_s, "[REDACTED_SECRET]")

        obs = {
            "ok": True,
            "url": page.url,
            "title": page.title(),
            "element_count": len(indexed),
            "elements": [el.to_dict() for el in indexed],
            "f12_dom_path": str(html_path),
            "f12_dom_bytes": html_path.stat().st_size,
            "visual_screenshot_path": str(png_path),
            "visual_screenshot_bytes": png_path.stat().st_size,
        }
        if include_ax:
            obs["ax_summary"] = capture_ax_summary(page)
        self.last_observation = obs
        return obs

    def _self_heal_resolve_idx(self, query_or_selector: str) -> Optional[int]:
        """Find best matching `data-am-idx` when a CSS selector or text description is given."""
        raw = (query_or_selector or "").strip().lower()
        q = raw.lstrip("#.") if raw.startswith(("#", ".")) else raw
        if not q:
            return None
        best_score = 0.0
        best_idx: Optional[int] = None
        for idx, el in self.last_elements.items():
            hay = f"{el.text} {el.name} {el.placeholder} {el.href}".strip().lower()
            if not hay:
                continue
            if q == el.text.lower() or q == el.name.lower():
                return idx
            if q in hay:
                score = 0.9
            else:
                score = difflib.SequenceMatcher(None, q, hay).ratio()
            if score > best_score and score >= 0.6:
                best_score = score
                best_idx = idx
        return best_idx

    def detect_payment_boundary(
        self,
        *,
        action: str,
        idx: Optional[int] = None,
        target: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Detect checkout/payment buttons or labels before dispatching an irreversible click/submit."""
        act_name = (action or "").lower().strip()
        if act_name not in ("click", "press", "submit"):
            return None

        resolved_idx = int(idx) if idx is not None else None
        if resolved_idx is None and target:
            resolved_idx = self._self_heal_resolve_idx(target)

        candidates: List[str] = []
        elem_text = ""
        if resolved_idx is not None and resolved_idx in self.last_elements:
            el = self.last_elements[resolved_idx]
            elem_text = f"{el.text} {el.name} {el.placeholder} {el.href}".strip()
            candidates.append(elem_text)
        if target:
            candidates.append(str(target))

        for hay in candidates:
            m = PAYMENT_TRIGGER_RE.search(hay)
            if m:
                return {
                    "matched_phrase": m.group(0),
                    "idx": resolved_idx,
                    "element_text": elem_text or str(target or ""),
                    "target": target,
                }
        return None

    def act(
        self,
        action: str,
        *,
        idx: Optional[int] = None,
        target: Optional[str] = None,
        text: Optional[str] = None,
        url: Optional[str] = None,
        vault_alias: Optional[str] = None,
        vault: Any = None,
        mission_id: str = "",
        allow_payment_override: bool = False,
    ) -> Dict[str, Any]:
        """Stagehand/browser-use `act` primitive with self-healing selector recovery, blind secret fill, and Triple Proof."""
        t0 = time.perf_counter()
        act_name = action.lower().strip()

        if self.block_on_payment and not allow_payment_override:
            boundary = self.detect_payment_boundary(action=act_name, idx=idx, target=target)
            if boundary is not None:
                return {
                    "ok": False,
                    "blocked_by_payment_guard": True,
                    "requires_human_approval": True,
                    "action": act_name,
                    "matched_trigger": boundary,
                    "error": (
                        "Payment/checkout boundary reached: autonomous execution paused before financial "
                        "transaction. Request human approval."
                    ),
                }

        if act_name in ("observe", "refresh"):
            obs = self.observe(url=str(url) if url else None, force_reload=(act_name == "refresh"))
            return {"ok": bool(obs.get("ok", True)), "action": act_name, "observation": obs}

        if act_name in ("extract", "extract_text", "get_text"):
            return self.extract(selector=str(target or "body"))

        if act_name in ("goto", "navigate", "open", "visit") and (url or target):
            dest = str(url or target)
            allowed, reason = self.is_url_allowed(dest)
            if not allowed:
                return {"ok": False, "blocked_by_domain_guard": True, "action": act_name, "url": dest, "error": reason}
            obs = self.observe(url=dest)
            return {"ok": True, "action": act_name, "observation": obs}

        if act_name == "page_info":
            return {"ok": True, "action": act_name, **capture_page_info(self._ensure_page())}

        if act_name == "list_tabs":
            p = self._ensure_page()
            return {"ok": True, "tabs": self._tab_dl.list_tabs(self._context, p)}

        if act_name == "new_tab":
            dest = str(url or target or "about:blank")
            allowed, reason = self.is_url_allowed(dest)
            if not allowed:
                return {"ok": False, "blocked_by_domain_guard": True, "action": act_name, "url": dest, "error": reason}
            self._ensure_page()
            new_p = self._context.new_page()
            self._page = new_p
            return {"ok": True, "action": act_name, "observation": self.observe(url=dest if dest != "about:blank" else None)}

        if act_name == "switch_tab":
            self._ensure_page()
            pages = list(getattr(self._context, "pages", []) or [])
            t_idx = int(idx) if idx is not None else 0
            if not (0 <= t_idx < len(pages)):
                return {"ok": False, "error": f"Tab index {t_idx} out of range (0..{max(0, len(pages) - 1)})"}
            self._page = pages[t_idx]
            return {"ok": True, "action": act_name, "observation": self.observe(wait_ms=50)}

        if act_name == "list_downloads":
            return {"ok": True, "downloads": list(self._tab_dl.downloads)}

        page = self._ensure_page()

        if not self.last_elements or not self.last_observation:
            self.observe(wait_ms=50)

        def _file_sha256(p_str: Any) -> str:
            if not p_str:
                return ""
            try:
                p_obj = Path(str(p_str))
                if p_obj.is_file():
                    return hashlib.sha256(p_obj.read_bytes()).hexdigest()
            except OSError:
                pass
            return ""

        pre_obs = dict(self.last_observation or {})
        url_before = str(pre_obs.get("url") or getattr(page, "url", "") or "")
        before_visual_sha256 = _file_sha256(pre_obs.get("visual_screenshot_path"))
        before_dom_sha256 = _file_sha256(pre_obs.get("f12_dom_path"))

        resolved_idx = int(idx) if idx is not None else None
        self_healed = False
        locator_str = f'[data-am-idx="{resolved_idx}"]' if resolved_idx is not None else (target or "")
        secret_alias_used: Optional[str] = None
        secret_val: Optional[str] = None

        if act_name == "fill_secret":
            alias = str(vault_alias or text or "").strip()
            if not alias:
                return {"ok": False, "error": "fill_secret requires 'vault_alias'"}
            if vault is None:
                from am_ua.security.blind_vault import BlindSecretVault

                vault = BlindSecretVault()
            try:
                secret_val = vault.resolve_for_domain(alias, url_before, purpose="browser_fill", mission_id=mission_id)
                secret_alias_used = alias
                if secret_val and secret_val not in self._blind_secret_masks:
                    self._blind_secret_masks.append(secret_val)
            except Exception as exc:
                return {
                    "ok": False,
                    "blocked_by_vault_guard": True,
                    "action": "fill_secret",
                    "vault_alias": alias,
                    "error": str(exc),
                }

        try:
            if resolved_idx is None and target:
                # Check if target CSS selector exists directly; otherwise self-heal via DOM index
                if page.locator(target).count() == 0:
                    healed_idx = self._self_heal_resolve_idx(target)
                    if healed_idx is not None:
                        resolved_idx = healed_idx
                        locator_str = f'[data-am-idx="{resolved_idx}"]'
                        self_healed = True

            if act_name == "click":
                page.locator(locator_str).first.click(timeout=5000)
            elif act_name in ("fill", "type"):
                page.locator(locator_str).first.fill(str(text or ""), timeout=5000)
            elif act_name == "fill_secret":
                page.locator(locator_str).first.fill(str(secret_val or ""), timeout=5000)
                secret_val = None  # drop reference immediately
            elif act_name == "select":
                page.locator(locator_str).first.select_option(str(text or ""), timeout=5000)
            elif act_name == "press":
                if locator_str:
                    page.locator(locator_str).first.press(str(text or "Enter"), timeout=5000)
                else:
                    page.keyboard.press(str(text or "Enter"))
            elif act_name == "scroll":
                if locator_str:
                    page.locator(locator_str).first.scroll_into_view_if_needed(timeout=5000)
                else:
                    delta_y = -500 if str(text or target or "").strip().lower() == "up" else 500
                    page.mouse.wheel(0, delta_y)
            else:
                return {"ok": False, "error": f"Unsupported browser action: {action!r}"}
        except Exception as exc:
            # Final self-healing attempt if initial CSS selector failed on click/fill
            healed_idx = self._self_heal_resolve_idx(target or "")
            if healed_idx is not None and not self_healed:
                locator_str = f'[data-am-idx="{healed_idx}"]'
                self_healed = True
                if act_name == "click":
                    page.locator(locator_str).first.click(timeout=5000)
                elif act_name in ("fill", "type"):
                    page.locator(locator_str).first.fill(str(text or ""), timeout=5000)
                elif act_name == "fill_secret":
                    page.locator(locator_str).first.fill(str(secret_val or ""), timeout=5000)
                    secret_val = None
            elif act_name == "click" and target:
                try:
                    page.get_by_text(str(target), exact=False).first.click(timeout=3000)
                    self_healed = True
                    locator_str = f"text:{target}"
                except Exception:
                    return {"ok": False, "action": act_name, "locator": locator_str, "error": str(exc)}
            else:
                return {"ok": False, "action": act_name, "locator": locator_str, "error": str(exc)}
        finally:
            secret_val = None

        post_obs = self.observe(wait_ms=100)
        after_visual_sha256 = _file_sha256(post_obs.get("visual_screenshot_path"))
        after_dom_sha256 = _file_sha256(post_obs.get("f12_dom_path"))
        visual_state_changed = bool(before_visual_sha256 and after_visual_sha256 and before_visual_sha256 != after_visual_sha256)
        dom_state_changed = bool(before_dom_sha256 and after_dom_sha256 and before_dom_sha256 != after_dom_sha256)
        receipt = {
            "schema": "BROWSER_PAF_RECEIPT/v1",
            "timestamp": time.time(),
            "action": act_name,
            "locator_used": locator_str,
            "self_healed": self_healed,
            "secret_filled_alias": secret_alias_used,
            "secret_redacted": bool(secret_alias_used),
            "url_before": url_before,
            "url_after": post_obs["url"],
            "before_visual_sha256": before_visual_sha256,
            "after_visual_sha256": after_visual_sha256,
            "before_dom_sha256": before_dom_sha256,
            "after_dom_sha256": after_dom_sha256,
            "visual_state_changed": visual_state_changed,
            "dom_state_changed": dom_state_changed or (url_before != post_obs["url"]),
            "f12_dom_path": post_obs["f12_dom_path"],
            "visual_screenshot_path": post_obs["visual_screenshot_path"],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        receipt["receipt_digest"] = hashlib.sha256(
            json.dumps(receipt, sort_keys=True).encode("utf-8")
        ).hexdigest()
        self.receipts.append(receipt)
        return {"ok": True, "receipt": receipt, "observation": post_obs}

    def fill_secret(
        self,
        vault_alias: str,
        *,
        idx: Optional[int] = None,
        target: Optional[str] = None,
        vault: Any = None,
        mission_id: str = "",
    ) -> Dict[str, Any]:
        """Fill a domain-pinned encrypted secret into a form input without exposing plaintext to the LLM."""
        return self.act(
            "fill_secret",
            idx=idx,
            target=target,
            vault_alias=vault_alias,
            vault=vault,
            mission_id=mission_id,
        )

    def extract(self, selector: str = "body") -> Dict[str, Any]:
        """Stagehand `extract` primitive: extract text and structured attributes from the live DOM."""
        page = self._ensure_page()
        try:
            loc = page.locator(selector).first
            text = loc.inner_text(timeout=5000)
            html = loc.inner_html(timeout=5000)
            for mask_s in self._blind_secret_masks:
                if mask_s:
                    text = text.replace(mask_s, "[REDACTED_SECRET]")
            return {
                "ok": True,
                "url": page.url,
                "selector": selector,
                "text": text.strip(),
                "html_length": len(html),
            }
        except Exception as exc:
            return {"ok": False, "selector": selector, "error": str(exc)}

    def close(self) -> None:
        """Close ONLY the agent's isolated browser context and instance."""
        for obj in (self._page, self._context, self._browser):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass
        if self._pw is not None:
            try:
                self._pw.stop()
            except Exception:
                pass
        self._page = self._context = self._browser = self._pw = None
        self._blind_secret_masks.clear()

    def __enter__(self) -> "CDPIndexedBrowser":
        self._ensure_page()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
