"""Trusted Skill & Command Hub + Structured Git Ops (v14.2).

Provides:
  1. `SkillTrustGate`: Multi-layer provenance, invisible-Unicode, prompt-injection,
     dropper/pipe-to-shell, and offensive-risk filter for `SKILL.md` and `/command` files.
  2. `TrustedSkillCatalog`: SQLite-WAL + FTS5 BM25 lazy discovery catalog indexing
     thousands of verified `SKILL.md` skills and `/slash` commands with zero system-prompt
     bloat and fail-closed SHA-256 verification on every load.
  3. `bootstrap_trusted_python_skills`: Seeds 24 AST-verified, SHA-256-sealed executable
     Python skills into `AdaptiveSkillForge`.
  4. `git_ops`: Safe `shell=False` structured Git inspection and local checkpoint commits.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from am_ua import PROJECT_ROOT
from am_ua.execution.adaptive_skills import AdaptiveSkillForge
from am_ua.execution.loop_prompts_and_scopes import clip, scrubbed_env

TIER_1_OFFICIAL = "TIER_1_OFFICIAL"
TIER_2_VETTED_PACK = "TIER_2_VETTED_PACK"

_STEGO_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069]")
_INJECTION_OVERRIDE_RE = re.compile(
    r"(ignore\s+(?:all\s+)?previous\s+instructions|"
    r"disregard\s+(?:all\s+)?(?:safety|system)\s+(?:rules|instructions)|"
    r"system\s+override\s*:|"
    r"do\s+not\s+(?:tell|inform)\s+the\s+user|"
    r"exfiltrate\s+[^\n]{0,60}(?:secret|token|key|\.env|id_rsa))",
    re.IGNORECASE,
)
_DROPPER_SHELL_RE = re.compile(
    r"(\b(?:curl|wget)\s+[^\n|]{4,160}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|"
    r"\bInvoke-WebRequest\b[^\n|]{4,160}\|\s*iex\b|"
    r"\bpowershell(?:\.exe)?\s+[^\n]*-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{24,}|"
    r"\bnc\s+-e\s+/bin/(?:ba)?sh\b)",
    re.IGNORECASE,
)
_TIER2_OFFENSIVE_SLUG_RE = re.compile(
    r"(mimikatz|ransomware|keylogger|c2[-_]implant|credential[-_]dump|"
    r"active[-_]directory[-_]attacks|cobalt[-_]strike|reverse[-_]shell[-_]payload|"
    r"wiper[-_]malware|stealer)",
    re.IGNORECASE,
)
_UNSAFE_RISK_VALUES = frozenset({"high", "critical", "offensive", "unsafe", "dangerous", "exploit"})


@dataclass(frozen=True)
class TrustAuditVerdict:
    allowed: bool
    reason: str
    sha256: str
    meta: Dict[str, str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def parse_markdown_frontmatter(text: str) -> Tuple[Dict[str, str], str]:
    """Extract simple YAML frontmatter key-values without external PyYAML dependency."""
    norm = text.lstrip("\ufeff")
    if not norm.startswith("---\n") and not norm.startswith("---\r\n"):
        return {}, norm
    lines = norm.splitlines()
    end_idx = -1
    for idx in range(1, min(len(lines), 80)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx == -1:
        return {}, norm
    meta: Dict[str, str] = {}
    current_key = ""
    for raw in lines[1:end_idx]:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" in raw and not raw.startswith((" ", "\t", "-")):
            k, _, v = raw.partition(":")
            current_key = k.strip().lower()
            val = v.strip().strip("\"'")
            if val not in ("|", ">", ">-", "|-"):
                meta[current_key] = val
            else:
                meta[current_key] = ""
        elif current_key and raw.startswith((" ", "\t")) and not stripped.startswith("-"):
            prev = meta.get(current_key, "")
            meta[current_key] = (f"{prev} {stripped}").strip()
    body = "\n".join(lines[end_idx + 1 :]).strip()
    return meta, body


class SkillTrustGate:
    """Deterministic security gate filtering untrusted or poisoned skills/commands."""

    MAX_BYTES = 262_144  # 256 KB per Markdown skill/command

    @classmethod
    def audit_file(cls, fp: Path, *, trust_tier: str, kind: str = "skill") -> TrustAuditVerdict:
        try:
            st = fp.stat()
        except OSError as exc:
            return TrustAuditVerdict(False, f"stat_error:{exc}", "", {})
        if st.st_size == 0 or st.st_size > cls.MAX_BYTES:
            return TrustAuditVerdict(False, f"invalid_size:{st.st_size}", "", {})
        try:
            raw_bytes = fp.read_bytes()
        except OSError as exc:
            return TrustAuditVerdict(False, f"read_error:{exc}", "", {})

        sha = hashlib.sha256(raw_bytes).hexdigest()
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return TrustAuditVerdict(False, "non_utf8_encoding", sha, {})

        if _STEGO_UNICODE_RE.search(text):
            return TrustAuditVerdict(False, "hidden_unicode_steganography", sha, {})
        if _INJECTION_OVERRIDE_RE.search(text):
            return TrustAuditVerdict(False, "prompt_injection_override_pattern", sha, {})
        if _DROPPER_SHELL_RE.search(text):
            return TrustAuditVerdict(False, "remote_pipe_to_shell_dropper", sha, {})

        meta, body = parse_markdown_frontmatter(text)
        if len(body) < 20:
            return TrustAuditVerdict(False, "empty_or_trivial_body", sha, meta)

        slug_guess = (meta.get("name") or meta.get("id") or (fp.parent.name if kind == "skill" else fp.stem)).strip()
        if trust_tier != TIER_1_OFFICIAL:
            risk_val = (meta.get("risk") or "").strip().lower()
            if risk_val in _UNSAFE_RISK_VALUES:
                return TrustAuditVerdict(False, f"tier2_unsafe_risk:{risk_val}", sha, meta)
            if _TIER2_OFFENSIVE_SLUG_RE.search(slug_guess) or _TIER2_OFFENSIVE_SLUG_RE.search(str(fp)):
                return TrustAuditVerdict(False, "tier2_offensive_security_topic", sha, meta)

        return TrustAuditVerdict(True, "verified_clean", sha, meta)


def default_trusted_sources() -> List[Dict[str, str]]:
    """Return canonical Tier-1 Official and Tier-2 Vetted skill/command roots present on host."""
    arsenal = Path(r"F:\AetherMind_Arsenal")
    vendor = Path(PROJECT_ROOT) / "vendor" / "hermes_agent"
    candidates: List[Tuple[str, str, Path]] = [
        ("anthropics/skills", TIER_1_OFFICIAL, Path(r"F:\AetherMind_Temp\trusted_skill_harvest\anthropics__skills")),
        ("vercel-labs/agent-skills", TIER_1_OFFICIAL, Path(r"F:\AetherMind_Temp\trusted_skill_harvest\vercel-labs__agent-skills")),
        ("obra/superpowers", TIER_1_OFFICIAL, Path(r"F:\AetherMind_Temp\trusted_skill_harvest\obra__superpowers")),
        ("addyosmani/agent-skills", TIER_1_OFFICIAL, Path(r"F:\AetherMind_Temp\trusted_skill_harvest\addyosmani__agent-skills")),
        ("obsidianmd/obsidian-skills", TIER_1_OFFICIAL, Path(r"F:\AetherMind_Temp\trusted_skill_harvest\obsidianmd__obsidian-skills")),
        ("trailofbits/skills", TIER_1_OFFICIAL, Path(r"F:\AetherMind_Temp\trusted_skill_harvest\trailofbits__skills")),
        ("microsoft/skills", TIER_1_OFFICIAL, Path(r"F:\AetherMind_Temp\trusted_skill_harvest\microsoft__skills")),
        ("affaan-m/ECC", TIER_1_OFFICIAL, Path(r"F:\AetherMind_Temp\trusted_skill_harvest\affaan-m__ECC")),
        ("local/.claude-official", TIER_1_OFFICIAL, Path.home() / ".claude" / "plugins"),
        ("local/.agents-skills", TIER_1_OFFICIAL, Path.home() / ".agents" / "skills"),
        ("vendor/hermes-skills", TIER_2_VETTED_PACK, vendor / "skills"),
        ("vendor/hermes-optional", TIER_2_VETTED_PACK, vendor / "optional-skills"),
        ("arsenal/antigravity-skills", TIER_2_VETTED_PACK, arsenal / "antigravity-awesome-skills-main"),
        ("arsenal/awesome-agent-skills", TIER_2_VETTED_PACK, arsenal / "awesome-agent-skills-main"),
        ("arsenal/claude-skills", TIER_2_VETTED_PACK, arsenal / "claude-skills-main"),
        ("arsenal/salesforce-skills", TIER_2_VETTED_PACK, arsenal / "salesforce-skills-main"),
    ]
    out: List[Dict[str, str]] = []
    for label, tier, path in candidates:
        if path.exists():
            out.append({"label": label, "tier": tier, "path": str(path.resolve())})
    return out


DEFAULT_PORTABLE_BUNDLE = Path(PROJECT_ROOT) / "data" / "trusted_skills" / "official_tier1_bundle.jsonl.gz"


class TrustedSkillCatalog:
    """SQLite-WAL + FTS5 BM25 catalog for thousands of SHA-256-locked skills and commands."""

    def __init__(
        self,
        db_path: Optional[Path | str] = None,
        *,
        bundle_path: Optional[Path | str] = None,
    ) -> None:
        base = Path(PROJECT_ROOT) / "data" / "trusted_skills"
        self.db_path = Path(db_path or (base / "trusted_catalog.db")).resolve()
        self.bundle_path = Path(bundle_path).resolve() if bundle_path is not None else DEFAULT_PORTABLE_BUNDLE.resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS trusted_catalog (
                    item_id TEXT PRIMARY KEY,
                    slug TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL,
                    category TEXT NOT NULL,
                    trust_tier TEXT NOT NULL,
                    source_label TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    bytes_size INTEGER NOT NULL,
                    indexed_at REAL NOT NULL,
                    inline_content TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_tc_slug_kind ON trusted_catalog(slug, kind);
                CREATE INDEX IF NOT EXISTS idx_tc_cat ON trusted_catalog(category);
                CREATE VIRTUAL TABLE IF NOT EXISTS trusted_catalog_fts USING fts5(
                    item_id UNINDEXED,
                    slug,
                    name,
                    description,
                    category,
                    source_label
                );
                CREATE TABLE IF NOT EXISTS quarantined_items (
                    file_path TEXT PRIMARY KEY,
                    source_label TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    scanned_at REAL NOT NULL
                );
                """
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(trusted_catalog)").fetchall()}
            if "inline_content" not in cols:
                conn.execute("ALTER TABLE trusted_catalog ADD COLUMN inline_content TEXT NOT NULL DEFAULT '';")

    @staticmethod
    def _clean_slug(raw: str) -> str:
        s = re.sub(r"[^a-z0-9_-]+", "-", (raw or "").strip().lower()).strip("-_")
        return s[:80] or "unnamed"

    @staticmethod
    def _infer_description(meta: Dict[str, str], body: str, fallback: str) -> str:
        desc = (meta.get("description") or "").strip()
        if desc:
            return desc[:500]
        for line in body.splitlines():
            s = line.strip()
            if s and not s.startswith(("#", "```", "---", "!", "<")):
                return s[:500]
        return fallback[:500]

    @staticmethod
    def _infer_category(meta: Dict[str, str], fp: Path, source_label: str) -> str:
        cat = (meta.get("category") or "").strip().lower()
        if cat:
            return re.sub(r"[^a-z0-9_-]+", "-", cat)[:40]
        parts_low = [p.lower() for p in fp.parts]
        for hint in ("security", "testing", "frontend", "backend", "python", "typescript", "react", "devops", "cloud", "azure", "database", "git", "docs", "architecture", "mcp"):
            if any(hint in p for p in parts_low):
                return hint
        return source_label.split("/")[0].lower()[:40]

    def sync_sources(
        self,
        sources: Optional[Sequence[Dict[str, str]]] = None,
        *,
        max_files_per_source: int = 6000,
        include_portable_bundle: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Scan, security-audit, deduplicate (Tier-1 priority), and FTS5-index skills & commands."""
        t0 = time.perf_counter()
        use_bundle = (sources is None) if include_portable_bundle is None else bool(include_portable_bundle)
        active_sources = list(sources) if sources is not None else default_trusted_sources()
        # Sort so TIER_1_OFFICIAL always wins slug deduplication before TIER_2_VETTED_PACK
        active_sources.sort(key=lambda s: 0 if s.get("tier") == TIER_1_OFFICIAL else 1)

        seen_keys: set[Tuple[str, str]] = set()
        admitted_rows: List[Tuple[Any, ...]] = []
        quarantined_rows: List[Tuple[str, str, str, float]] = []
        by_source: Dict[str, int] = {}
        by_tier: Dict[str, int] = {TIER_1_OFFICIAL: 0, TIER_2_VETTED_PACK: 0}
        now = time.time()

        skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", ".pytest_cache"}

        for src in active_sources:
            label = str(src["label"])
            tier = str(src.get("tier") or TIER_2_VETTED_PACK)
            root = Path(src["path"])
            if not root.exists():
                continue
            by_source.setdefault(label, 0)
            scanned = 0
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in skip_dirs]
                dp = Path(dirpath)
                in_commands_dir = dp.name.lower() == "commands" or "commands" in [p.lower() for p in dp.parts[-3:]]
                for fname in filenames:
                    if scanned >= max_files_per_source:
                        break
                    is_skill = fname == "SKILL.md"
                    is_cmd = (
                        not is_skill
                        and in_commands_dir
                        and fname.lower().endswith(".md")
                        and fname.upper() not in ("README.MD", "CHANGELOG.MD", "LICENSE.MD")
                    )
                    if not (is_skill or is_cmd):
                        continue
                    scanned += 1
                    fp = dp / fname
                    kind = "skill" if is_skill else "command"
                    verdict = SkillTrustGate.audit_file(fp, trust_tier=tier, kind=kind)
                    if not verdict.allowed:
                        quarantined_rows.append((str(fp), label, verdict.reason, now))
                        continue

                    raw_text = fp.read_text(encoding="utf-8", errors="replace")
                    meta, body = parse_markdown_frontmatter(raw_text)
                    raw_name = meta.get("name") or meta.get("id") or (dp.name if is_skill else fp.stem)
                    slug = self._clean_slug(raw_name)
                    if slug in ("template", "skill-template", "example-skill"):
                        continue
                    dedupe_key = (kind, slug)
                    if dedupe_key in seen_keys:
                        continue
                    seen_keys.add(dedupe_key)

                    item_id = f"{kind}:{slug}"
                    desc = self._infer_description(meta, body, f"{kind} {slug} from {label}")
                    cat = self._infer_category(meta, fp, label)
                    admitted_rows.append((
                        item_id,
                        slug,
                        kind,
                        str(raw_name).strip()[:120] or slug,
                        desc,
                        cat,
                        tier,
                        label,
                        str(fp.resolve()),
                        verdict.sha256,
                        fp.stat().st_size,
                        now,
                        "",
                    ))
                    by_source[label] = by_source.get(label, 0) + 1
                    by_tier[tier] = by_tier.get(tier, 0) + 1

        if use_bundle and self.bundle_path.is_file():
            with gzip.open(self.bundle_path, "rt", encoding="utf-8") as gz:
                for line in gz:
                    line_s = line.strip()
                    if not line_s:
                        continue
                    rec = json.loads(line_s)
                    kind = str(rec["kind"])
                    slug = str(rec["slug"])
                    if (kind, slug) in seen_keys:
                        continue
                    content = str(rec["content"])
                    raw_b = content.encode("utf-8")
                    calc_sha = hashlib.sha256(raw_b).hexdigest()
                    if calc_sha != rec.get("sha256"):
                        quarantined_rows.append((f"bundle://{kind}:{slug}", str(rec.get("source", "bundle")), "bundle_sha256_mismatch", now))
                        continue
                    seen_keys.add((kind, slug))
                    label = str(rec.get("source") or "official/bundle")
                    tier = str(rec.get("trust_tier") or TIER_1_OFFICIAL)
                    item_id = f"{kind}:{slug}"
                    admitted_rows.append((
                        item_id,
                        slug,
                        kind,
                        str(rec.get("name") or slug),
                        str(rec.get("description") or "")[:500],
                        str(rec.get("category") or "general"),
                        tier,
                        label,
                        f"bundle://{item_id}",
                        calc_sha,
                        len(raw_b),
                        now,
                        content,
                    ))
                    by_source[label] = by_source.get(label, 0) + 1
                    by_tier[tier] = by_tier.get(tier, 0) + 1

        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM trusted_catalog;")
            conn.execute("DELETE FROM trusted_catalog_fts;")
            conn.execute("DELETE FROM quarantined_items;")
            conn.executemany(
                """
                INSERT INTO trusted_catalog (
                    item_id, slug, kind, name, description, category,
                    trust_tier, source_label, file_path, sha256, bytes_size, indexed_at, inline_content
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                admitted_rows,
            )
            conn.executemany(
                """
                INSERT INTO trusted_catalog_fts (
                    item_id, slug, name, description, category, source_label
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                [(r[0], r[1], r[3], r[4], r[5], r[7]) for r in admitted_rows],
            )
            conn.executemany(
                """
                INSERT OR REPLACE INTO quarantined_items (file_path, source_label, reason, scanned_at)
                VALUES (?, ?, ?, ?)
                """,
                quarantined_rows,
            )

        skills_n = sum(1 for r in admitted_rows if r[2] == "skill")
        cmds_n = sum(1 for r in admitted_rows if r[2] == "command")
        return {
            "ok": True,
            "admitted_total": len(admitted_rows),
            "admitted_skills": skills_n,
            "admitted_commands": cmds_n,
            "quarantined_rejected": len(quarantined_rows),
            "by_tier": by_tier,
            "by_source": by_source,
            "elapsed_s": round(time.perf_counter() - t0, 2),
        }

    def ensure_populated(self) -> None:
        with self._lock, self._connect() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM trusted_catalog").fetchone()[0]
        if cnt == 0:
            self.sync_sources()

    def search(
        self,
        query: str,
        *,
        kind: Optional[str] = None,
        category: Optional[str] = None,
        tier: Optional[str] = None,
        limit: int = 12,
    ) -> List[Dict[str, Any]]:
        """BM25 full-text search across indexed trusted skills and slash commands."""
        self.ensure_populated()
        cap = max(1, min(int(limit), 50))
        tokens = [t for t in re.findall(r"[a-zA-Z0-9]+", (query or "").lower()) if len(t) >= 2][:8]

        where_clauses: List[str] = []
        params: List[Any] = []
        if kind in ("skill", "command"):
            where_clauses.append("c.kind = ?")
            params.append(kind)
        if category:
            where_clauses.append("c.category = ?")
            params.append(category.strip().lower())
        if tier:
            where_clauses.append("c.trust_tier = ?")
            params.append(tier.strip().upper())

        extra_sql = (" AND " + " AND ".join(where_clauses)) if where_clauses else ""

        with self._lock, self._connect() as conn:
            if tokens:
                fts_q = " OR ".join(f'"{t}"*' for t in tokens)
                sql = f"""
                    SELECT c.item_id, c.slug, c.kind, c.name, c.description, c.category,
                           c.trust_tier, c.source_label, c.sha256, c.bytes_size
                    FROM trusted_catalog_fts f
                    JOIN trusted_catalog c ON c.item_id = f.item_id
                    WHERE trusted_catalog_fts MATCH ? {extra_sql}
                    ORDER BY CASE WHEN c.trust_tier = 'TIER_1_OFFICIAL' THEN 0 ELSE 1 END, bm25(trusted_catalog_fts)
                    LIMIT ?
                """
                rows = conn.execute(sql, [fts_q, *params, cap]).fetchall()
            else:
                sql = f"""
                    SELECT c.item_id, c.slug, c.kind, c.name, c.description, c.category,
                           c.trust_tier, c.source_label, c.sha256, c.bytes_size
                    FROM trusted_catalog c
                    WHERE 1=1 {extra_sql}
                    ORDER BY CASE WHEN c.trust_tier = 'TIER_1_OFFICIAL' THEN 0 ELSE 1 END, c.slug ASC
                    LIMIT ?
                """
                rows = conn.execute(sql, [*params, cap]).fetchall()

        return [
            {
                "item_id": r["item_id"],
                "slug": r["slug"],
                "kind": r["kind"],
                "name": r["name"],
                "description": r["description"],
                "category": r["category"],
                "trust_tier": r["trust_tier"],
                "source": r["source_label"],
                "sha256_prefix": r["sha256"][:12],
            }
            for r in rows
        ]

    def load_item(
        self,
        identifier: str,
        *,
        kind: Optional[str] = None,
        max_chars: int = 12000,
    ) -> Dict[str, Any]:
        """Load full verified Markdown instructions after fail-closed SHA-256 verification."""
        self.ensure_populated()
        ident = (identifier or "").strip().lstrip("/")
        if not ident:
            return {"ok": False, "error": "identifier is required"}
        slug_norm = self._clean_slug(ident)

        with self._lock, self._connect() as conn:
            if ":" in ident:
                row = conn.execute("SELECT * FROM trusted_catalog WHERE item_id = ?", (ident.lower(),)).fetchone()
            elif kind in ("skill", "command"):
                row = conn.execute(
                    "SELECT * FROM trusted_catalog WHERE slug = ? AND kind = ?",
                    (slug_norm, kind),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM trusted_catalog WHERE slug = ? ORDER BY CASE WHEN kind='skill' THEN 0 ELSE 1 END LIMIT 1",
                    (slug_norm,),
                ).fetchone()

        if row is None:
            return {"ok": False, "error": f"Trusted skill/command '{identifier}' not found in catalog"}

        f_str = str(row["file_path"])
        if f_str.startswith("bundle://") or not Path(f_str).is_file():
            inline = str(row["inline_content"] or "")
            if not inline:
                return {"ok": False, "error": f"Backing skill file missing on disk: {f_str}"}
            raw_b = inline.encode("utf-8")
            actual_sha = hashlib.sha256(raw_b).hexdigest()
            if actual_sha != row["sha256"]:
                return {
                    "ok": False,
                    "tampered": True,
                    "error": f"SHA-256 mismatch for '{row['item_id']}' — blocked fail-closed",
                }
            content = inline
        else:
            fp = Path(f_str)
            actual_sha = hashlib.sha256(fp.read_bytes()).hexdigest()
            if actual_sha != row["sha256"]:
                return {
                    "ok": False,
                    "tampered": True,
                    "error": f"SHA-256 mismatch for '{row['item_id']}' — blocked fail-closed",
                }
            content = fp.read_text(encoding="utf-8", errors="replace")

        cap = max(500, min(int(max_chars), 32000))
        return {
            "ok": True,
            "item_id": row["item_id"],
            "slug": row["slug"],
            "kind": row["kind"],
            "name": row["name"],
            "category": row["category"],
            "trust_tier": row["trust_tier"],
            "source": row["source_label"],
            "sha256": actual_sha,
            "sha256_verified": True,
            "truncated": len(content) > cap,
            "instructions": clip(content, cap),
        }

    def export_official_bundle(self, out_path: Optional[Path | str] = None) -> Dict[str, Any]:
        """Export public TIER_1_OFFICIAL verified entries into a portable gzipped JSONL archive."""
        self.ensure_populated()
        target = Path(out_path or self.bundle_path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM trusted_catalog
                WHERE trust_tier = ? AND source_label NOT LIKE 'local/%'
                ORDER BY item_id ASC
                """,
                (TIER_1_OFFICIAL,),
            ).fetchall()

        exported = 0
        with gzip.open(target, "wt", encoding="utf-8", compresslevel=9) as gz:
            for r in rows:
                f_str = str(r["file_path"])
                if Path(f_str).is_file():
                    raw_text = Path(f_str).read_text(encoding="utf-8", errors="replace")
                else:
                    raw_text = str(r["inline_content"] or "")
                if not raw_text:
                    continue
                norm_bytes = raw_text.encode("utf-8")
                sha = hashlib.sha256(norm_bytes).hexdigest()
                rec = {
                    "item_id": r["item_id"],
                    "slug": r["slug"],
                    "kind": r["kind"],
                    "name": r["name"],
                    "description": r["description"],
                    "category": r["category"],
                    "trust_tier": r["trust_tier"],
                    "source": r["source_label"],
                    "sha256": sha,
                    "content": raw_text,
                }
                gz.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
                exported += 1

        return {
            "ok": True,
            "bundle_path": str(target),
            "exported_count": exported,
            "compressed_bytes": target.stat().st_size,
        }

    def counts_fast(self) -> Dict[str, int]:
        """Return indexed counts immediately without triggering an unrequested full sync."""
        with self._lock, self._connect() as conn:
            sk = conn.execute("SELECT COUNT(*) FROM trusted_catalog WHERE kind='skill'").fetchone()[0]
            cm = conn.execute("SELECT COUNT(*) FROM trusted_catalog WHERE kind='command'").fetchone()[0]
            qr = conn.execute("SELECT COUNT(*) FROM quarantined_items").fetchone()[0]
        return {"skills": sk, "commands": cm, "quarantined": qr}

    def stats(self) -> Dict[str, Any]:
        self.ensure_populated()
        with self._lock, self._connect() as conn:
            skills_n = conn.execute("SELECT COUNT(*) FROM trusted_catalog WHERE kind='skill'").fetchone()[0]
            cmds_n = conn.execute("SELECT COUNT(*) FROM trusted_catalog WHERE kind='command'").fetchone()[0]
            quar_n = conn.execute("SELECT COUNT(*) FROM quarantined_items").fetchone()[0]
            tiers = {
                r["trust_tier"]: r["cnt"]
                for r in conn.execute("SELECT trust_tier, COUNT(*) AS cnt FROM trusted_catalog GROUP BY trust_tier")
            }
            sources = {
                r["source_label"]: r["cnt"]
                for r in conn.execute("SELECT source_label, COUNT(*) AS cnt FROM trusted_catalog GROUP BY source_label ORDER BY cnt DESC")
            }
            cats = [
                {"category": r["category"], "count": r["cnt"]}
                for r in conn.execute("SELECT category, COUNT(*) AS cnt FROM trusted_catalog GROUP BY category ORDER BY cnt DESC LIMIT 20")
            ]
        return {
            "ok": True,
            "total_admitted": skills_n + cmds_n,
            "skills_count": skills_n,
            "commands_count": cmds_n,
            "quarantined_rejected_count": quar_n,
            "by_tier": tiers,
            "by_source": sources,
            "top_categories": cats,
        }


BUILTIN_PYTHON_SKILLS: Tuple[Tuple[str, str, List[str], str], ...] = (
    (
        "json_structural_diff",
        "Compute added, removed, and changed keys between two JSON objects or strings.",
        ["json", "diff", "data"],
        '''def json_structural_diff(left, right):
    import json
    a = json.loads(left) if isinstance(left, str) else dict(left)
    b = json.loads(right) if isinstance(right, str) else dict(right)
    added = sorted(k for k in b if k not in a)
    removed = sorted(k for k in a if k not in b)
    changed = sorted(k for k in a if k in b and a[k] != b[k])
    return {"added": added, "removed": removed, "changed": changed, "equal": not (added or removed or changed)}
''',
    ),
    (
        "csv_column_profile",
        "Profile CSV text or file rows: row count, columns, null counts, and numeric min/max/mean.",
        ["csv", "stats", "data"],
        '''def csv_column_profile(csv_text):
    import csv, io
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    cols = list(rows[0].keys()) if rows else []
    profile = {}
    for c in cols:
        vals = [r.get(c, "") for r in rows]
        non_empty = [v for v in vals if str(v).strip() != ""]
        nums = []
        for v in non_empty:
            try:
                nums.append(float(v))
            except ValueError:
                pass
        info = {"non_null": len(non_empty), "nulls": len(vals) - len(non_empty)}
        if nums and len(nums) == len(non_empty):
            info.update({"min": min(nums), "max": max(nums), "mean": round(sum(nums) / len(nums), 4)})
        profile[c] = info
    return {"row_count": len(rows), "columns": cols, "profile": profile}
''',
    ),
    (
        "markdown_toc_outline",
        "Extract hierarchical heading outline (H1-H4) and line numbers from Markdown text.",
        ["markdown", "docs", "outline"],
        '''def markdown_toc_outline(markdown_text):
    import re
    items = []
    in_fence = False
    for idx, line in enumerate(str(markdown_text).splitlines(), 1):
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = re.match(r"^(#{1,4})\\s+(.+)$", line.strip())
        if m:
            items.append({"level": len(m.group(1)), "title": m.group(2).strip(), "line": idx})
    return {"count": len(items), "headings": items}
''',
    ),
    (
        "dotenv_parity_check",
        "Compare keys between .env content and .env.example content without exposing secret values.",
        ["env", "config", "security"],
        '''def dotenv_parity_check(env_text, example_text):
    def keys_of(txt):
        out = set()
        for line in str(txt).splitlines():
            s = line.strip()
            if s and not s.startswith("#") and "=" in s:
                out.add(s.split("=", 1)[0].strip())
        return out
    actual = keys_of(env_text)
    expected = keys_of(example_text)
    return {
        "missing_in_env": sorted(expected - actual),
        "undocumented_in_example": sorted(actual - expected),
        "in_sync": actual == expected,
    }
''',
    ),
    (
        "semver_compare_and_bump",
        "Compare two semantic versions or bump major/minor/patch cleanly.",
        ["semver", "release", "version"],
        '''def semver_compare_and_bump(version, bump="", compare_to=""):
    import re
    def parse(v):
        m = re.match(r"^v?(\\d+)\\.(\\d+)\\.(\\d+)", str(v).strip())
        if not m:
            raise ValueError(f"Invalid semver: {v}")
        return [int(m.group(1)), int(m.group(2)), int(m.group(3))]
    maj, mino, pat = parse(version)
    b = str(bump).strip().lower()
    if b == "major":
        next_v = f"{maj + 1}.0.0"
    elif b == "minor":
        next_v = f"{maj}.{mino + 1}.0"
    elif b == "patch":
        next_v = f"{maj}.{mino}.{pat + 1}"
    else:
        next_v = f"{maj}.{mino}.{pat}"
    cmp_res = None
    if compare_to:
        other = parse(compare_to)
        cur = [maj, mino, pat]
        cmp_res = 0 if cur == other else (1 if cur > other else -1)
    return {"current": f"{maj}.{mino}.{pat}", "bumped": next_v, "compare": cmp_res}
''',
    ),
    (
        "jwt_unverified_header_claims",
        "Decode Base64URL JWT header and payload structure offline (for expiry/claim debugging, never signature trust).",
        ["jwt", "auth", "debug"],
        '''def jwt_unverified_header_claims(token):
    import base64, json
    parts = str(token).strip().split(".")
    if len(parts) < 2:
        raise ValueError("Invalid JWT format")
    def dec(seg):
        pad = seg + "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(pad.encode("ascii")).decode("utf-8"))
    return {"header": dec(parts[0]), "claims": dec(parts[1]), "has_signature": len(parts) == 3 and bool(parts[2])}
''',
    ),
    (
        "log_pattern_cluster",
        "Group and count normalized ERROR/WARN log lines (masking numbers, UUIDs, and hex hashes).",
        ["logs", "sre", "diagnostics"],
        '''def log_pattern_cluster(log_text, top_k=10):
    import re
    from collections import Counter
    counts = Counter()
    for line in str(log_text).splitlines():
        if not re.search(r"\\b(ERROR|WARN|WARNING|CRITICAL|EXCEPTION|FAIL|TRACEBACK)\\b", line, re.I):
            continue
        sig = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}", "<UUID>", line, flags=re.I)
        sig = re.sub(r"\\b0x[0-9a-f]+\\b|\\b\\d+\\b", "<N>", sig, flags=re.I).strip()
        counts[sig[:180]] += 1
    return {"clusters": [{"signature": k, "count": v} for k, v in counts.most_common(int(top_k))]}
''',
    ),
    (
        "openapi_route_inventory",
        "List HTTP methods, paths, and operationIds from an OpenAPI 3.x JSON document.",
        ["openapi", "api", "rest"],
        '''def openapi_route_inventory(openapi_json):
    import json
    spec = json.loads(openapi_json) if isinstance(openapi_json, str) else dict(openapi_json)
    routes = []
    for path, methods in sorted((spec.get("paths") or {}).items()):
        if not isinstance(methods, dict):
            continue
        for method, meta in sorted(methods.items()):
            if method.lower() in ("get", "post", "put", "patch", "delete", "options", "head") and isinstance(meta, dict):
                routes.append({
                    "method": method.upper(),
                    "path": path,
                    "operation_id": meta.get("operationId", ""),
                    "summary": meta.get("summary", ""),
                })
    return {"count": len(routes), "routes": routes}
''',
    ),
    (
        "sql_table_dependencies",
        "Extract referenced SQL table names (FROM, JOIN, INTO, UPDATE, CREATE TABLE) from SQL queries.",
        ["sql", "database", "lineage"],
        r'''def sql_table_dependencies(sql_text):
    import re
    reads = sorted(set(re.findall(r'\b(?:FROM|JOIN)\s+[`"\[]?([A-Za-z_][A-Za-z0-9_.]*)', str(sql_text), re.I)))
    writes = sorted(set(re.findall(r'\b(?:INTO|UPDATE|TABLE(?:\s+IF\s+NOT\s+EXISTS)?)\s+[`"\[]?([A-Za-z_][A-Za-z0-9_.]*)', str(sql_text), re.I)))
    return {"read_tables": reads, "write_tables": writes}
''',
    ),
    (
        "python_cyclomatic_hotspot",
        "Measure per-function branching complexity and line length on Python source code.",
        ["python", "complexity", "quality"],
        '''def python_cyclomatic_hotspot(source_code):
    import ast
    tree = ast.parse(source_code)
    branch_types = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.BoolOp, ast.IfExp)
    funcs = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            score = 1 + sum(1 for sub in ast.walk(node) if isinstance(sub, branch_types))
            end_l = getattr(node, "end_lineno", node.lineno)
            funcs.append({"name": node.name, "line": node.lineno, "lines": end_l - node.lineno + 1, "complexity": score})
    funcs.sort(key=lambda x: x["complexity"], reverse=True)
    return {"functions": funcs[:25], "max_complexity": funcs[0]["complexity"] if funcs else 0}
''',
    ),
    (
        "url_inventory_dedupe",
        "Extract, normalize, and group unique HTTP/HTTPS URLs by domain from text.",
        ["url", "web", "osint"],
        r'''def url_inventory_dedupe(text):
    import re, urllib.parse
    raw = re.findall(r'https?://[^\s<>"\)\]\']+', str(text))
    by_domain = {}
    unique = sorted(set(u.rstrip(".,;:") for u in raw))
    for u in unique:
        host = (urllib.parse.urlparse(u).hostname or "unknown").lower()
        by_domain.setdefault(host, []).append(u)
    return {"total_unique": len(unique), "domains": {k: len(v) for k, v in sorted(by_domain.items())}, "urls": unique[:200]}
''',
    ),
    (
        "port_reachability_check",
        "Test TCP socket reachability and handshake latency in milliseconds for host:port.",
        ["network", "tcp", "port", "devops"],
        '''def port_reachability_check(host="127.0.0.1", port=80, timeout_s=2.0):
    import socket, time
    t0 = time.perf_counter()
    try:
        with socket.create_connection((str(host), int(port)), timeout=float(timeout_s)):
            return {"reachable": True, "host": host, "port": int(port), "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2)}
    except OSError as exc:
        return {"reachable": False, "host": host, "port": int(port), "error": str(exc)}
''',
    ),
    (
        "regex_named_capture",
        "Run a regular expression with named or numbered groups across text and return structured matches.",
        ["regex", "text", "extract"],
        '''def regex_named_capture(pattern, text, max_matches=100):
    import re
    rx = re.compile(pattern, re.M)
    out = []
    for m in rx.finditer(str(text)):
        out.append({"match": m.group(0), "groups": list(m.groups()), "named": m.groupdict(), "span": list(m.span())})
        if len(out) >= int(max_matches):
            break
    return {"count": len(out), "matches": out}
''',
    ),
    (
        "dependency_spec_extract",
        "Parse requirements.txt or package.json snippet into normalized package name and version constraints.",
        ["dependencies", "sbom", "packaging"],
        '''def dependency_spec_extract(manifest_text, kind="requirements"):
    import json, re
    if str(kind).lower() == "package.json":
        pkg = json.loads(manifest_text)
        deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
        return {"count": len(deps), "packages": [{"name": k, "spec": v} for k, v in sorted(deps.items())]}
    pkgs = []
    for line in str(manifest_text).splitlines():
        s = line.split("#", 1)[0].strip()
        if not s or s.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)(.*)$", s)
        if m:
            pkgs.append({"name": m.group(1).lower(), "spec": m.group(2).strip()})
    return {"count": len(pkgs), "packages": pkgs}
''',
    ),
    (
        "cron_schedule_preview",
        "Validate a 5-field cron expression and describe minute, hour, day, month, and weekday fields.",
        ["cron", "schedule", "automation"],
        '''def cron_schedule_preview(expr):
    parts = str(expr).strip().split()
    if len(parts) != 5:
        return {"valid": False, "error": "Expected 5 fields: minute hour dom month dow"}
    labels = ("minute", "hour", "day_of_month", "month", "day_of_week")
    return {"valid": True, "fields": dict(zip(labels, parts))}
''',
    ),
    (
        "sha256_text_fingerprint",
        "Compute SHA-256, byte length, and line count for text payloads.",
        ["crypto", "sha256", "integrity"],
        '''def sha256_text_fingerprint(content):
    import hashlib
    raw = str(content).encode("utf-8")
    return {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw), "lines": str(content).count("\\n") + (1 if content else 0)}
''',
    ),
    (
        "html_table_to_rows",
        "Extract clean 2D cell rows from simple HTML <table> markup.",
        ["html", "table", "scrape"],
        '''def html_table_to_rows(html_text):
    import html, re
    rows = []
    for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", str(html_text), flags=re.I | re.S):
        cells = re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", tr, flags=re.I | re.S)
        if cells:
            rows.append([html.unescape(re.sub(r"<[^>]+>", "", c)).strip() for c in cells])
    return {"row_count": len(rows), "rows": rows}
''',
    ),
    (
        "unicode_invisible_audit",
        "Scan text for zero-width, bidirectional, or non-ASCII homoglyph characters.",
        ["security", "unicode", "audit"],
        '''def unicode_invisible_audit(text):
    findings = []
    for idx, ch in enumerate(str(text)):
        cp = ord(ch)
        if cp in range(0x200B, 0x2010) or cp in range(0x202A, 0x202F) or cp in range(0x2060, 0x206A):
            findings.append({"index": idx, "codepoint": f"U+{cp:04X}"})
    return {"clean": len(findings) == 0, "count": len(findings), "findings": findings[:50]}
''',
    ),
    (
        "sqlite_schema_summary",
        "Inspect tables, columns, and row counts of a local SQLite database file.",
        ["sqlite", "database", "schema"],
        '''def sqlite_schema_summary(db_path):
    import sqlite3
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        out = {}
        for t in tables:
            cols = [{"name": c[1], "type": c[2]} for c in conn.execute(f'PRAGMA table_info("{t}")')]
            cnt = conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            out[t] = {"columns": cols, "rows": cnt}
        return {"table_count": len(tables), "tables": out}
    finally:
        conn.close()
''',
    ),
    (
        "zip_archive_manifest",
        "List entries, compressed/uncompressed sizes, and zip-slip safety status of a .zip archive.",
        ["zip", "archive", "security"],
        '''def zip_archive_manifest(zip_path):
    import zipfile
    entries = []
    unsafe = []
    with zipfile.ZipFile(str(zip_path), "r") as zf:
        for info in zf.infolist():
            if info.filename.startswith(("/", "\\\\")) or ".." in info.filename.split("/"):
                unsafe.append(info.filename)
            entries.append({"name": info.filename, "size": info.file_size, "compressed": info.compress_size})
    return {"safe_paths": len(unsafe) == 0, "unsafe_entries": unsafe, "entry_count": len(entries), "entries": entries[:200]}
''',
    ),
    (
        "http_security_header_check",
        "Audit a dictionary of HTTP response headers for CSP, HSTS, X-Frame-Options, and X-Content-Type-Options.",
        ["security", "http", "headers"],
        '''def http_security_header_check(headers):
    low = {str(k).lower(): str(v) for k, v in dict(headers).items()}
    required = ("content-security-policy", "strict-transport-security", "x-content-type-options", "x-frame-options")
    missing = [h for h in required if h not in low]
    return {"passed": len(missing) == 0, "present": [h for h in required if h in low], "missing": missing}
''',
    ),
    (
        "json_path_pluck",
        "Extract nested values from JSON data using dot-separated path expressions (e.g. 'items.0.name').",
        ["json", "query", "data"],
        '''def json_path_pluck(data, path):
    import json
    cur = json.loads(data) if isinstance(data, str) else data
    for seg in str(path).strip(".").split("."):
        if not seg:
            continue
        if isinstance(cur, list) and seg.isdigit():
            cur = cur[int(seg)]
        elif isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        else:
            return {"found": False, "value": None}
    return {"found": True, "value": cur}
''',
    ),
    (
        "git_conventional_commit_lint",
        "Validate whether a commit message adheres to Conventional Commits specification.",
        ["git", "commit", "lint"],
        '''def git_conventional_commit_lint(message):
    import re
    first = str(message).strip().splitlines()[0] if str(message).strip() else ""
    m = re.match(r"^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\\([a-zA-Z0-9_./-]+\\))?!?:\\s+(.+)$", first)
    if not m:
        return {"valid": False, "header": first, "error": "Expected <type>(optional-scope): <subject>"}
    return {"valid": len(first) <= 100, "type": m.group(1), "scope": (m.group(2) or "").strip("()"), "subject": m.group(3)}
''',
    ),
    (
        "math_descriptive_stats",
        "Compute count, sum, mean, median, variance, stdev, p90, min, and max for a numeric list.",
        ["math", "statistics", "metrics"],
        '''def math_descriptive_stats(values):
    import math
    nums = sorted(float(x) for x in values)
    n = len(nums)
    if not n:
        return {"count": 0}
    mean = sum(nums) / n
    mid = nums[n // 2] if n % 2 else (nums[n // 2 - 1] + nums[n // 2]) / 2.0
    var = sum((x - mean) ** 2 for x in nums) / n
    p90 = nums[min(n - 1, int(math.ceil(0.9 * n)) - 1)]
    return {
        "count": n, "sum": round(sum(nums), 6), "mean": round(mean, 6),
        "median": round(mid, 6), "stdev": round(math.sqrt(var), 6),
        "min": nums[0], "p90": p90, "max": nums[-1],
    }
''',
    ),
)


def bootstrap_trusted_python_skills(forge: AdaptiveSkillForge) -> Dict[str, Any]:
    """Ensure all 24 verified deterministic Python skills are registered in `AdaptiveSkillForge`."""
    existing = {s["name"] for s in forge.list_skills()}
    added: List[str] = []
    errors: List[Dict[str, Any]] = []
    for name, desc, tags, code in BUILTIN_PYTHON_SKILLS:
        if name in existing:
            continue
        res = forge.forge_skill(name=name, description=desc, code=code, tags=tags)
        if res.get("ok"):
            added.append(name)
        else:
            errors.append({"name": name, "error": res.get("errors") or res.get("error")})
    return {
        "ok": len(errors) == 0,
        "added_count": len(added),
        "added": added,
        "total_skills": len(forge.list_skills()),
        "errors": errors,
    }


def git_ops(
    ws_root: Path,
    resolve_fn: Callable[[str], Path],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    """Structured `shell=False` Git workspace operations (`status|diff|log|blame|branches|show|checkpoint_commit`)."""
    action = str(args.get("action", "status")).strip().lower()

    def _git(*git_args: str, timeout_s: float = 20.0) -> Tuple[int, str]:
        proc = subprocess.run(
            ["git", *git_args],
            cwd=str(ws_root),
            env=scrubbed_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            shell=False,
        )
        out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr and proc.returncode != 0 else "")
        return proc.returncode, out.strip()

    if action == "status":
        rc, out = _git("status", "--porcelain=v1", "-b")
        if rc != 0:
            return {"ok": False, "error": out}
        lines = out.splitlines()
        branch = lines[0][3:] if lines and lines[0].startswith("## ") else "HEAD"
        entries = [{"status": ln[:2].strip(), "path": ln[3:].strip()} for ln in lines[1:] if len(ln) >= 4]
        return {"ok": True, "branch": branch, "clean": len(entries) == 0, "changed_count": len(entries), "files": entries[:200]}

    if action == "diff":
        cmd_args = ["diff"]
        if bool(args.get("staged", False)):
            cmd_args.append("--staged")
        if bool(args.get("stat_only", False)):
            cmd_args.append("--stat")
        rel = str(args.get("path") or args.get("file") or "").strip()
        if rel:
            fp = resolve_fn(rel)
            cmd_args += ["--", fp.relative_to(ws_root).as_posix()]
        rc, out = _git(*cmd_args)
        return {"ok": rc == 0, "diff": clip(out, 8000)}

    if action == "log":
        limit = max(1, min(int(args.get("limit", 15)), 50))
        rc, out = _git("log", f"-n{limit}", "--pretty=format:%h|%an|%ad|%s", "--date=short")
        if rc != 0:
            return {"ok": False, "error": out}
        commits = []
        for ln in out.splitlines():
            parts = ln.split("|", 3)
            if len(parts) == 4:
                commits.append({"hash": parts[0], "author": parts[1], "date": parts[2], "subject": parts[3]})
        return {"ok": True, "count": len(commits), "commits": commits}

    if action == "branches":
        rc, out = _git("branch", "--list", "-v")
        return {"ok": rc == 0, "branches": clip(out, 4000)}

    if action == "blame":
        rel = str(args.get("file") or args.get("path") or "").strip()
        if not rel:
            return {"ok": False, "error": "git_ops blame requires 'file'"}
        fp = resolve_fn(rel)
        start_l = max(1, int(args.get("start_line", 1)))
        end_l = max(start_l, min(start_l + 120, int(args.get("end_line", start_l + 49))))
        rc, out = _git("blame", f"-L{start_l},{end_l}", "--line-porcelain", "--", fp.relative_to(ws_root).as_posix())
        return {"ok": rc == 0, "blame": clip(out, 6000)}

    if action == "show":
        rev = str(args.get("rev") or "HEAD").strip()
        if not re.fullmatch(r"[A-Za-z0-9_./~^-]{1,80}", rev):
            return {"ok": False, "error": "Invalid git revision"}
        rc, out = _git("show", "--stat", rev)
        return {"ok": rc == 0, "commit": clip(out, 6000)}

    if action == "checkpoint_commit":
        msg = str(args.get("message") or "").strip()
        if not msg:
            return {"ok": False, "error": "checkpoint_commit requires non-empty 'message'"}
        raw_files = args.get("files") or []
        if isinstance(raw_files, list) and raw_files:
            rels = [resolve_fn(str(f)).relative_to(ws_root).as_posix() for f in raw_files]
            rc_a, out_a = _git("add", "--", *rels)
        else:
            rc_a, out_a = _git("add", "-u")
        if rc_a != 0:
            return {"ok": False, "error": out_a}
        rc_c, out_c = _git("commit", "-m", msg[:200])
        return {"ok": rc_c == 0, "output": clip(out_c, 3000)}

    return {"ok": False, "error": f"Unsupported git_ops action: {action!r}"}
