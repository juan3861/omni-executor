"""Persistent SQLite-WAL Agent Session Store (`--resume` & `--fork`) (v17.2.0).

Stores complete AgentLoop conversation snapshots so operators and CI pipelines can
inspect, resume, or fork any prior mission cleanly across restarts without losing
message history or execution metadata.

OMNI_TOPOLOGY_V2 compliant (``runtime`` organ): stdlib only.
"""

from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Sequence


class SessionConversationStore:
    """Thread-safe SQLite-WAL store for resumable and forkable agent sessions."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            with closing(self._connect()) as conn:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS agent_sessions (
                        session_id TEXT PRIMARY KEY,
                        parent_session_id TEXT,
                        objective TEXT NOT NULL,
                        workspace TEXT NOT NULL,
                        role TEXT NOT NULL,
                        workflow TEXT NOT NULL,
                        status TEXT NOT NULL,
                        turns INTEGER NOT NULL DEFAULT 0,
                        messages_json TEXT NOT NULL,
                        metadata_json TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    )
                    """
                )
                conn.commit()

    def save_session(
        self,
        *,
        session_id: str,
        objective: str,
        workspace: str,
        role: str,
        workflow: str,
        status: str,
        turns: int,
        messages: Sequence[Dict[str, Any]],
        parent_session_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        now = time.time()
        msg_json = json.dumps(list(messages), ensure_ascii=False, default=str)
        meta_json = json.dumps(dict(metadata or {}), ensure_ascii=False, default=str)
        with self._lock:
            with closing(self._connect()) as conn:
                existing = conn.execute(
                    "SELECT created_at, parent_session_id FROM agent_sessions WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
                created_at = float(existing[0]) if existing else now
                eff_parent = parent_session_id if parent_session_id is not None else (existing[1] if existing else None)
                conn.execute(
                    """
                    INSERT OR REPLACE INTO agent_sessions
                    (session_id, parent_session_id, objective, workspace, role, workflow, status,
                     turns, messages_json, metadata_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        eff_parent,
                        objective,
                        workspace,
                        role,
                        workflow,
                        status,
                        int(turns),
                        msg_json,
                        meta_json,
                        created_at,
                        now,
                    ),
                )
                conn.commit()
        return {
            "session_id": session_id,
            "parent_session_id": eff_parent,
            "status": status,
            "turns": int(turns),
            "message_count": len(messages),
            "updated_at": now,
        }

    def load_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            with closing(self._connect()) as conn:
                row = conn.execute(
                    """
                    SELECT session_id, parent_session_id, objective, workspace, role, workflow, status,
                           turns, messages_json, metadata_json, created_at, updated_at
                    FROM agent_sessions WHERE session_id = ?
                    """,
                    (session_id,),
                ).fetchone()
        if not row:
            return None
        return {
            "session_id": row[0],
            "parent_session_id": row[1],
            "objective": row[2],
            "workspace": row[3],
            "role": row[4],
            "workflow": row[5],
            "status": row[6],
            "turns": int(row[7]),
            "messages": json.loads(row[8]),
            "metadata": json.loads(row[9]),
            "created_at": float(row[10]),
            "updated_at": float(row[11]),
        }

    def fork_session(
        self,
        source_session_id: str,
        *,
        new_session_id: Optional[str] = None,
        up_to_message_index: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Fork an existing session cleanly into a new session_id without mutating the source."""
        src = self.load_session(source_session_id)
        if src is None:
            raise KeyError(f"Unknown source session_id: {source_session_id!r}")
        msgs = list(src["messages"])
        if up_to_message_index is not None:
            msgs = msgs[: max(2, int(up_to_message_index))]
        fork_id = new_session_id or f"sess-fork-{uuid.uuid4().hex[:10]}"
        meta = dict(src.get("metadata") or {})
        meta["forked_from"] = source_session_id
        self.save_session(
            session_id=fork_id,
            parent_session_id=source_session_id,
            objective=src["objective"],
            workspace=src["workspace"],
            role=src["role"],
            workflow=src["workflow"],
            status="FORKED",
            turns=src["turns"],
            messages=msgs,
            metadata=meta,
        )
        return {
            "ok": True,
            "source_session_id": source_session_id,
            "forked_session_id": fork_id,
            "message_count": len(msgs),
        }

    def list_sessions(self, *, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    """
                    SELECT session_id, parent_session_id, objective, workspace, role, workflow,
                           status, turns, created_at, updated_at
                    FROM agent_sessions ORDER BY updated_at DESC LIMIT ?
                    """,
                    (max(1, int(limit)),),
                ).fetchall()
        return [
            {
                "session_id": r[0],
                "parent_session_id": r[1],
                "objective": r[2][:160],
                "workspace": r[3],
                "role": r[4],
                "workflow": r[5],
                "status": r[6],
                "turns": int(r[7]),
                "created_at": float(r[8]),
                "updated_at": float(r[9]),
            }
            for r in rows
        ]

    def delete_session(self, session_id: str) -> bool:
        with self._lock:
            with closing(self._connect()) as conn:
                cur = conn.execute("DELETE FROM agent_sessions WHERE session_id = ?", (session_id,))
                conn.commit()
                return cur.rowcount > 0


__all__ = ["SessionConversationStore"]
