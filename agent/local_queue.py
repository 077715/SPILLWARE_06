"""Crash-safe local SQLite spool queue and config storage for the SPILLWARE Windows Agent."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def default_agent_state_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".spillware_agent")
    path = Path(base) / "SPILLWARE"
    path.mkdir(parents=True, exist_ok=True)
    return path


class AgentLocalStore:
    """Stores pending HTTPS upload batches and agent lifecycle timestamps locally on disk."""

    def __init__(self, state_dir: Path | str | None = None) -> None:
        self.state_dir = Path(state_dir) if state_dir else default_agent_state_dir()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / "agent_spool.db"
        self.config_path = self.state_dir / "agent_config.json"
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=20.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS pending_batches (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        endpoint TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        attempts INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS agent_meta (
                        k TEXT PRIMARY KEY,
                        v TEXT NOT NULL
                    );
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def load_config(self) -> dict[str, Any]:
        if not self.config_path.exists():
            return {}
        try:
            return json.loads(self.config_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def save_config(self, cfg: dict[str, Any]) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    def enqueue(self, endpoint: str, payload: dict[str, Any]) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "INSERT INTO pending_batches (endpoint, payload_json, attempts, created_at) VALUES (?, ?, 0, ?)",
                    (endpoint, json.dumps(payload), now_iso),
                )
                conn.commit()
                return int(cur.lastrowid)
            finally:
                conn.close()

    def list_pending(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT id, endpoint, payload_json, attempts, created_at FROM pending_batches ORDER BY id ASC LIMIT ?",
                    (limit,),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def mark_sent(self, batch_id: int) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM pending_batches WHERE id = ?", (batch_id,))
                conn.commit()
            finally:
                conn.close()

    def bump_attempt(self, batch_id: int) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("UPDATE pending_batches SET attempts = attempts + 1 WHERE id = ?", (batch_id,))
                conn.commit()
            finally:
                conn.close()

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT INTO agent_meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    (key, value),
                )
                conn.commit()
            finally:
                conn.close()

    def get_meta(self, key: str) -> str | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT v FROM agent_meta WHERE k = ?", (key,)).fetchone()
                return str(row["v"]) if row else None
            finally:
                conn.close()
