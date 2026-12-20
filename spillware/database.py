"""Dual-engine database layer supporting local SQLite (WAL) and cloud PostgreSQL."""

from __future__ import annotations

import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from flask import current_app, g

# Process-wide reentrant write lock preventing concurrent Watchdog/Flask SQLite writer contention
DB_WRITE_LOCK = threading.RLock()


class FlexRow(dict):
    """Row mapping supporting both dict-key (row['col']) and positional index (row[0]) access."""

    def __init__(self, mapping: dict[str, Any] | None = None, ordered_values: list[Any] | None = None) -> None:
        super().__init__(mapping or {})
        self._ordered = list(ordered_values) if ordered_values is not None else list(self.values())

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return self._ordered[key]
        return super().__getitem__(key)


def _wrap_row(row: Any) -> Any:
    if row is None or isinstance(row, (sqlite3.Row, FlexRow)):
        return row
    if isinstance(row, dict):
        return FlexRow(row)
    return row


def is_postgres_target(target: Path | str | None) -> bool:
    if not target:
        return False
    s = str(target).strip().lower()
    return s.startswith("postgresql://") or s.startswith("postgres://")


def _translate_qmark_sql(sql: str, has_params: bool) -> str:
    """
    Translate SQLite '?' positional placeholders to psycopg '%s' outside string literals,
    and escape literal '%' when query parameters are bound.
    """
    out: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'" and not in_dq:
            out.append(ch)
            if in_sq and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_sq = not in_sq
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            out.append(ch)
            i += 1
            continue
        if not in_sq and not in_dq:
            if ch == "?":
                out.append("%s")
                i += 1
                continue
            if ch == "%" and has_params:
                out.append("%%")
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_sql_statements(script: str) -> list[str]:
    statements: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            if in_sq and i + 1 < n and script[i + 1] == "'":
                buf.append("'")
                i += 2
                continue
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
        elif ch == ";" and not in_sq and not in_dq:
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


class CompatCursor:
    """Uniform cursor facade over sqlite3.Cursor and psycopg.Cursor."""

    def __init__(self, raw_cursor: Any, dialect: str, lastrowid: int | None = None) -> None:
        self._raw = raw_cursor
        self.dialect = dialect
        self._lastrowid = lastrowid

    @property
    def lastrowid(self) -> int | None:
        if self.dialect == "sqlite":
            return getattr(self._raw, "lastrowid", None)
        return self._lastrowid

    @property
    def rowcount(self) -> int:
        return int(getattr(self._raw, "rowcount", 0) or 0)

    def fetchone(self) -> Any:
        return _wrap_row(self._raw.fetchone())

    def fetchall(self) -> list[Any]:
        return [_wrap_row(r) for r in self._raw.fetchall()]

    def __iter__(self) -> Iterator[Any]:
        for row in self._raw:
            yield _wrap_row(row)


class CompatConnection:
    """Uniform connection facade supporting both SQLite and PostgreSQL backends."""

    def __init__(self, raw_conn: Any, dialect: str) -> None:
        self._raw = raw_conn
        self.dialect = dialect

    def execute(self, sql: str, params: Any = ()) -> CompatCursor:
        if self.dialect == "sqlite":
            cur = self._raw.execute(sql, params)
            return CompatCursor(cur, "sqlite")

        norm_params = tuple(params) if isinstance(params, (list, tuple)) else params
        pg_sql = _translate_qmark_sql(sql, has_params=bool(norm_params))
        stripped = pg_sql.strip()
        is_insert = bool(re.match(r"^INSERT\s+INTO\s+", stripped, flags=re.IGNORECASE))
        has_returning = bool(re.search(r"\bRETURNING\b", stripped, flags=re.IGNORECASE))
        lastrowid: int | None = None

        if is_insert and not has_returning:
            pg_sql_ret = stripped.rstrip(";") + " RETURNING id"
            cur = self._raw.execute(pg_sql_ret, norm_params)
            ret_row = cur.fetchone()
            if ret_row is not None:
                if isinstance(ret_row, dict):
                    lastrowid = int(ret_row.get("id")) if ret_row.get("id") is not None else None
                else:
                    lastrowid = int(ret_row[0])
            return CompatCursor(cur, "postgres", lastrowid=lastrowid)

        cur = self._raw.execute(pg_sql, norm_params)
        return CompatCursor(cur, "postgres")

    def executescript(self, script: str) -> None:
        if self.dialect == "sqlite":
            self._raw.executescript(script)
            return
        for stmt in _split_sql_statements(script):
            if stmt.upper().startswith("PRAGMA"):
                continue
            self._raw.execute(stmt)

    def commit(self) -> None:
        self._raw.commit()

    def rollback(self) -> None:
        self._raw.rollback()

    def close(self) -> None:
        self._raw.close()


_COMMON_TABLES_BODY = """
CREATE TABLE IF NOT EXISTS users (
    id {PK},
    username TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'owner')),
    approval_status TEXT NOT NULL DEFAULT 'approved' CHECK(approval_status IN ('pending', 'approved', 'rejected')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS agents (
    id {PK},
    owner_id INTEGER NOT NULL,
    agent_name TEXT NOT NULL,
    hostname TEXT,
    os_version TEXT,
    token_hash TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    previous_token_hash TEXT,
    previous_token_expires_at TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'revoked')),
    last_seen_at TEXT,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_agents_owner
    ON agents(owner_id, status);

CREATE TABLE IF NOT EXISTS agent_nonces (
    id {PK},
    agent_id INTEGER NOT NULL,
    nonce TEXT NOT NULL,
    seen_at TEXT NOT NULL,
    UNIQUE(agent_id, nonce),
    FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_agent_nonces_seen
    ON agent_nonces(seen_at);

CREATE TABLE IF NOT EXISTS monitored_targets (
    id {PK},
    owner_id INTEGER NOT NULL,
    target_path TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK(target_type IN ('file', 'folder')),
    label TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    removed_at TEXT,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_targets_owner_active
    ON monitored_targets(owner_id, is_active);

CREATE TABLE IF NOT EXISTS monitoring_sessions (
    id {PK},
    owner_id INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active', 'stopped', 'interrupted', 'error')),
    started_at TEXT NOT NULL,
    started_mono_ns {BIGINT} NOT NULL,
    stopped_at TEXT,
    stopped_mono_ns {BIGINT},
    last_heartbeat_at TEXT NOT NULL,
    last_heartbeat_mono_ns {BIGINT} NOT NULL,
    stop_reason TEXT,
    error_message TEXT,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_owner_status
    ON monitoring_sessions(owner_id, status);

CREATE TABLE IF NOT EXISTS monitoring_gaps (
    id {PK},
    owner_id INTEGER NOT NULL,
    session_id INTEGER,
    gap_type TEXT NOT NULL CHECK(gap_type IN (
        'manual_stop', 'ungraceful_shutdown', 'permission_error',
        'path_missing', 'observer_error'
    )),
    started_at TEXT NOT NULL,
    ended_at TEXT,
    duration_seconds {FLOAT},
    affected_path TEXT,
    details TEXT NOT NULL,
    recovered_at TEXT,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_gaps_owner_started
    ON monitoring_gaps(owner_id, started_at DESC);

CREATE TABLE IF NOT EXISTS file_versions (
    id {PK},
    owner_id INTEGER NOT NULL,
    target_id INTEGER NOT NULL,
    file_path TEXT NOT NULL,
    version_num INTEGER NOT NULL,
    sha256_hash TEXT NOT NULL,
    file_size {BIGINT} NOT NULL,
    captured_at TEXT NOT NULL,
    mono_ns {BIGINT} NOT NULL,
    change_type TEXT NOT NULL CHECK(change_type IN (
        'baseline', 'modified', 'created', 'renamed', 'reappeared'
    )),
    previous_hash TEXT,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (target_id) REFERENCES monitored_targets(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_versions_owner_file
    ON file_versions(owner_id, file_path, version_num DESC);

CREATE TABLE IF NOT EXISTS file_events (
    id {PK},
    owner_id INTEGER NOT NULL,
    target_id INTEGER,
    session_id INTEGER,
    event_type TEXT NOT NULL CHECK(event_type IN (
        'created', 'modified', 'deleted', 'moved',
        'baseline', 'permission_error', 'access_observed'
    )),
    file_path TEXT NOT NULL,
    dest_path TEXT,
    sha256_before TEXT,
    sha256_after TEXT,
    file_size {BIGINT},
    process_name TEXT,
    process_pid INTEGER,
    honesty_label TEXT NOT NULL CHECK(honesty_label IN (
        'Observed', 'Correlated', 'Possible', 'Confirmed'
    )),
    wall_timestamp TEXT NOT NULL,
    mono_ns {BIGINT} NOT NULL,
    time_anomaly INTEGER NOT NULL DEFAULT 0,
    time_anomaly_note TEXT,
    details TEXT,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (target_id) REFERENCES monitored_targets(id) ON DELETE SET NULL,
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_events_owner_time
    ON file_events(owner_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_events_target_time
    ON file_events(target_id, id DESC);

CREATE TABLE IF NOT EXISTS time_integrity_checks (
    id {PK},
    owner_id INTEGER,
    session_id INTEGER,
    prev_wall_utc TEXT NOT NULL,
    curr_wall_utc TEXT NOT NULL,
    prev_mono_ns {BIGINT} NOT NULL,
    curr_mono_ns {BIGINT} NOT NULL,
    wall_delta_sec {FLOAT} NOT NULL,
    mono_delta_sec {FLOAT} NOT NULL,
    drift_sec {FLOAT} NOT NULL,
    is_anomaly INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL CHECK(severity IN ('normal', 'warning', 'critical')),
    explanation TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS usb_devices (
    id {PK},
    owner_id INTEGER NOT NULL,
    session_id INTEGER,
    drive_letter TEXT,
    volume_label TEXT,
    device_name TEXT,
    serial_number TEXT,
    detection_source TEXT NOT NULL,
    connected_at TEXT NOT NULL,
    connected_mono_ns {BIGINT} NOT NULL,
    disconnected_at TEXT,
    disconnected_mono_ns {BIGINT},
    total_bytes {BIGINT},
    free_bytes {BIGINT},
    is_connected INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_usb_owner_time
    ON usb_devices(owner_id, id DESC);

CREATE TABLE IF NOT EXISTS copytrace_correlations (
    id {PK},
    owner_id INTEGER NOT NULL,
    source_target_id INTEGER,
    source_file_path TEXT NOT NULL,
    source_event_id INTEGER,
    source_sha256 TEXT,
    usb_device_id INTEGER,
    dest_file_path TEXT,
    dest_sha256 TEXT,
    hash_match INTEGER NOT NULL DEFAULT 0,
    time_delta_seconds {FLOAT},
    process_name TEXT,
    process_pid INTEGER,
    honesty_label TEXT NOT NULL CHECK(honesty_label IN (
        'Observed', 'Correlated', 'Possible', 'Confirmed'
    )),
    confidence_level TEXT NOT NULL CHECK(confidence_level IN ('High', 'Medium', 'Low')),
    confidence_explanation TEXT NOT NULL,
    supporting_evidence TEXT NOT NULL,
    limitations TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    mono_ns {BIGINT} NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (source_target_id) REFERENCES monitored_targets(id) ON DELETE SET NULL,
    FOREIGN KEY (source_event_id) REFERENCES file_events(id) ON DELETE SET NULL,
    FOREIGN KEY (usb_device_id) REFERENCES usb_devices(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_copytrace_owner_target
    ON copytrace_correlations(owner_id, source_target_id, id DESC);

CREATE TABLE IF NOT EXISTS evidence_ledger (
    id {PK},
    seq_num INTEGER NOT NULL UNIQUE,
    owner_id INTEGER,
    record_type TEXT NOT NULL,
    record_ref_id INTEGER,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    prev_chain_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    wall_timestamp TEXT NOT NULL,
    mono_ns {BIGINT} NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_ledger_seq
    ON evidence_ledger(seq_num ASC);

CREATE TABLE IF NOT EXISTS ledger_checkpoints (
    id {PK},
    checkpoint_seq INTEGER NOT NULL,
    last_ledger_seq INTEGER NOT NULL,
    last_chain_hash TEXT NOT NULL,
    record_count INTEGER NOT NULL,
    checkpoint_hash TEXT NOT NULL,
    created_by_user_id INTEGER,
    created_at TEXT NOT NULL,
    note TEXT,
    FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS report_requests (
    id {PK},
    owner_id INTEGER NOT NULL,
    target_id INTEGER NOT NULL,
    file_path TEXT NOT NULL,
    report_format TEXT NOT NULL CHECK(report_format IN ('pdf', 'html', 'both')),
    status TEXT NOT NULL CHECK(status IN ('requested', 'generating', 'generated', 'failed')),
    pdf_filename TEXT,
    html_filename TEXT,
    error_message TEXT,
    requested_at TEXT NOT NULL,
    generated_at TEXT,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (target_id) REFERENCES monitored_targets(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_reports_owner
    ON report_requests(owner_id, id DESC);

CREATE TABLE IF NOT EXISTS windows_audit_runs (
    id {PK},
    owner_id INTEGER,
    collected_by_user_id INTEGER NOT NULL,
    total_collected INTEGER NOT NULL DEFAULT 0,
    channel_statuses_json TEXT NOT NULL,
    audit_policy_note TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (collected_by_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS windows_audit_events (
    id {PK},
    owner_id INTEGER,
    collected_by_user_id INTEGER NOT NULL,
    run_id INTEGER,
    channel TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    provider TEXT,
    level TEXT NOT NULL,
    category TEXT NOT NULL CHECK(category IN (
        'file_access', 'usb_pnp', 'logon_session', 'clock_power', 'system_app'
    )),
    summary TEXT NOT NULL,
    object_path TEXT,
    account_name TEXT,
    process_name TEXT,
    computer_name TEXT,
    event_record_id {BIGINT},
    event_time_utc TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    honesty_label TEXT NOT NULL CHECK(honesty_label IN (
        'Observed', 'Correlated', 'Possible', 'Confirmed'
    )),
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (collected_by_user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (run_id) REFERENCES windows_audit_runs(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_win_audit_owner_time
    ON windows_audit_events(owner_id, event_time_utc DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_win_audit_channel
    ON windows_audit_events(channel, category);

CREATE TABLE IF NOT EXISTS login_rate_limits (
    id {PK},
    scope TEXT NOT NULL,
    rate_key TEXT NOT NULL,
    failed_count INTEGER NOT NULL DEFAULT 0,
    window_started_at TEXT NOT NULL,
    locked_until TEXT,
    last_attempt_at TEXT NOT NULL,
    UNIQUE(scope, rate_key)
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id {PK},
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_pw_reset_token_hash
    ON password_reset_tokens(token_hash);

CREATE TABLE IF NOT EXISTS owner_otp_codes (
    id {PK},
    user_id INTEGER NOT NULL,
    otp_hash TEXT NOT NULL,
    delivery_mode TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_owner_otp_user
    ON owner_otp_codes(user_id, id DESC);
"""

SCHEMA_SQL = (
    "PRAGMA foreign_keys = ON;\nPRAGMA journal_mode = WAL;\n"
    + _COMMON_TABLES_BODY.format(PK="INTEGER PRIMARY KEY AUTOINCREMENT", BIGINT="INTEGER", FLOAT="REAL")
)

SCHEMA_SQL_PG = _COMMON_TABLES_BODY.format(
    PK="SERIAL PRIMARY KEY",
    BIGINT="BIGINT",
    FLOAT="DOUBLE PRECISION",
)


def connect_db(db_target: Path | str) -> CompatConnection:
    """Open a configured SQLite or PostgreSQL connection with row mapping."""
    if is_postgres_target(db_target):
        import psycopg
        from psycopg.rows import dict_row

        raw = psycopg.connect(str(db_target), row_factory=dict_row, connect_timeout=15)
        return CompatConnection(raw, "postgres")

    path = Path(db_target)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw_sqlite = sqlite3.connect(str(path), timeout=30.0, check_same_thread=False)
    raw_sqlite.row_factory = sqlite3.Row
    raw_sqlite.execute("PRAGMA foreign_keys = ON;")
    raw_sqlite.execute("PRAGMA journal_mode = WAL;")
    raw_sqlite.execute("PRAGMA synchronous = NORMAL;")
    raw_sqlite.execute("PRAGMA busy_timeout = 30000;")
    return CompatConnection(raw_sqlite, "sqlite")


def init_db(db_target: Path | str) -> None:
    """Create all tables and indices if they do not exist, and apply safe column migrations."""
    conn = connect_db(db_target)
    try:
        if conn.dialect == "postgres":
            conn.executescript(SCHEMA_SQL_PG)
            conn.commit()
            return

        conn.executescript(SCHEMA_SQL)
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "approval_status" not in cols:
            conn.execute(
                "ALTER TABLE users ADD COLUMN approval_status TEXT NOT NULL DEFAULT 'approved' "
                "CHECK(approval_status IN ('pending', 'approved', 'rejected'))"
            )
        conn.commit()
    finally:
        conn.close()


def get_configured_db_target(app_obj: Any | None = None) -> Path | str:
    """Return the configured PostgreSQL DSN or SQLite Path for the active Flask app."""
    target_app = app_obj or current_app
    url = (target_app.config.get("DATABASE_URL") or "").strip()
    if url:
        return url
    return Path(target_app.config["DATABASE_PATH"])


def get_db() -> CompatConnection:
    """Get per-request database connection stored on Flask g."""
    if "db" not in g:
        g.db = connect_db(get_configured_db_target())
    return g.db


def close_db(_exc: BaseException | None = None) -> None:
    """Close per-request database connection if opened."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


@contextmanager
def db_transaction(db_target: Path | str) -> Iterator[CompatConnection]:
    """Thread-safe serialized write transaction context manager for background services and handlers."""
    if is_postgres_target(db_target):
        conn = connect_db(db_target)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return

    with DB_WRITE_LOCK:
        conn = connect_db(db_target)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
