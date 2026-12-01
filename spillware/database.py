"""SQLite database connection management, schema initialization, and helpers."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from flask import current_app, g

# Process-wide reentrant write lock preventing concurrent Watchdog/Flask SQLite writer contention
DB_WRITE_LOCK = threading.RLock()


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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

CREATE TABLE IF NOT EXISTS monitored_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active', 'stopped', 'interrupted', 'error')),
    started_at TEXT NOT NULL,
    started_mono_ns INTEGER NOT NULL,
    stopped_at TEXT,
    stopped_mono_ns INTEGER,
    last_heartbeat_at TEXT NOT NULL,
    last_heartbeat_mono_ns INTEGER NOT NULL,
    stop_reason TEXT,
    error_message TEXT,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_owner_status
    ON monitoring_sessions(owner_id, status);

CREATE TABLE IF NOT EXISTS monitoring_gaps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    session_id INTEGER,
    gap_type TEXT NOT NULL CHECK(gap_type IN (
        'manual_stop', 'ungraceful_shutdown', 'permission_error',
        'path_missing', 'observer_error'
    )),
    started_at TEXT NOT NULL,
    ended_at TEXT,
    duration_seconds REAL,
    affected_path TEXT,
    details TEXT NOT NULL,
    recovered_at TEXT,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_gaps_owner_started
    ON monitoring_gaps(owner_id, started_at DESC);

CREATE TABLE IF NOT EXISTS file_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    target_id INTEGER NOT NULL,
    file_path TEXT NOT NULL,
    version_num INTEGER NOT NULL,
    sha256_hash TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    captured_at TEXT NOT NULL,
    mono_ns INTEGER NOT NULL,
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
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    file_size INTEGER,
    process_name TEXT,
    process_pid INTEGER,
    honesty_label TEXT NOT NULL CHECK(honesty_label IN (
        'Observed', 'Correlated', 'Possible', 'Confirmed'
    )),
    wall_timestamp TEXT NOT NULL,
    mono_ns INTEGER NOT NULL,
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
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER,
    session_id INTEGER,
    prev_wall_utc TEXT NOT NULL,
    curr_wall_utc TEXT NOT NULL,
    prev_mono_ns INTEGER NOT NULL,
    curr_mono_ns INTEGER NOT NULL,
    wall_delta_sec REAL NOT NULL,
    mono_delta_sec REAL NOT NULL,
    drift_sec REAL NOT NULL,
    is_anomaly INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL CHECK(severity IN ('normal', 'warning', 'critical')),
    explanation TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS usb_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    session_id INTEGER,
    drive_letter TEXT,
    volume_label TEXT,
    device_name TEXT,
    serial_number TEXT,
    detection_source TEXT NOT NULL,
    connected_at TEXT NOT NULL,
    connected_mono_ns INTEGER NOT NULL,
    disconnected_at TEXT,
    disconnected_mono_ns INTEGER,
    total_bytes INTEGER,
    free_bytes INTEGER,
    is_connected INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_usb_owner_time
    ON usb_devices(owner_id, id DESC);

CREATE TABLE IF NOT EXISTS copytrace_correlations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    source_target_id INTEGER,
    source_file_path TEXT NOT NULL,
    source_event_id INTEGER,
    source_sha256 TEXT,
    usb_device_id INTEGER,
    dest_file_path TEXT,
    dest_sha256 TEXT,
    hash_match INTEGER NOT NULL DEFAULT 0,
    time_delta_seconds REAL,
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
    mono_ns INTEGER NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (source_target_id) REFERENCES monitored_targets(id) ON DELETE SET NULL,
    FOREIGN KEY (source_event_id) REFERENCES file_events(id) ON DELETE SET NULL,
    FOREIGN KEY (usb_device_id) REFERENCES usb_devices(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_copytrace_owner_target
    ON copytrace_correlations(owner_id, source_target_id, id DESC);

CREATE TABLE IF NOT EXISTS evidence_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seq_num INTEGER NOT NULL UNIQUE,
    owner_id INTEGER,
    record_type TEXT NOT NULL,
    record_ref_id INTEGER,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    prev_chain_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    wall_timestamp TEXT NOT NULL,
    mono_ns INTEGER NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_ledger_seq
    ON evidence_ledger(seq_num ASC);

CREATE TABLE IF NOT EXISTS ledger_checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    event_record_id INTEGER,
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
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    rate_key TEXT NOT NULL,
    failed_count INTEGER NOT NULL DEFAULT 0,
    window_started_at TEXT NOT NULL,
    locked_until TEXT,
    last_attempt_at TEXT NOT NULL,
    UNIQUE(scope, rate_key)
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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


def connect_db(db_path: Path | str) -> sqlite3.Connection:
    """Open a configured SQLite connection with row_factory and foreign keys."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    return conn


def init_db(db_path: Path | str) -> None:
    """Create all tables and indices if they do not exist, and apply safe column migrations."""
    conn = connect_db(db_path)
    try:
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


def get_db() -> sqlite3.Connection:
    """Get per-request SQLite connection stored on Flask g."""
    if "db" not in g:
        g.db = connect_db(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_exc: BaseException | None = None) -> None:
    """Close per-request SQLite connection if opened."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


@contextmanager
def db_transaction(db_path: Path | str) -> Iterator[sqlite3.Connection]:
    """Thread-safe serialized write transaction context manager for background services and handlers."""
    with DB_WRITE_LOCK:
        conn = connect_db(db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
