"""Module 7: Time Integrity service (wall-clock UTC vs time.monotonic_ns())."""

from __future__ import annotations

import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any

from spillware.config import Config

_CLOCK_REF_LOCK = threading.Lock()
_LAST_CLOCK_REF: dict[tuple[str, int | None, int | None], tuple[str, int]] = {}


def _db_scope_key(conn: Any) -> str:
    if getattr(conn, "dialect", "sqlite") == "postgres":
        return "postgres"
    try:
        row = conn.execute("PRAGMA database_list").fetchone()
        if row and len(row) >= 3 and row[2]:
            return str(row[2])
    except Exception:
        pass
    return str(id(conn))


def capture_timestamps() -> tuple[str, int]:
    """Capture synchronized UTC wall-clock ISO string and monotonic nanoseconds."""
    wall_utc = datetime.now(timezone.utc).isoformat()
    mono_ns = time.monotonic_ns()
    return wall_utc, mono_ns


def evaluate_time_pair(
    prev_wall_iso: str,
    prev_mono_ns: int,
    curr_wall_iso: str,
    curr_mono_ns: int,
    warning_threshold_sec: float = Config.TIME_DRIFT_WARNING_SEC,
    critical_threshold_sec: float = Config.TIME_DRIFT_CRITICAL_SEC,
) -> dict[str, Any]:
    """
    Compare two (wall_utc, monotonic_ns) pairs to detect backward jumps or clock drift.
    """
    prev_dt = datetime.fromisoformat(prev_wall_iso)
    curr_dt = datetime.fromisoformat(curr_wall_iso)
    wall_delta_sec = (curr_dt - prev_dt).total_seconds()
    mono_delta_ns = curr_mono_ns - prev_mono_ns
    mono_delta_sec = mono_delta_ns / 1_000_000_000.0

    # If monotonic counter restarted (e.g. host reboot between samples), treat mono delta as N/A
    if mono_delta_ns < 0:
        if wall_delta_sec < -0.5:
            return {
                "wall_delta_sec": round(wall_delta_sec, 4),
                "mono_delta_sec": round(mono_delta_sec, 4),
                "drift_sec": round(wall_delta_sec, 4),
                "is_anomaly": True,
                "severity": "critical",
                "explanation": (
                    f"Monotonic epoch changed (system reboot) AND wall-clock moved backward "
                    f"by {abs(wall_delta_sec):.2f}s ({prev_wall_iso} -> {curr_wall_iso})."
                ),
            }
        return {
            "wall_delta_sec": round(wall_delta_sec, 4),
            "mono_delta_sec": round(mono_delta_sec, 4),
            "drift_sec": 0.0,
            "is_anomaly": False,
            "severity": "normal",
            "explanation": (
                "Monotonic clock counter reset (consistent with system reboot or new OS session); "
                "wall-clock progressed forward normally."
            ),
        }

    drift_sec = wall_delta_sec - mono_delta_sec

    if wall_delta_sec < -0.5:
        return {
            "wall_delta_sec": round(wall_delta_sec, 4),
            "mono_delta_sec": round(mono_delta_sec, 4),
            "drift_sec": round(drift_sec, 4),
            "is_anomaly": True,
            "severity": "critical",
            "explanation": (
                f"Critical backward wall-clock jump detected: wall clock shifted {wall_delta_sec:.2f}s "
                f"while monotonic clock advanced +{mono_delta_sec:.2f}s."
            ),
        }

    abs_drift = abs(drift_sec)
    if abs_drift >= critical_threshold_sec:
        return {
            "wall_delta_sec": round(wall_delta_sec, 4),
            "mono_delta_sec": round(mono_delta_sec, 4),
            "drift_sec": round(drift_sec, 4),
            "is_anomaly": True,
            "severity": "critical",
            "explanation": (
                f"Severe clock drift/adjustment detected: wall delta ({wall_delta_sec:.2f}s) "
                f"diverged from monotonic delta ({mono_delta_sec:.2f}s) by {drift_sec:+.2f}s."
            ),
        }

    if abs_drift >= warning_threshold_sec:
        return {
            "wall_delta_sec": round(wall_delta_sec, 4),
            "mono_delta_sec": round(mono_delta_sec, 4),
            "drift_sec": round(drift_sec, 4),
            "is_anomaly": True,
            "severity": "warning",
            "explanation": (
                f"Clock skew warning: wall delta ({wall_delta_sec:.2f}s) diverged from "
                f"monotonic delta ({mono_delta_sec:.2f}s) by {drift_sec:+.2f}s (e.g., NTP sync or sleep)."
            ),
        }

    return {
        "wall_delta_sec": round(wall_delta_sec, 4),
        "mono_delta_sec": round(mono_delta_sec, 4),
        "drift_sec": round(drift_sec, 4),
        "is_anomaly": False,
        "severity": "normal",
        "explanation": (
            f"Wall-clock ({wall_delta_sec:+.2f}s) and monotonic clock ({mono_delta_sec:+.2f}s) "
            f"are consistent (drift {drift_sec:+.3f}s)."
        ),
    }


def record_time_check(
    conn: sqlite3.Connection,
    owner_id: int | None,
    session_id: int | None,
    curr_wall_iso: str | None = None,
    curr_mono_ns: int | None = None,
    warning_threshold_sec: float = Config.TIME_DRIFT_WARNING_SEC,
    critical_threshold_sec: float = Config.TIME_DRIFT_CRITICAL_SEC,
) -> dict[str, Any]:
    """
    Compare current timestamps against the previous reference point for the same session/owner.
    When clock drift is normal, only update the in-memory reference point without saving a row.
    When a suspicious jump or drift occurs, record it in time_integrity_checks and evidence_ledger.
    """
    if curr_wall_iso is None or curr_mono_ns is None:
        curr_wall_iso, curr_mono_ns = capture_timestamps()

    db_key = _db_scope_key(conn)
    prev_pair: tuple[str, int] | None = None
    with _CLOCK_REF_LOCK:
        if session_id is not None:
            prev_pair = _LAST_CLOCK_REF.get((db_key, owner_id, session_id))
        if prev_pair is None:
            prev_pair = _LAST_CLOCK_REF.get((db_key, owner_id, None))

    if prev_pair is None and session_id is not None:
        sess_row = conn.execute(
            "SELECT last_heartbeat_at, last_heartbeat_mono_ns FROM monitoring_sessions WHERE id = ?",
            (session_id,),
        ).fetchone()
        if sess_row and sess_row["last_heartbeat_at"] and sess_row["last_heartbeat_mono_ns"]:
            prev_pair = (str(sess_row["last_heartbeat_at"]), int(sess_row["last_heartbeat_mono_ns"]))

    if prev_pair is None:
        prev_row = None
        if session_id is not None:
            prev_row = conn.execute(
                "SELECT curr_wall_utc, curr_mono_ns FROM time_integrity_checks "
                "WHERE session_id = ? ORDER BY id DESC LIMIT 1",
                (session_id,),
            ).fetchone()
        if prev_row is None and owner_id is not None:
            prev_row = conn.execute(
                "SELECT curr_wall_utc, curr_mono_ns FROM time_integrity_checks "
                "WHERE owner_id = ? ORDER BY id DESC LIMIT 1",
                (owner_id,),
            ).fetchone()
        if prev_row is not None:
            prev_pair = (str(prev_row["curr_wall_utc"]), int(prev_row["curr_mono_ns"]))

    if prev_pair is None or curr_mono_ns < prev_pair[1]:
        reason_msg = (
            "Windows restarted since last check — clock baseline refreshed (not saved as an anomaly)."
            if (prev_pair is not None and curr_mono_ns < prev_pair[1])
            else "Clock baseline noted (normal checks are not saved; only suspicious clock changes are recorded)."
        )
        result = {
            "wall_delta_sec": 0.0,
            "mono_delta_sec": 0.0,
            "drift_sec": 0.0,
            "is_anomaly": False,
            "severity": "normal",
            "explanation": reason_msg,
            "recorded": False,
        }
    else:
        prev_wall, prev_mono = prev_pair
        result = evaluate_time_pair(
            prev_wall,
            prev_mono,
            curr_wall_iso,
            curr_mono_ns,
            warning_threshold_sec=warning_threshold_sec,
            critical_threshold_sec=critical_threshold_sec,
        )
        result["recorded"] = bool(result["is_anomaly"])

    with _CLOCK_REF_LOCK:
        _LAST_CLOCK_REF[(db_key, owner_id, None)] = (curr_wall_iso, curr_mono_ns)
        if session_id is not None:
            _LAST_CLOCK_REF[(db_key, owner_id, session_id)] = (curr_wall_iso, curr_mono_ns)

    if not result["is_anomaly"]:
        return result

    prev_wall, prev_mono = prev_pair  # type: ignore[misc]
    cur = conn.execute(
        """
        INSERT INTO time_integrity_checks (
            owner_id, session_id, prev_wall_utc, curr_wall_utc,
            prev_mono_ns, curr_mono_ns, wall_delta_sec, mono_delta_sec,
            drift_sec, is_anomaly, severity, explanation, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
        """,
        (
            owner_id,
            session_id,
            prev_wall,
            curr_wall_iso,
            prev_mono,
            curr_mono_ns,
            result["wall_delta_sec"],
            result["mono_delta_sec"],
            result["drift_sec"],
            result["severity"],
            result["explanation"],
            curr_wall_iso,
        ),
    )
    from spillware.services.ledger import append_ledger_entry

    append_ledger_entry(
        conn,
        owner_id=owner_id,
        record_type="time_anomaly_detected",
        record_ref_id=int(cur.lastrowid),
        payload={
            "severity": result["severity"],
            "drift_sec": result["drift_sec"],
            "wall_delta_sec": result["wall_delta_sec"],
            "mono_delta_sec": result["mono_delta_sec"],
            "explanation": result["explanation"],
        },
        wall_timestamp=curr_wall_iso,
        mono_ns=curr_mono_ns,
    )
    return result
