"""HTTPS Agent Ingestion & Synchronization API for standalone Windows Monitoring Agents."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable

from flask import Blueprint, current_app, g, jsonify, request

from spillware.config import Config
from spillware.database import get_db
from spillware.services.integrity import record_file_version
from spillware.services.ledger import append_ledger_entry
from spillware.services.time_integrity import capture_timestamps, record_time_check

agent_api_bp = Blueprint("agent_api", __name__, url_prefix="/api/agent")

VALID_HONESTY = {"Observed", "Correlated", "Possible", "Confirmed"}
VALID_EVENT_TYPES = {
    "created",
    "modified",
    "deleted",
    "moved",
    "baseline",
    "permission_error",
    "access_observed",
}
VALID_CHANGE_TYPES = {"baseline", "modified", "created", "renamed", "reappeared"}
VALID_GAP_TYPES = {
    "manual_stop",
    "ungraceful_shutdown",
    "permission_error",
    "path_missing",
    "observer_error",
}


def generate_agent_token() -> tuple[str, str, str]:
    """Generate (raw_token, sha256_hash, prefix) for a new or rotated Windows Agent."""
    raw = "spw_" + secrets.token_urlsafe(32)
    tok_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return raw, tok_hash, raw[:10]


def _parse_agent_timestamp(raw_ts: str) -> datetime | None:
    cleaned = (raw_ts or "").strip()
    if not cleaned:
        return None
    try:
        if cleaned.replace(".", "", 1).isdigit():
            return datetime.fromtimestamp(float(cleaned), tz=timezone.utc)
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (ValueError, OSError):
        return None


def _agent_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """
    Authenticate Windows Agent requests via:
    - Authorization: Bearer <agent_token>
    - X-Agent-Timestamp: UTC epoch or ISO timestamp within AGENT_REPLAY_WINDOW_SEC
    - X-Agent-Nonce: unique per-request nonce (replay protected via agent_nonces)
    - X-Agent-Signature: optional HMAC-SHA256(token_hash, f"{ts}.{nonce}.{sha256(body)}")
    """

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        auth_hdr = (request.headers.get("Authorization") or "").strip()
        if not auth_hdr.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Bearer token."}), 401
        raw_token = auth_hdr[7:].strip()
        if len(raw_token) < 20:
            return jsonify({"error": "Invalid agent token format."}), 401

        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        ts_hdr = (request.headers.get("X-Agent-Timestamp") or "").strip()
        nonce_hdr = (request.headers.get("X-Agent-Nonce") or "").strip()

        req_dt = _parse_agent_timestamp(ts_hdr)
        if req_dt is None:
            return jsonify({"error": "Missing or invalid X-Agent-Timestamp header."}), 401

        now_utc = datetime.now(timezone.utc)
        skew = abs((now_utc - req_dt).total_seconds())
        if skew > int(current_app.config.get("AGENT_REPLAY_WINDOW_SEC", Config.AGENT_REPLAY_WINDOW_SEC)):
            return jsonify({"error": "Request timestamp outside allowed replay window."}), 401

        if len(nonce_hdr) < 8 or len(nonce_hdr) > 128:
            return jsonify({"error": "Missing or invalid X-Agent-Nonce header."}), 401

        db = get_db()
        agent = db.execute(
            "SELECT a.*, u.role AS owner_role, u.approval_status, u.is_active AS user_is_active "
            "FROM agents a JOIN users u ON u.id = a.owner_id "
            "WHERE a.token_hash = ? OR a.previous_token_hash = ?",
            (token_hash, token_hash),
        ).fetchone()
        if agent is None:
            return jsonify({"error": "Unknown agent token."}), 401

        agent_dict = dict(agent)
        # Validate grace window when matching previous rotated token
        if agent_dict["token_hash"] != token_hash:
            exp_raw = agent_dict.get("previous_token_expires_at")
            exp_dt = _parse_agent_timestamp(exp_raw or "")
            if exp_dt is None or exp_dt <= now_utc:
                return jsonify({"error": "Rotated agent token has expired."}), 401

        if agent_dict["status"] != "active":
            return jsonify({"error": "Agent has been revoked."}), 403
        if (
            agent_dict["owner_role"] != "owner"
            or agent_dict["approval_status"] != "approved"
            or not agent_dict["user_is_active"]
        ):
            return jsonify({"error": "Agent owner account is not approved or active."}), 403

        # Verify optional HMAC-SHA256 payload binding signature
        sig_hdr = (request.headers.get("X-Agent-Signature") or "").strip().lower()
        if sig_hdr:
            body_sha = hashlib.sha256(request.get_data(cache=True) or b"").hexdigest()
            msg = f"{ts_hdr}.{nonce_hdr}.{body_sha}".encode("utf-8")
            expected = hmac.new(token_hash.encode("utf-8"), msg, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig_hdr, expected):
                return jsonify({"error": "Invalid X-Agent-Signature payload digest."}), 401

        # Replay check using (agent_id, nonce)
        dup = db.execute(
            "SELECT id FROM agent_nonces WHERE agent_id = ? AND nonce = ?",
            (agent_dict["id"], nonce_hdr),
        ).fetchone()
        if dup is not None:
            return jsonify({"error": "Replay rejected: duplicate X-Agent-Nonce."}), 409

        now_iso = now_utc.isoformat()
        cutoff_iso = (now_utc - timedelta(minutes=15)).isoformat()
        db.execute("DELETE FROM agent_nonces WHERE seen_at < ?", (cutoff_iso,))
        db.execute(
            "INSERT INTO agent_nonces (agent_id, nonce, seen_at) VALUES (?, ?, ?)",
            (agent_dict["id"], nonce_hdr, now_iso),
        )
        db.commit()

        g.current_agent = agent_dict
        return fn(*args, **kwargs)

    return wrapper


def _ensure_target(db: Any, owner_id: int, path_str: str, target_type: str = "folder", label: str | None = None, wall_ts: str = "") -> int:
    row = db.execute(
        "SELECT id FROM monitored_targets WHERE owner_id = ? AND target_path = ? AND is_active = 1",
        (owner_id, path_str),
    ).fetchone()
    if row is not None:
        return int(row["id"])
    ttype = target_type if target_type in ("file", "folder") else "folder"
    cur = db.execute(
        "INSERT INTO monitored_targets (owner_id, target_path, target_type, label, is_active, created_at) "
        "VALUES (?, ?, ?, ?, 1, ?)",
        (owner_id, path_str, ttype, label or path_str.split("\\")[-1] or path_str, wall_ts),
    )
    return int(cur.lastrowid)


def _get_or_start_agent_session(db: Any, owner_id: int, wall_ts: str, mono_ns: int) -> int:
    sess = db.execute(
        "SELECT id FROM monitoring_sessions WHERE owner_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1",
        (owner_id,),
    ).fetchone()
    if sess is not None:
        return int(sess["id"])
    cur = db.execute(
        """
        INSERT INTO monitoring_sessions (
            owner_id, status, started_at, started_mono_ns,
            last_heartbeat_at, last_heartbeat_mono_ns
        ) VALUES (?, 'active', ?, ?, ?, ?)
        """,
        (owner_id, wall_ts, mono_ns, wall_ts, mono_ns),
    )
    sess_id = int(cur.lastrowid)
    append_ledger_entry(
        db,
        owner_id=owner_id,
        record_type="agent_monitoring_started",
        record_ref_id=sess_id,
        payload={"session_id": sess_id, "source": "windows_agent"},
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )
    return sess_id


@agent_api_bp.route("/heartbeat", methods=["POST"])
@_agent_required
def agent_heartbeat():
    agent = g.current_agent
    owner_id = int(agent["owner_id"])
    data = request.get_json(silent=True) or {}
    db = get_db()
    wall_ts, mono_ns = capture_timestamps()

    hostname = (str(data.get("hostname") or agent.get("hostname") or ""))[:120]
    os_ver = (str(data.get("os_version") or agent.get("os_version") or ""))[:120]
    monitoring_active = bool(data.get("monitoring_active", True))
    agent_mono_ns = int(data.get("mono_ns") or mono_ns)
    agent_wall_iso = str(data.get("wall_timestamp") or wall_ts)

    db.execute(
        "UPDATE agents SET hostname = ?, os_version = ?, last_seen_at = ? WHERE id = ?",
        (hostname, os_ver, wall_ts, agent["id"]),
    )

    session_id = None
    if monitoring_active:
        session_id = _get_or_start_agent_session(db, owner_id, wall_ts, agent_mono_ns)
        db.execute(
            "UPDATE monitoring_sessions SET last_heartbeat_at = ?, last_heartbeat_mono_ns = ? WHERE id = ?",
            (wall_ts, agent_mono_ns, session_id),
        )
    else:
        active = db.execute(
            "SELECT id FROM monitoring_sessions WHERE owner_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1",
            (owner_id,),
        ).fetchone()
        if active is not None:
            db.execute(
                "UPDATE monitoring_sessions SET status = 'stopped', stopped_at = ?, stopped_mono_ns = ?, stop_reason = ? WHERE id = ?",
                (wall_ts, agent_mono_ns, str(data.get("stop_reason") or "Stopped by Windows Agent"), active["id"]),
            )

    # Record host clock check anomalies if reported
    time_anomaly = None
    if data.get("check_time", True):
        chk = record_time_check(
            db,
            owner_id=owner_id,
            session_id=session_id,
            curr_wall_iso=agent_wall_iso,
            curr_mono_ns=agent_mono_ns,
        )
        if chk.get("is_anomaly"):
            time_anomaly = chk

    targets = [
        dict(r)
        for r in db.execute(
            "SELECT id, target_path, target_type, label FROM monitored_targets WHERE owner_id = ? AND is_active = 1 ORDER BY id ASC",
            (owner_id,),
        ).fetchall()
    ]
    db.commit()

    return jsonify({
        "ok": True,
        "agent_id": int(agent["id"]),
        "owner_id": owner_id,
        "session_id": session_id,
        "server_time_utc": wall_ts,
        "targets": targets,
        "time_anomaly": time_anomaly,
    })


@agent_api_bp.route("/rotate-token", methods=["POST"])
@_agent_required
def agent_rotate_token():
    agent = g.current_agent
    owner_id = int(agent["owner_id"])
    db = get_db()
    wall_ts, mono_ns = capture_timestamps()
    grace_until = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()

    raw_new, new_hash, new_prefix = generate_agent_token()
    db.execute(
        """
        UPDATE agents
        SET previous_token_hash = ?, previous_token_expires_at = ?,
            token_hash = ?, token_prefix = ?, last_seen_at = ?
        WHERE id = ?
        """,
        (agent["token_hash"], grace_until, new_hash, new_prefix, wall_ts, agent["id"]),
    )
    append_ledger_entry(
        db,
        owner_id=owner_id,
        record_type="agent_token_rotated",
        record_ref_id=int(agent["id"]),
        payload={"agent_id": int(agent["id"]), "new_prefix": new_prefix},
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )
    db.commit()
    return jsonify({"ok": True, "token": raw_new, "token_prefix": new_prefix, "previous_valid_until": grace_until})


@agent_api_bp.route("/events", methods=["POST"])
@_agent_required
def agent_ingest_events():
    agent = g.current_agent
    owner_id = int(agent["owner_id"])
    data = request.get_json(silent=True) or {}
    db = get_db()
    wall_ts, mono_ns = capture_timestamps()

    db.execute("UPDATE agents SET last_seen_at = ? WHERE id = ?", (wall_ts, agent["id"]))
    session_id = _get_or_start_agent_session(db, owner_id, wall_ts, mono_ns)

    # Register any targets reported by the agent (ownership enforced from authenticated agent)
    target_map: dict[str, int] = {}
    for tgt in data.get("targets") or []:
        tpath = str(tgt.get("target_path") or "").strip()
        if not tpath:
            continue
        tid = _ensure_target(
            db,
            owner_id,
            tpath,
            target_type=str(tgt.get("target_type") or "folder"),
            label=str(tgt.get("label") or "") or None,
            wall_ts=wall_ts,
        )
        target_map[tpath] = tid

    # Store synced file_events + versions
    stored_events = 0
    for ev in (data.get("events") or [])[:500]:
        ev_type = str(ev.get("event_type") or "modified")
        if ev_type not in VALID_EVENT_TYPES:
            ev_type = "modified"
        honesty = str(ev.get("honesty_label") or "Observed")
        if honesty not in VALID_HONESTY:
            honesty = "Observed"

        fpath = str(ev.get("file_path") or "").strip()
        if not fpath:
            continue
        tpath = str(ev.get("target_path") or "").strip()
        tid = target_map.get(tpath)
        if tid is None and tpath:
            tid = _ensure_target(db, owner_id, tpath, "folder", wall_ts=wall_ts)
            target_map[tpath] = tid

        ev_wall = str(ev.get("wall_timestamp") or wall_ts)
        ev_mono = int(ev.get("mono_ns") or mono_ns)
        sha_before = ev.get("sha256_before")
        sha_after = ev.get("sha256_after")
        fsize = ev.get("file_size")

        if tid is not None and sha_after and fsize is not None and ev_type in ("baseline", "created", "modified", "moved"):
            v_change = str(ev.get("change_type") or ("baseline" if ev_type == "baseline" else ("created" if ev_type == "created" else "modified")))
            if v_change not in VALID_CHANGE_TYPES:
                v_change = "modified"
            record_file_version(
                db,
                owner_id=owner_id,
                target_id=tid,
                file_path=fpath,
                sha256_hash=str(sha_after),
                file_size=int(fsize),
                change_type=v_change,
                wall_timestamp=ev_wall,
                mono_ns=ev_mono,
            )

        cur = db.execute(
            """
            INSERT INTO file_events (
                owner_id, target_id, session_id, event_type,
                file_path, dest_path, sha256_before, sha256_after,
                file_size, process_name, process_pid, honesty_label,
                wall_timestamp, mono_ns, time_anomaly, time_anomaly_note, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                owner_id,
                tid,
                session_id,
                ev_type,
                fpath,
                ev.get("dest_path"),
                sha_before,
                sha_after,
                int(fsize) if fsize is not None else None,
                ev.get("process_name"),
                int(ev["process_pid"]) if ev.get("process_pid") is not None else None,
                honesty,
                ev_wall,
                ev_mono,
                1 if ev.get("time_anomaly") else 0,
                ev.get("time_anomaly_note"),
                str(ev.get("details") or f"Synced from Windows Agent '{agent['agent_name']}'."),
            ),
        )
        ev_id = int(cur.lastrowid)
        append_ledger_entry(
            db,
            owner_id=owner_id,
            record_type=f"agent_file_event_{ev_type}",
            record_ref_id=ev_id,
            payload={
                "agent_id": int(agent["id"]),
                "event_type": ev_type,
                "file_path": fpath,
                "sha256_after": sha_after,
                "honesty_label": honesty,
            },
            wall_timestamp=ev_wall,
            mono_ns=ev_mono,
        )
        stored_events += 1

    # Store monitoring gaps reported by the agent
    stored_gaps = 0
    for gap in (data.get("gaps") or [])[:100]:
        gtype = str(gap.get("gap_type") or "ungraceful_shutdown")
        if gtype not in VALID_GAP_TYPES:
            gtype = "ungraceful_shutdown"
        g_cur = db.execute(
            """
            INSERT INTO monitoring_gaps (
                owner_id, session_id, gap_type, started_at, ended_at,
                duration_seconds, affected_path, details, recovered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                owner_id,
                session_id,
                gtype,
                str(gap.get("started_at") or wall_ts),
                gap.get("ended_at"),
                float(gap["duration_seconds"]) if gap.get("duration_seconds") is not None else None,
                gap.get("affected_path"),
                str(gap.get("details") or "Monitoring gap reported by Windows Agent."),
                gap.get("recovered_at") or wall_ts,
            ),
        )
        append_ledger_entry(
            db,
            owner_id=owner_id,
            record_type="agent_monitoring_gap",
            record_ref_id=int(g_cur.lastrowid),
            payload={"gap_type": gtype, "details": gap.get("details")},
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )
        stored_gaps += 1

    db.commit()
    return jsonify({
        "ok": True,
        "stored_events": stored_events,
        "stored_gaps": stored_gaps,
        "session_id": session_id,
    }), 201


@agent_api_bp.route("/usb", methods=["POST"])
@_agent_required
def agent_ingest_usb():
    agent = g.current_agent
    owner_id = int(agent["owner_id"])
    data = request.get_json(silent=True) or {}
    db = get_db()
    wall_ts, mono_ns = capture_timestamps()
    session_id = _get_or_start_agent_session(db, owner_id, wall_ts, mono_ns)

    usb_id_by_letter: dict[str, int] = {}
    stored_usb = 0
    for d in (data.get("usb_devices") or [])[:50]:
        letter = str(d.get("drive_letter") or "").strip()
        is_conn = 1 if d.get("is_connected", True) else 0
        if not is_conn and letter:
            db.execute(
                "UPDATE usb_devices SET is_connected = 0, disconnected_at = ?, disconnected_mono_ns = ? "
                "WHERE owner_id = ? AND drive_letter = ? AND is_connected = 1",
                (str(d.get("disconnected_at") or wall_ts), int(d.get("disconnected_mono_ns") or mono_ns), owner_id, letter),
            )
            continue

        existing = db.execute(
            "SELECT id FROM usb_devices WHERE owner_id = ? AND drive_letter = ? AND is_connected = 1 ORDER BY id DESC LIMIT 1",
            (owner_id, letter),
        ).fetchone()
        if existing is not None:
            usb_id_by_letter[letter] = int(existing["id"])
            continue

        cur = db.execute(
            """
            INSERT INTO usb_devices (
                owner_id, session_id, drive_letter, volume_label, device_name,
                serial_number, detection_source, connected_at, connected_mono_ns,
                total_bytes, free_bytes, is_connected
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                owner_id,
                session_id,
                letter,
                d.get("volume_label"),
                d.get("device_name"),
                d.get("serial_number"),
                str(d.get("detection_source") or "windows_agent"),
                str(d.get("connected_at") or wall_ts),
                int(d.get("connected_mono_ns") or mono_ns),
                int(d["total_bytes"]) if d.get("total_bytes") is not None else None,
                int(d["free_bytes"]) if d.get("free_bytes") is not None else None,
            ),
        )
        uid = int(cur.lastrowid)
        usb_id_by_letter[letter] = uid
        append_ledger_entry(
            db,
            owner_id=owner_id,
            record_type="agent_usb_connected",
            record_ref_id=uid,
            payload={"drive_letter": letter, "device_name": d.get("device_name")},
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )
        stored_usb += 1

    stored_corr = 0
    for c in (data.get("correlations") or [])[:100]:
        honesty = str(c.get("honesty_label") or "Possible")
        if honesty not in VALID_HONESTY:
            honesty = "Possible"
        conf = str(c.get("confidence_level") or "Medium")
        if conf not in ("High", "Medium", "Low"):
            conf = "Medium"
        src_path = str(c.get("source_file_path") or "").strip()
        dest_path = str(c.get("dest_file_path") or "").strip()
        if not src_path or not dest_path:
            continue

        tpath = str(c.get("source_target_path") or "").strip()
        tid = None
        if tpath:
            row = db.execute(
                "SELECT id FROM monitored_targets WHERE owner_id = ? AND target_path = ? ORDER BY id DESC LIMIT 1",
                (owner_id, tpath),
            ).fetchone()
            tid = int(row["id"]) if row else None

        usb_id = usb_id_by_letter.get(str(c.get("drive_letter") or "").strip())
        cur = db.execute(
            """
            INSERT INTO copytrace_correlations (
                owner_id, source_target_id, source_file_path, source_sha256,
                usb_device_id, dest_file_path, dest_sha256, hash_match,
                time_delta_seconds, process_name, process_pid, honesty_label,
                confidence_level, confidence_explanation, supporting_evidence,
                limitations, detected_at, mono_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                owner_id,
                tid,
                src_path,
                c.get("source_sha256"),
                usb_id,
                dest_path,
                c.get("dest_sha256"),
                1 if c.get("hash_match") else 0,
                float(c["time_delta_seconds"]) if c.get("time_delta_seconds") is not None else None,
                c.get("process_name"),
                int(c["process_pid"]) if c.get("process_pid") is not None else None,
                honesty,
                conf,
                str(c.get("confidence_explanation") or "SHA-256 copy correlation reported by Windows Agent."),
                str(c.get("supporting_evidence") or "Exact SHA-256 match between monitored source and USB copy."),
                str(c.get("limitations") or "Agent-observed file digest match cannot prove physical operator intent alone."),
                str(c.get("detected_at") or wall_ts),
                int(c.get("mono_ns") or mono_ns),
            ),
        )
        append_ledger_entry(
            db,
            owner_id=owner_id,
            record_type="agent_copytrace_match",
            record_ref_id=int(cur.lastrowid),
            payload={"source_file_path": src_path, "dest_file_path": dest_path, "honesty_label": honesty},
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )
        stored_corr += 1

    db.commit()
    return jsonify({"ok": True, "stored_usb": stored_usb, "stored_correlations": stored_corr}), 201


@agent_api_bp.route("/audit", methods=["POST"])
@_agent_required
def agent_ingest_audit():
    agent = g.current_agent
    owner_id = int(agent["owner_id"])
    data = request.get_json(silent=True) or {}
    db = get_db()
    wall_ts, mono_ns = capture_timestamps()

    events_in = (data.get("events") or [])[:200]
    channel_statuses = data.get("channel_statuses") or []
    policy_note = str(data.get("audit_policy_note") or "Synced from SPILLWARE Windows Agent.")

    cur_run = db.execute(
        """
        INSERT INTO windows_audit_runs (
            owner_id, collected_by_user_id, total_collected,
            channel_statuses_json, audit_policy_note, collected_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (owner_id, owner_id, len(events_in), json.dumps(channel_statuses), policy_note, wall_ts),
    )
    run_id = int(cur_run.lastrowid)

    new_events = 0
    valid_cats = {"file_access", "usb_pnp", "logon_session", "clock_power", "system_app"}
    for ev in events_in:
        channel = str(ev.get("channel") or "System")
        cat = str(ev.get("category") or "system_app")
        if cat not in valid_cats:
            cat = "system_app"
        rec_id = ev.get("event_record_id")
        ev_time = str(ev.get("event_time_utc") or wall_ts)

        if rec_id is not None:
            dup = db.execute(
                "SELECT id FROM windows_audit_events WHERE owner_id = ? AND channel = ? AND event_record_id = ?",
                (owner_id, channel, int(rec_id)),
            ).fetchone()
            if dup is not None:
                continue

        db.execute(
            """
            INSERT INTO windows_audit_events (
                owner_id, collected_by_user_id, run_id, channel, event_id,
                provider, level, category, summary, object_path,
                account_name, process_name, computer_name, event_record_id,
                event_time_utc, collected_at, honesty_label
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Observed')
            """,
            (
                owner_id,
                owner_id,
                run_id,
                channel,
                int(ev.get("event_id") or 0),
                str(ev.get("provider") or ""),
                str(ev.get("level") or "Information"),
                cat,
                str(ev.get("summary") or "Windows event observed"),
                ev.get("object_path"),
                ev.get("account_name"),
                ev.get("process_name"),
                ev.get("computer_name"),
                int(rec_id) if rec_id is not None else None,
                ev_time,
                wall_ts,
            ),
        )
        new_events += 1

    append_ledger_entry(
        db,
        owner_id=owner_id,
        record_type="agent_windows_audit_collected",
        record_ref_id=run_id,
        payload={"agent_id": int(agent["id"]), "new_events": new_events},
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )
    db.commit()
    return jsonify({"ok": True, "run_id": run_id, "new_events": new_events}), 201
