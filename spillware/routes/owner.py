"""File Owner routes: Dashboard, Monitoring, Investigation & LeakPath, Ledger, and Reports."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from spillware.config import Config
from spillware.database import close_db, db_transaction, get_configured_db_target, get_db
from spillware.routes.agent_api import generate_agent_token
from spillware.security import (
    get_owned_target_or_404,
    normalize_safe_path,
    role_required,
    validate_cloud_windows_path,
)
from spillware.services.copytrace import build_incident_graph, run_copytrace_for_owner
from spillware.services.integrity import (
    compare_version_pair,
    compute_file_sha256,
    get_file_version_history,
    record_file_version,
)
from spillware.services.leakpath import build_leakpath_timeline
from spillware.services.ledger import append_ledger_entry, create_checkpoint, verify_ledger
from spillware.services.monitoring import capture_target_snapshot
from spillware.services.reporting import build_report_download_bytes, create_and_generate_report
from spillware.services.audit_collector import collect_windows_audit, get_audit_dashboard_data
from spillware.services.time_integrity import capture_timestamps, record_time_check
from spillware.services.usb_detector import detect_connected_usb_drives

owner_bp = Blueprint("owner", __name__, url_prefix="/owner")


@owner_bp.route("/dashboard")
@role_required("owner")
def dashboard():
    db = get_db()
    owner_id = int(g.current_user["id"])
    mgr = current_app.extensions["monitoring_manager"]
    is_active = mgr.is_owner_active(owner_id)

    targets = [
        dict(r)
        for r in db.execute(
            """
            SELECT mt.*,
                   (SELECT COUNT(*) FROM file_versions fv WHERE fv.target_id = mt.id) AS version_count,
                   (SELECT COUNT(*) FROM file_events fe WHERE fe.target_id = mt.id) AS event_count,
                   (SELECT fv.sha256_hash FROM file_versions fv WHERE fv.target_id = mt.id ORDER BY fv.id DESC LIMIT 1) AS latest_sha256
            FROM monitored_targets mt
            WHERE mt.owner_id = ? AND mt.is_active = 1
            ORDER BY mt.id DESC
            """,
            (owner_id,),
        ).fetchall()
    ]
    recent_events = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM file_events WHERE owner_id = ? ORDER BY id DESC LIMIT 20",
            (owner_id,),
        ).fetchall()
    ]
    recent_alerts = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM file_events WHERE owner_id = ? AND event_type != 'baseline' "
            "ORDER BY id DESC LIMIT 5",
            (owner_id,),
        ).fetchall()
    ]
    breakdown_rows = db.execute(
        "SELECT event_type, COUNT(*) AS cnt FROM file_events WHERE owner_id = ? GROUP BY event_type",
        (owner_id,),
    ).fetchall()
    event_breakdown = {r["event_type"]: int(r["cnt"]) for r in breakdown_rows}
    latest_session = db.execute(
        "SELECT * FROM monitoring_sessions WHERE owner_id = ? ORDER BY id DESC LIMIT 1",
        (owner_id,),
    ).fetchone()
    open_gaps_count = int(
        db.execute(
            "SELECT COUNT(*) FROM monitoring_gaps WHERE owner_id = ? AND ended_at IS NULL",
            (owner_id,),
        ).fetchone()[0]
    )
    correlations_count = int(
        db.execute(
            "SELECT COUNT(*) FROM copytrace_correlations WHERE owner_id = ?",
            (owner_id,),
        ).fetchone()[0]
    )
    recent_clock_alerts = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM time_integrity_checks WHERE owner_id = ? AND is_anomaly = 1 ORDER BY id DESC LIMIT 3",
            (owner_id,),
        ).fetchall()
    ]
    agents = [
        dict(r)
        for r in db.execute(
            "SELECT id, agent_name, hostname, os_version, token_prefix, status, last_seen_at, created_at "
            "FROM agents WHERE owner_id = ? ORDER BY id DESC",
            (owner_id,),
        ).fetchall()
    ]
    if current_app.config.get("SPILLWARE_MODE") == "cloud":
        usb_drives = [
            dict(r)
            for r in db.execute(
                "SELECT * FROM usb_devices WHERE owner_id = ? AND is_connected = 1 ORDER BY id DESC",
                (owner_id,),
            ).fetchall()
        ]
        usb_notes = (
            ["Cloud Mode active: pair and run the SPILLWARE Windows Agent to stream local USB & file telemetry."]
            if not usb_drives
            else []
        )
    else:
        usb_drives, usb_notes = detect_connected_usb_drives()

    return render_template(
        "owner/dashboard.html",
        targets=targets,
        agents=agents,
        new_agent_token=session.pop("new_agent_token_once", None),
        recent_events=recent_events,
        recent_alerts=recent_alerts,
        recent_clock_alerts=recent_clock_alerts,
        event_breakdown=event_breakdown,
        is_monitoring_active=is_active,
        latest_session=dict(latest_session) if latest_session else None,
        open_gaps_count=open_gaps_count,
        correlations_count=correlations_count,
        connected_usb_drives=usb_drives,
        usb_notes=usb_notes,
    )


@owner_bp.route("/targets/add", methods=["POST"])
@role_required("owner")
def add_target():
    owner_id = int(g.current_user["id"])
    raw_path = request.form.get("target_path") or ""
    target_type = (request.form.get("target_type") or "file").strip().lower()
    label = (request.form.get("label") or "").strip()

    if target_type not in ("file", "folder"):
        flash("Invalid target type selected.", "danger")
        return redirect(url_for("owner.dashboard"))

    is_cloud = current_app.config.get("SPILLWARE_MODE") == "cloud"
    if is_cloud:
        cloud_path, err = validate_cloud_windows_path(raw_path)
        if err or cloud_path is None:
            flash(err or "Invalid Windows path.", "danger")
            return redirect(url_for("owner.dashboard"))
        target_path_str = cloud_path
        display_name = Path(cloud_path.replace("\\", "/")).name or cloud_path
    else:
        resolved, err = normalize_safe_path(raw_path)
        if err or resolved is None:
            flash(err or "Invalid path.", "danger")
            return redirect(url_for("owner.dashboard"))

        if target_type == "file" and not resolved.is_file():
            flash(f"Selected path is not a regular file: {resolved}", "danger")
            return redirect(url_for("owner.dashboard"))
        if target_type == "folder" and not resolved.is_dir():
            flash(f"Selected path is not a folder: {resolved}", "danger")
            return redirect(url_for("owner.dashboard"))
        target_path_str = str(resolved)
        display_name = resolved.name

    db = get_db()
    existing = db.execute(
        "SELECT id FROM monitored_targets WHERE owner_id = ? AND target_path = ? AND is_active = 1",
        (owner_id, target_path_str),
    ).fetchone()
    if existing is not None:
        flash("This path is already in your active monitoring list.", "warning")
        return redirect(url_for("owner.dashboard"))

    wall_ts, mono_ns = capture_timestamps()
    db_target = get_configured_db_target()
    close_db()

    with db_transaction(db_target) as conn:
        cur = conn.execute(
            """
            INSERT INTO monitored_targets (owner_id, target_path, target_type, label, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (owner_id, target_path_str, target_type, label or display_name, wall_ts),
        )
        target_id = int(cur.lastrowid)

        target_row = dict(
            conn.execute("SELECT * FROM monitored_targets WHERE id = ?", (target_id,)).fetchone()
        )
        if is_cloud:
            snap_stats = {"baselines": 0, "modified": 0, "deleted": 0}
        else:
            snap_stats = capture_target_snapshot(
                conn,
                owner_id=owner_id,
                session_id=None,
                targets=[target_row],
                wall_ts=wall_ts,
                mono_ns=mono_ns,
                reason_for_change="Initial target baseline",
                db_path=db_target if isinstance(db_target, Path) else None,
            )

        append_ledger_entry(
            conn,
            owner_id=owner_id,
            record_type="target_added",
            record_ref_id=target_id,
            payload={
                "target_path": target_path_str,
                "target_type": target_type,
                "baselines_captured": snap_stats["baselines"],
            },
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )

    mgr = current_app.extensions["monitoring_manager"]
    if is_cloud:
        flash(
            f"Registered {target_type} '{display_name}' for Windows Agent watching. Your connected agent will hash and sync it on its next heartbeat.",
            "success",
        )
    elif mgr.is_owner_active(owner_id):
        mgr.reload_if_active(owner_id)
        flash(
            f"Added {target_type} '{display_name}' ({snap_stats['baselines']} baseline file(s) hashed) and activated live Watchdog watch.",
            "success",
        )
    else:
        flash(
            f"Added {target_type} '{display_name}' ({snap_stats['baselines']} baseline file(s) hashed). Click Start Monitoring to watch live changes.",
            "success",
        )
    return redirect(url_for("owner.dashboard"))


@owner_bp.route("/targets/rescan", methods=["POST"])
@role_required("owner")
def rescan_targets():
    """On-demand snapshot comparison detecting small file edits, additions, and deleted files/folders."""
    if current_app.config.get("SPILLWARE_MODE") == "cloud":
        flash("Cloud Mode receives file snapshots directly from your paired Windows Agent on your PC.", "info")
        return redirect(url_for("owner.dashboard"))

    owner_id = int(g.current_user["id"])
    db_target = get_configured_db_target()
    close_db()

    wall_ts, mono_ns = capture_timestamps()
    with db_transaction(db_target) as conn:
        targets = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM monitored_targets WHERE owner_id = ? AND is_active = 1",
                (owner_id,),
            ).fetchall()
        ]
        if not targets:
            flash("Add at least one file or folder before scanning.", "warning")
            return redirect(url_for("owner.dashboard"))

        stats = capture_target_snapshot(
            conn,
            owner_id=owner_id,
            session_id=None,
            targets=targets,
            wall_ts=wall_ts,
            mono_ns=mono_ns,
            reason_for_change="On-demand snapshot check",
            db_path=db_target if isinstance(db_target, Path) else None,
        )
        corrs = run_copytrace_for_owner(conn, owner_id)

    flash(
        f"Snapshot scan complete: {stats['baselines']} new baseline(s), "
        f"{stats['modified']} modified file(s), {stats['deleted']} deleted file(s), "
        f"{len(corrs)} new CopyTrace correlation(s).",
        "success" if (stats["modified"] or stats["deleted"] or corrs) else "info",
    )
    next_page = request.form.get("next") or url_for("owner.dashboard")
    if not next_page.startswith("/owner/"):
        next_page = url_for("owner.dashboard")
    return redirect(next_page)


@owner_bp.route("/targets/<int:target_id>/remove", methods=["POST"])
@role_required("owner")
def remove_target(target_id: int):
    db = get_db()
    owner_id = int(g.current_user["id"])
    target = get_owned_target_or_404(db, target_id, g.current_user)
    wall_ts, mono_ns = capture_timestamps()
    db.execute(
        "UPDATE monitored_targets SET is_active = 0, removed_at = ? WHERE id = ?",
        (wall_ts, target_id),
    )
    append_ledger_entry(
        db,
        owner_id=owner_id,
        record_type="target_removed",
        record_ref_id=target_id,
        payload={"target_path": target["target_path"]},
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )
    db.commit()
    mgr = current_app.extensions["monitoring_manager"]
    mgr.reload_if_active(owner_id)
    flash("Target removed from active monitoring (historical evidence preserved).", "info")
    return redirect(url_for("owner.dashboard"))


@owner_bp.route("/monitoring")
@role_required("owner")
def monitoring():
    db = get_db()
    owner_id = int(g.current_user["id"])
    mgr = current_app.extensions["monitoring_manager"]
    is_active = mgr.is_owner_active(owner_id)

    page = max(1, int(request.args.get("page", 1) or 1))
    page_size = Config.DEFAULT_PAGE_SIZE
    offset = (page - 1) * page_size

    active_targets_count = int(
        db.execute(
            "SELECT COUNT(*) FROM monitored_targets WHERE owner_id = ? AND is_active = 1",
            (owner_id,),
        ).fetchone()[0]
    )
    latest_session = db.execute(
        "SELECT * FROM monitoring_sessions WHERE owner_id = ? ORDER BY id DESC LIMIT 1",
        (owner_id,),
    ).fetchone()
    sessions = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM monitoring_sessions WHERE owner_id = ? ORDER BY id DESC LIMIT 15",
            (owner_id,),
        ).fetchall()
    ]
    gaps = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM monitoring_gaps WHERE owner_id = ? ORDER BY id DESC LIMIT 30",
            (owner_id,),
        ).fetchall()
    ]
    total_events = int(
        db.execute("SELECT COUNT(*) FROM file_events WHERE owner_id = ?", (owner_id,)).fetchone()[0]
    )
    events = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM file_events WHERE owner_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
            (owner_id, page_size, offset),
        ).fetchall()
    ]

    return render_template(
        "owner/monitoring.html",
        is_monitoring_active=is_active,
        active_targets_count=active_targets_count,
        latest_session=dict(latest_session) if latest_session else None,
        sessions=sessions,
        gaps=gaps,
        events=events,
        page=page,
        total_events=total_events,
        total_pages=max(1, (total_events + page_size - 1) // page_size),
    )


@owner_bp.route("/monitoring/start", methods=["POST"])
@role_required("owner")
def start_monitoring():
    owner_id = int(g.current_user["id"])
    close_db()
    mgr = current_app.extensions["monitoring_manager"]
    ok, msg = mgr.start_monitoring(owner_id)
    flash(msg, "success" if ok else "warning")
    next_page = request.form.get("next") or url_for("owner.monitoring")
    if not next_page.startswith("/owner/"):
        next_page = url_for("owner.monitoring")
    return redirect(next_page)


@owner_bp.route("/monitoring/stop", methods=["POST"])
@role_required("owner")
def stop_monitoring():
    owner_id = int(g.current_user["id"])
    close_db()
    mgr = current_app.extensions["monitoring_manager"]
    ok, msg = mgr.stop_monitoring(owner_id)
    flash(msg, "info" if ok else "warning")
    next_page = request.form.get("next") or url_for("owner.monitoring")
    if not next_page.startswith("/owner/"):
        next_page = url_for("owner.monitoring")
    return redirect(next_page)


@owner_bp.route("/investigation")
@role_required("owner")
def investigation():
    db = get_db()
    owner_id = int(g.current_user["id"])
    targets = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM monitored_targets WHERE owner_id = ? ORDER BY is_active DESC, id DESC",
            (owner_id,),
        ).fetchall()
    ]

    target_id = request.args.get("target_id", type=int)
    selected_target = None
    if target_id is not None:
        selected_target = get_owned_target_or_404(db, target_id, g.current_user)
    elif targets:
        target_id = int(targets[0]["id"])
        selected_target = targets[0]

    label_filter = (request.args.get("label") or "all").strip()
    versions = get_file_version_history(db, owner_id=owner_id, target_id=target_id) if target_id else []
    timeline = build_leakpath_timeline(db, owner_id=owner_id, target_id=target_id, limit=120) if targets else []
    if label_filter in ("Observed", "Correlated", "Possible", "Confirmed"):
        timeline = [t for t in timeline if t["honesty_label"] == label_filter]

    ct_sql = """
        SELECT cc.*, ud.drive_letter, ud.device_name, ud.volume_label, ud.serial_number
        FROM copytrace_correlations cc
        LEFT JOIN usb_devices ud ON ud.id = cc.usb_device_id
        WHERE cc.owner_id = ?
    """
    ct_params: list = [owner_id]
    if target_id is not None:
        ct_sql += " AND cc.source_target_id = ?"
        ct_params.append(target_id)
    ct_sql += " ORDER BY cc.id DESC LIMIT 40"
    correlations = [dict(r) for r in db.execute(ct_sql, ct_params).fetchall()]

    usb_devices = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM usb_devices WHERE owner_id = ? ORDER BY id DESC LIMIT 20",
            (owner_id,),
        ).fetchall()
    ]
    graph_data = build_incident_graph(db, owner_id=owner_id, target_id=target_id) if targets else {
        "has_data": False, "nodes": [], "edges": [], "stats": {"nodes": 0, "edges": 0}
    }

    # Event counts for real-data Chart.js breakdown
    ev_counts = {}
    if target_id is not None:
        rows = db.execute(
            "SELECT event_type, COUNT(*) AS cnt FROM file_events WHERE owner_id = ? AND target_id = ? GROUP BY event_type",
            (owner_id, target_id),
        ).fetchall()
        ev_counts = {r["event_type"]: int(r["cnt"]) for r in rows}

    # Optional version comparison
    va_id = request.args.get("version_a", type=int)
    vb_id = request.args.get("version_b", type=int)
    version_diff = compare_version_pair(db, owner_id, va_id, vb_id) if (va_id and vb_id) else None

    # Group Module 2 SHA-256 history by file so monitored folders are easy to understand
    grouped_map: dict[str, dict] = {}
    for v in versions:
        fp = v["file_path"]
        if fp not in grouped_map:
            grouped_map[fp] = {
                "file_path": fp,
                "file_name": Path(fp).name or fp,
                "latest": v,
                "versions": [],
            }
        grouped_map[fp]["versions"].append(v)

    grouped_files = list(grouped_map.values())
    modified_files_count = sum(
        1 for gf in grouped_files if len(gf["versions"]) > 1 or gf["latest"]["change_type"] != "baseline"
    )
    integrity_summary = {
        "total_files": len(grouped_files),
        "modified_files": modified_files_count,
        "unchanged_files": len(grouped_files) - modified_files_count,
        "grouped_files": grouped_files,
    }

    return render_template(
        "owner/investigation.html",
        targets=targets,
        selected_target=selected_target,
        target_id=target_id,
        label_filter=label_filter,
        versions=versions,
        version_picker=versions[:200],
        version_a_id=va_id,
        version_b_id=vb_id,
        integrity_summary=integrity_summary,
        version_diff=version_diff,
        timeline=timeline,
        correlations=correlations,
        usb_devices=usb_devices,
        graph_data=graph_data,
        event_counts=ev_counts,
    )


@owner_bp.route("/investigation/scan-usb", methods=["POST"])
@role_required("owner")
def scan_usb():
    if current_app.config.get("SPILLWARE_MODE") == "cloud":
        flash("Cloud Mode displays USB & CopyTrace detections synced from your paired Windows Agent.", "info")
        return redirect(url_for("owner.investigation"))
    db = get_db()
    owner_id = int(g.current_user["id"])
    drives, notes = detect_connected_usb_drives()
    wall_ts, mono_ns = capture_timestamps()

    if not drives:
        note_msg = " ".join(notes) if notes else "No removable USB drives currently mounted."
        flash(f"USB Scan complete: {note_msg}", "info")
        return redirect(url_for("owner.investigation"))

    recorded = 0
    corr_total = 0
    for d in drives:
        existing = db.execute(
            "SELECT * FROM usb_devices WHERE owner_id = ? AND drive_letter = ? AND is_connected = 1",
            (owner_id, d["drive_letter"]),
        ).fetchone()
        if existing is None:
            cur = db.execute(
                """
                INSERT INTO usb_devices (
                    owner_id, drive_letter, volume_label, device_name,
                    serial_number, detection_source, connected_at, connected_mono_ns,
                    total_bytes, free_bytes, is_connected
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    owner_id,
                    d["drive_letter"],
                    d["volume_label"],
                    d["device_name"],
                    d["serial_number"],
                    d["detection_source"],
                    wall_ts,
                    mono_ns,
                    d["total_bytes"],
                    d["free_bytes"],
                ),
            )
            usb_row = dict(db.execute("SELECT * FROM usb_devices WHERE id = ?", (cur.lastrowid,)).fetchone())
            append_ledger_entry(
                db,
                owner_id=owner_id,
                record_type="usb_connected",
                record_ref_id=usb_row["id"],
                payload={"drive_letter": d["drive_letter"], "device_name": d["device_name"]},
                wall_timestamp=wall_ts,
                mono_ns=mono_ns,
            )
            recorded += 1
        else:
            usb_row = dict(existing)

        corrs = run_copytrace_for_owner(db, owner_id, usb_device_row=usb_row)
        corr_total += len(corrs)

    db.commit()
    flash(
        f"USB Scan detected {len(drives)} removable drive(s) ({recorded} newly logged, {corr_total} CopyTrace match(es)).",
        "success" if corr_total > 0 else "info",
    )
    return redirect(url_for("owner.investigation"))


@owner_bp.route("/ledger")
@role_required("owner")
def ledger():
    db = get_db()
    owner_id = int(g.current_user["id"])
    verification = verify_ledger(db)
    entries = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM evidence_ledger WHERE owner_id = ? OR owner_id IS NULL ORDER BY seq_num DESC LIMIT 60",
            (owner_id,),
        ).fetchall()
    ]
    time_checks = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM time_integrity_checks WHERE owner_id = ? AND is_anomaly = 1 ORDER BY id DESC LIMIT 30",
            (owner_id,),
        ).fetchall()
    ]
    return render_template(
        "owner/ledger.html",
        verification=verification,
        entries=entries,
        time_checks=time_checks,
    )


@owner_bp.route("/ledger/checkpoint", methods=["POST"])
@role_required("owner")
def ledger_checkpoint():
    db = get_db()
    note = (request.form.get("note") or "").strip()
    cp = create_checkpoint(db, created_by_user_id=int(g.current_user["id"]), note=note)
    db.commit()
    flash(
        f"Checkpoint #{cp['checkpoint_seq']} anchored at ledger seq #{cp['last_ledger_seq']}.",
        "success",
    )
    return redirect(url_for("owner.ledger"))


@owner_bp.route("/ledger/time-check", methods=["POST"])
@role_required("owner")
def run_time_check():
    db = get_db()
    owner_id = int(g.current_user["id"])
    res = record_time_check(db, owner_id=owner_id, session_id=None)
    if res["is_anomaly"]:
        db.commit()
        flash(
            f"CLOCK CHANGE ALERT ({res['severity'].upper()}): {res['explanation']}",
            "danger",
        )
    else:
        flash(
            f"Windows clock is normal (drift {res['drift_sec']:+.3f}s) — noted only, not saved.",
            "info",
        )
    return redirect(url_for("owner.ledger"))


@owner_bp.route("/reports")
@role_required("owner")
def reports():
    db = get_db()
    owner_id = int(g.current_user["id"])
    targets = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM monitored_targets WHERE owner_id = ? ORDER BY is_active DESC, id DESC",
            (owner_id,),
        ).fetchall()
    ]
    reqs = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM report_requests WHERE owner_id = ? ORDER BY id DESC",
            (owner_id,),
        ).fetchall()
    ]
    selected_target_id = request.args.get("target_id", type=int)
    return render_template(
        "owner/reports.html",
        targets=targets,
        reports=reqs,
        selected_target_id=selected_target_id,
    )


@owner_bp.route("/reports/request", methods=["POST"])
@role_required("owner")
def request_report():
    db = get_db()
    owner_id = int(g.current_user["id"])
    target_id = request.form.get("target_id", type=int)
    report_format = (request.form.get("report_format") or "both").strip().lower()

    if not target_id:
        flash("Please select a monitored target for the report.", "danger")
        return redirect(url_for("owner.reports"))

    get_owned_target_or_404(db, target_id, g.current_user)
    reports_dir = Path(current_app.config["REPORTS_DIR"])
    req = create_and_generate_report(
        db,
        reports_dir=reports_dir,
        owner_id=owner_id,
        target_id=target_id,
        report_format=report_format,
    )
    db.commit()

    if req["status"] == "generated":
        flash(f"Report #{req['id']} generated from stored SQLite evidence and ready to download.", "success")
    else:
        flash(f"Report #{req['id']} failed: {req.get('error_message')}", "danger")
    return redirect(url_for("owner.reports"))


@owner_bp.route("/reports/<int:report_id>/download/<fmt>")
@role_required("owner")
def download_report(report_id: int, fmt: str):
    if fmt not in ("pdf", "html"):
        abort(400)
    db = get_db()
    owner_id = int(g.current_user["id"])
    req = db.execute("SELECT * FROM report_requests WHERE id = ?", (report_id,)).fetchone()
    if req is None:
        abort(404)
    if req["owner_id"] != owner_id:
        abort(403)
    if req["status"] != "generated":
        abort(404)

    filename = req["pdf_filename"] if fmt == "pdf" else req["html_filename"]
    if not filename:
        abort(404)
    reports_dir = Path(current_app.config["REPORTS_DIR"])
    data, download_name, mimetype = build_report_download_bytes(db, reports_dir, dict(req), fmt)
    return send_file(BytesIO(data), mimetype=mimetype, as_attachment=True, download_name=download_name)


@owner_bp.route("/audit")
@role_required("owner")
def audit():
    db = get_db()
    owner_id = int(g.current_user["id"])
    channel_filter = (request.args.get("channel") or "all").strip()
    category_filter = (request.args.get("category") or "all").strip()
    q = (request.args.get("q") or "").strip()

    audit_data = get_audit_dashboard_data(
        db,
        owner_id=owner_id,
        include_all_owners=False,
        channel_filter=channel_filter,
        category_filter=category_filter,
        q=q,
    )
    return render_template(
        "owner/audit.html",
        audit=audit_data,
        channel_filter=channel_filter,
        category_filter=category_filter,
        q=q,
    )


@owner_bp.route("/audit/collect", methods=["POST"])
@role_required("owner")
def collect_audit():
    if current_app.config.get("SPILLWARE_MODE") == "cloud":
        flash("Cloud Mode receives Windows Event Log audits pushed securely by your paired Windows Agent.", "info")
        return redirect(url_for("owner.audit"))
    owner_id = int(g.current_user["id"])
    db_target = get_configured_db_target()
    close_db()

    with db_transaction(db_target) as conn:
        res = collect_windows_audit(
            conn,
            collected_by_user_id=owner_id,
            owner_id=owner_id,
        )

    restricted = [c["label"] for c in res["channel_statuses"] if c["status"] == "restricted"]
    msg = f"Windows Audit check finished: saved {res['new_events']} new event(s) ({res['parsed_events']} read from Windows)."
    if restricted:
        msg += f" Note: {', '.join(restricted)} needs Administrator privileges."
    flash(msg, "success" if res["new_events"] > 0 or not restricted else "info")
    return redirect(url_for("owner.audit"))


@owner_bp.route("/agents/create", methods=["POST"])
@role_required("owner")
def create_agent():
    owner_id = int(g.current_user["id"])
    agent_name = (request.form.get("agent_name") or "Windows PC Agent").strip()[:64]
    if len(agent_name) < 2:
        flash("Agent name must be at least 2 characters.", "danger")
        return redirect(url_for("owner.dashboard"))

    raw_tok, tok_hash, tok_prefix = generate_agent_token()
    wall_ts, mono_ns = capture_timestamps()
    db_target = get_configured_db_target()
    close_db()

    with db_transaction(db_target) as conn:
        cur = conn.execute(
            """
            INSERT INTO agents (owner_id, agent_name, token_hash, token_prefix, status, created_at)
            VALUES (?, ?, ?, ?, 'active', ?)
            """,
            (owner_id, agent_name, tok_hash, tok_prefix, wall_ts),
        )
        aid = int(cur.lastrowid)
        append_ledger_entry(
            conn,
            owner_id=owner_id,
            record_type="agent_registered",
            record_ref_id=aid,
            payload={"agent_id": aid, "agent_name": agent_name, "token_prefix": tok_prefix},
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )

    session["new_agent_token_once"] = {"agent_name": agent_name, "token": raw_tok, "prefix": tok_prefix}
    flash(f"Windows Agent '{agent_name}' registered. Copy the one-time API token below (it will not be shown again).", "success")
    return redirect(url_for("owner.dashboard"))


@owner_bp.route("/agents/<int:agent_id>/rotate", methods=["POST"])
@role_required("owner")
def rotate_agent(agent_id: int):
    owner_id = int(g.current_user["id"])
    db = get_db()
    agent = db.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
    if agent is None:
        abort(404)
    if agent["owner_id"] != owner_id:
        abort(403)
    if agent["status"] != "active":
        flash("Revoked agents cannot rotate tokens. Create a new agent instead.", "warning")
        return redirect(url_for("owner.dashboard"))

    raw_new, new_hash, new_prefix = generate_agent_token()
    wall_ts, mono_ns = capture_timestamps()
    db_target = get_configured_db_target()
    close_db()

    with db_transaction(db_target) as conn:
        conn.execute(
            "UPDATE agents SET previous_token_hash = NULL, previous_token_expires_at = NULL, token_hash = ?, token_prefix = ? WHERE id = ?",
            (new_hash, new_prefix, agent_id),
        )
        append_ledger_entry(
            conn,
            owner_id=owner_id,
            record_type="agent_token_rotated_by_owner",
            record_ref_id=agent_id,
            payload={"agent_id": agent_id, "new_prefix": new_prefix},
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )

    session["new_agent_token_once"] = {"agent_name": agent["agent_name"], "token": raw_new, "prefix": new_prefix}
    flash(f"Rotated token for '{agent['agent_name']}'. Update your Windows Agent with the new token shown below.", "info")
    return redirect(url_for("owner.dashboard"))


@owner_bp.route("/agents/<int:agent_id>/revoke", methods=["POST"])
@role_required("owner")
def revoke_agent(agent_id: int):
    owner_id = int(g.current_user["id"])
    db = get_db()
    agent = db.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
    if agent is None:
        abort(404)
    if agent["owner_id"] != owner_id:
        abort(403)

    wall_ts, mono_ns = capture_timestamps()
    db_target = get_configured_db_target()
    close_db()

    with db_transaction(db_target) as conn:
        conn.execute(
            "UPDATE agents SET status = 'revoked', revoked_at = ? WHERE id = ?",
            (wall_ts, agent_id),
        )
        append_ledger_entry(
            conn,
            owner_id=owner_id,
            record_type="agent_revoked",
            record_ref_id=agent_id,
            payload={"agent_id": agent_id, "agent_name": agent["agent_name"]},
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )

    flash(f"Revoked Windows Agent '{agent['agent_name']}'. Its API token can no longer upload telemetry.", "warning")
    return redirect(url_for("owner.dashboard"))
