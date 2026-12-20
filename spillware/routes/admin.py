"""Admin routes: File Owner approvals, activity overview, file status, system monitoring, and reports."""

from __future__ import annotations

import re
from io import BytesIO
from pathlib import Path

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from spillware.config import Config
from spillware.database import close_db, db_transaction, get_configured_db_target, get_db
from spillware.security import hash_password, role_required
from spillware.services.audit_collector import collect_windows_audit, get_audit_dashboard_data
from spillware.services.copytrace import build_incident_graph
from spillware.services.leakpath import build_leakpath_timeline
from spillware.services.ledger import append_ledger_entry, verify_ledger
from spillware.services.reporting import build_report_download_bytes
from spillware.services.time_integrity import capture_timestamps

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@admin_bp.route("/dashboard")
@role_required("admin")
def dashboard():
    db = get_db()
    q = (request.args.get("q") or "").strip()
    status_filter = (request.args.get("status") or "all").strip()

    owners = [
        dict(r)
        for r in db.execute(
            """
            SELECT u.*,
                   (SELECT COUNT(*) FROM monitored_targets mt WHERE mt.owner_id = u.id AND mt.is_active = 1) AS target_count,
                   (SELECT COUNT(*) FROM file_events fe WHERE fe.owner_id = u.id) AS event_count,
                   (SELECT COUNT(*) FROM copytrace_correlations cc WHERE cc.owner_id = u.id) AS copytrace_count,
                   (SELECT COUNT(*) FROM report_requests rr WHERE rr.owner_id = u.id) AS report_count,
                   (SELECT ms.status FROM monitoring_sessions ms WHERE ms.owner_id = u.id ORDER BY ms.id DESC LIMIT 1) AS latest_monitor_status
            FROM users u
            WHERE u.role = 'owner'
            ORDER BY CASE u.approval_status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, u.id DESC
            """
        ).fetchall()
    ]

    mgr = current_app.extensions["monitoring_manager"]
    filtered_owners = []
    for owner in owners:
        owner["is_live_monitoring"] = mgr.is_owner_active(owner["id"])
        owner["effective_monitor_status"] = (
            "active" if owner["is_live_monitoring"] else (owner["latest_monitor_status"] or "never_started")
        )
        if q:
            hay = f"{owner['username']} {owner['full_name']} {owner['email']}".lower()
            if q.lower() not in hay:
                continue
        if status_filter == "pending" and owner["approval_status"] != "pending":
            continue
        if status_filter == "approved" and owner["approval_status"] != "approved":
            continue
        if status_filter == "active_monitoring" and not owner["is_live_monitoring"]:
            continue
        if status_filter == "disabled" and (owner["is_active"] or owner["approval_status"] == "pending"):
            continue
        filtered_owners.append(owner)

    owner_targets = [
        dict(r)
        for r in db.execute(
            """
            SELECT mt.*, u.username AS owner_username, u.full_name AS owner_full_name,
                   (SELECT COUNT(*) FROM file_versions fv WHERE fv.target_id = mt.id) AS version_count,
                   (SELECT COUNT(*) FROM file_events fe WHERE fe.target_id = mt.id) AS event_count,
                   (SELECT fv.sha256_hash FROM file_versions fv WHERE fv.target_id = mt.id ORDER BY fv.id DESC LIMIT 1) AS latest_sha256
            FROM monitored_targets mt
            JOIN users u ON u.id = mt.owner_id
            ORDER BY mt.is_active DESC, mt.id DESC
            LIMIT 120
            """
        ).fetchall()
    ]
    for tgt in owner_targets:
        tgt["owner_monitoring_live"] = mgr.is_owner_active(int(tgt["owner_id"]))

    pending_admins = [
        dict(r)
        for r in db.execute(
            "SELECT id, username, full_name, email, created_at FROM users "
            "WHERE role = 'admin' AND approval_status = 'pending' ORDER BY id DESC"
        ).fetchall()
    ]

    pending_owners = [o for o in owners if o["approval_status"] == "pending"]
    stats = {
        "total_owners": len(owners),
        "pending_owners": len(pending_owners),
        "pending_admins": len(pending_admins),
        "approved_owners": sum(1 for o in owners if o["approval_status"] == "approved"),
        "live_monitors": sum(1 for o in owners if o["is_live_monitoring"]),
        "active_targets": sum(1 for t in owner_targets if t["is_active"]),
        "total_reports": int(db.execute("SELECT COUNT(*) FROM report_requests").fetchone()[0]),
    }

    return render_template(
        "admin/dashboard.html",
        owners=filtered_owners,
        pending_owners=pending_owners,
        pending_admins=pending_admins,
        owner_targets=owner_targets,
        stats=stats,
        q=q,
        status_filter=status_filter,
    )


@admin_bp.route("/owners/create", methods=["POST"])
@role_required("admin")
def create_owner():
    username = (request.form.get("username") or "").strip()
    full_name = (request.form.get("full_name") or "").strip()
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""

    if not USERNAME_RE.match(username):
        flash("Username must be 3-32 characters (letters, numbers, _, ., -).", "danger")
        return redirect(url_for("admin.dashboard"))
    if len(full_name) < 2:
        flash("Full name must be at least 2 characters.", "danger")
        return redirect(url_for("admin.dashboard"))
    if not EMAIL_RE.match(email):
        flash("Enter a valid email address.", "danger")
        return redirect(url_for("admin.dashboard"))
    if len(password) < 8:
        flash("Password must be at least 8 characters.", "danger")
        return redirect(url_for("admin.dashboard"))

    db = get_db()
    dup = db.execute(
        "SELECT id FROM users WHERE username = ? OR email = ?",
        (username, email),
    ).fetchone()
    if dup is not None:
        flash("Username or email is already registered.", "danger")
        return redirect(url_for("admin.dashboard"))

    wall_ts, mono_ns = capture_timestamps()
    cur = db.execute(
        """
        INSERT INTO users (username, full_name, email, password_hash, role, approval_status, is_active, created_at)
        VALUES (?, ?, ?, ?, 'owner', 'approved', 1, ?)
        """,
        (username, full_name, email, hash_password(password), wall_ts),
    )
    new_id = int(cur.lastrowid)
    append_ledger_entry(
        db,
        owner_id=new_id,
        record_type="owner_created_by_admin",
        record_ref_id=new_id,
        payload={"username": username, "email": email, "role": "owner"},
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )
    db.commit()
    flash(f"File Owner account '{username}' created and approved.", "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/owners/<int:owner_id>/approve", methods=["POST"])
@role_required("admin")
def approve_owner(owner_id: int):
    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id = ?",
        (owner_id,),
    ).fetchone()
    if user is None:
        abort(404)

    wall_ts, mono_ns = capture_timestamps()
    db.execute(
        "UPDATE users SET approval_status = 'approved', is_active = 1 WHERE id = ?",
        (owner_id,),
    )
    append_ledger_entry(
        db,
        owner_id=owner_id if user["role"] == "owner" else None,
        record_type=f"{user['role']}_approved",
        record_ref_id=owner_id,
        payload={"username": user["username"], "role": user["role"], "approval_status": "approved"},
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )
    db.commit()
    role_label = "File Owner" if user["role"] == "owner" else "Administrator"
    flash(f"Approved {role_label} '{user['username']}'. They can now sign in.", "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/owners/<int:owner_id>/reject", methods=["POST"])
@role_required("admin")
def reject_owner(owner_id: int):
    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id = ?",
        (owner_id,),
    ).fetchone()
    if user is None:
        abort(404)

    if user["role"] == "owner":
        mgr = current_app.extensions["monitoring_manager"]
        if mgr.is_owner_active(owner_id):
            mgr.stop_monitoring(owner_id, reason="Account rejected by Administrator")

    wall_ts, mono_ns = capture_timestamps()
    db.execute(
        "UPDATE users SET approval_status = 'rejected', is_active = 0 WHERE id = ?",
        (owner_id,),
    )
    append_ledger_entry(
        db,
        owner_id=owner_id if user["role"] == "owner" else None,
        record_type=f"{user['role']}_rejected",
        record_ref_id=owner_id,
        payload={"username": user["username"], "role": user["role"], "approval_status": "rejected"},
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )
    db.commit()
    role_label = "File Owner" if user["role"] == "owner" else "Administrator"
    flash(f"Rejected {role_label} '{user['username']}'.", "warning")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/owners/<int:owner_id>/toggle", methods=["POST"])
@role_required("admin")
def toggle_owner(owner_id: int):
    db = get_db()
    owner = db.execute(
        "SELECT * FROM users WHERE id = ? AND role = 'owner'",
        (owner_id,),
    ).fetchone()
    if owner is None:
        abort(404)
    if owner["approval_status"] != "approved":
        flash("Approve the File Owner account first before toggling active status.", "warning")
        return redirect(url_for("admin.dashboard"))

    new_state = 0 if owner["is_active"] else 1
    if new_state == 0:
        mgr = current_app.extensions["monitoring_manager"]
        if mgr.is_owner_active(owner_id):
            mgr.stop_monitoring(owner_id, reason="Account disabled by Administrator")

    wall_ts, mono_ns = capture_timestamps()
    db.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_state, owner_id))
    append_ledger_entry(
        db,
        owner_id=owner_id,
        record_type="owner_status_changed",
        record_ref_id=owner_id,
        payload={"username": owner["username"], "is_active": bool(new_state)},
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )
    db.commit()
    flash(
        f"Account '{owner['username']}' {'enabled' if new_state else 'disabled'}.",
        "info",
    )
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/monitoring")
@role_required("admin")
def monitoring():
    db = get_db()
    page = max(1, int(request.args.get("page", 1) or 1))
    page_size = Config.DEFAULT_PAGE_SIZE
    offset = (page - 1) * page_size

    sessions = [
        dict(r)
        for r in db.execute(
            """
            SELECT ms.*, u.username AS owner_username, u.full_name AS owner_full_name
            FROM monitoring_sessions ms
            JOIN users u ON u.id = ms.owner_id
            ORDER BY ms.id DESC
            LIMIT 40
            """
        ).fetchall()
    ]
    gaps = [
        dict(r)
        for r in db.execute(
            """
            SELECT mg.*, u.username AS owner_username
            FROM monitoring_gaps mg
            JOIN users u ON u.id = mg.owner_id
            ORDER BY mg.id DESC
            LIMIT 40
            """
        ).fetchall()
    ]
    total_events = int(db.execute("SELECT COUNT(*) FROM file_events").fetchone()[0])
    events = [
        dict(r)
        for r in db.execute(
            """
            SELECT fe.*, u.username AS owner_username
            FROM file_events fe
            JOIN users u ON u.id = fe.owner_id
            ORDER BY fe.id DESC
            LIMIT ? OFFSET ?
            """,
            (page_size, offset),
        ).fetchall()
    ]

    return render_template(
        "admin/monitoring.html",
        sessions=sessions,
        gaps=gaps,
        events=events,
        page=page,
        total_events=total_events,
        total_pages=max(1, (total_events + page_size - 1) // page_size),
    )


@admin_bp.route("/investigations")
@role_required("admin")
def investigations():
    db = get_db()
    owners = [
        dict(r)
        for r in db.execute(
            "SELECT id, username, full_name FROM users WHERE role = 'owner' ORDER BY username ASC"
        ).fetchall()
    ]
    selected_owner_id = request.args.get("owner_id", type=int)
    if selected_owner_id is None and owners:
        selected_owner_id = int(owners[0]["id"])

    selected_target_id = request.args.get("target_id", type=int)

    targets: list[dict] = []
    timeline: list[dict] = []
    correlations: list[dict] = []
    graph_data = {"has_data": False, "nodes": [], "edges": [], "stats": {"nodes": 0, "edges": 0}}

    if selected_owner_id is not None:
        targets = [
            dict(r)
            for r in db.execute(
                "SELECT * FROM monitored_targets WHERE owner_id = ? ORDER BY id DESC",
                (selected_owner_id,),
            ).fetchall()
        ]
        if selected_target_id and not any(t["id"] == selected_target_id for t in targets):
            selected_target_id = None

        timeline = build_leakpath_timeline(
            db, owner_id=selected_owner_id, target_id=selected_target_id, limit=100
        )
        ct_sql = """
            SELECT cc.*, ud.drive_letter, ud.device_name
            FROM copytrace_correlations cc
            LEFT JOIN usb_devices ud ON ud.id = cc.usb_device_id
            WHERE cc.owner_id = ?
        """
        ct_params = [selected_owner_id]
        if selected_target_id is not None:
            ct_sql += " AND cc.source_target_id = ?"
            ct_params.append(selected_target_id)
        ct_sql += " ORDER BY cc.id DESC LIMIT 30"
        correlations = [dict(r) for r in db.execute(ct_sql, ct_params).fetchall()]
        graph_data = build_incident_graph(db, owner_id=selected_owner_id, target_id=selected_target_id)

    ledger_verification = verify_ledger(db)

    return render_template(
        "admin/investigations.html",
        owners=owners,
        selected_owner_id=selected_owner_id,
        targets=targets,
        selected_target_id=selected_target_id,
        timeline=timeline,
        correlations=correlations,
        graph_data=graph_data,
        ledger_verification=ledger_verification,
    )


@admin_bp.route("/reports")
@role_required("admin")
def reports():
    db = get_db()
    rows = [
        dict(r)
        for r in db.execute(
            """
            SELECT rr.*, u.username AS owner_username, u.full_name AS owner_full_name
            FROM report_requests rr
            JOIN users u ON u.id = rr.owner_id
            ORDER BY rr.id DESC
            """
        ).fetchall()
    ]
    return render_template("admin/reports.html", reports=rows)


@admin_bp.route("/reports/<int:report_id>/download/<fmt>")
@role_required("admin")
def download_report(report_id: int, fmt: str):
    if fmt not in ("pdf", "html"):
        abort(400)
    db = get_db()
    req = db.execute("SELECT * FROM report_requests WHERE id = ?", (report_id,)).fetchone()
    if req is None or req["status"] != "generated":
        abort(404)
    filename = req["pdf_filename"] if fmt == "pdf" else req["html_filename"]
    if not filename:
        abort(404)
    reports_dir = Path(current_app.config["REPORTS_DIR"])
    data, download_name, mimetype = build_report_download_bytes(db, reports_dir, dict(req), fmt)
    return send_file(BytesIO(data), mimetype=mimetype, as_attachment=True, download_name=download_name)


@admin_bp.route("/audit")
@role_required("admin")
def audit():
    db = get_db()
    scope = (request.args.get("scope") or "all").strip()
    channel_filter = (request.args.get("channel") or "all").strip()
    category_filter = (request.args.get("category") or "all").strip()
    q = (request.args.get("q") or "").strip()

    owners = [
        dict(r)
        for r in db.execute(
            "SELECT id, username, full_name FROM users WHERE role = 'owner' ORDER BY full_name ASC"
        ).fetchall()
    ]

    include_all_owners = scope == "all"
    selected_owner_id: int | None = None
    if scope.isdigit():
        include_all_owners = True
        selected_owner_id = int(scope)
    elif scope == "host":
        include_all_owners = False
        selected_owner_id = None

    audit_data = get_audit_dashboard_data(
        db,
        owner_id=selected_owner_id,
        include_all_owners=include_all_owners,
        channel_filter=channel_filter,
        category_filter=category_filter,
        q=q,
    )
    return render_template(
        "admin/audit.html",
        audit=audit_data,
        owners=owners,
        scope=scope,
        channel_filter=channel_filter,
        category_filter=category_filter,
        q=q,
    )


@admin_bp.route("/audit/collect", methods=["POST"])
@role_required("admin")
def collect_audit():
    from flask import g

    if current_app.config.get("SPILLWARE_MODE") == "cloud":
        flash("Cloud server runs in hybrid mode; Windows Event Logs are collected by each File Owner's paired Windows Agent.", "info")
        return redirect(url_for("admin.audit"))

    admin_id = int(g.current_user["id"])
    raw_owner = (request.form.get("owner_id") or "").strip()
    target_owner_id = int(raw_owner) if raw_owner.isdigit() else None

    db_target = get_configured_db_target()
    close_db()

    with db_transaction(db_target) as conn:
        res = collect_windows_audit(
            conn,
            collected_by_user_id=admin_id,
            owner_id=target_owner_id,
        )

    restricted = [c["label"] for c in res["channel_statuses"] if c["status"] == "restricted"]
    msg = f"Host Windows Audit collected: {res['new_events']} new event(s) stored ({res['parsed_events']} read from Windows)."
    if restricted:
        msg += f" Note: {', '.join(restricted)} requires running SPILLWARE as Administrator."
    flash(msg, "success" if res["new_events"] > 0 or not restricted else "info")
    return redirect(url_for("admin.audit", scope=str(target_owner_id) if target_owner_id else "all"))
