"""JSON API endpoints supporting live monitoring updates, graphs, local path browser, and ledger verification."""

from __future__ import annotations

import os
import string
from pathlib import Path

from flask import Blueprint, abort, current_app, g, jsonify, request

from spillware.database import get_db
from spillware.security import get_owned_target_or_404, login_required, normalize_safe_path
from spillware.services.copytrace import build_incident_graph
from spillware.services.integrity import compare_version_pair
from spillware.services.leakpath import build_leakpath_timeline
from spillware.services.ledger import verify_ledger

api_bp = Blueprint("api", __name__, url_prefix="/api")


@api_bp.route("/fs/browse")
@login_required
def browse_filesystem():
    """Safe local directory browser for File Owners selecting files or folders."""
    if g.current_user["role"] != "owner":
        abort(403)

    if current_app.config.get("SPILLWARE_MODE") == "cloud":
        return jsonify({
            "error": "Cloud server cannot browse your Windows PC folders. Type your Windows path directly (e.g. E:\\Omkar) or start your Windows Agent.",
        }), 400

    raw_path = (request.args.get("path") or "").strip()
    shortcuts = [
        {"name": "Desktop", "path": str(Path.home() / "Desktop")},
        {"name": "Documents", "path": str(Path.home() / "Documents")},
        {"name": "Downloads", "path": str(Path.home() / "Downloads")},
        {"name": "User Home", "path": str(Path.home())},
    ]
    shortcuts = [s for s in shortcuts if Path(s["path"]).exists()]

    if not raw_path:
        if os.name == "nt":
            drives = []
            for letter in string.ascii_uppercase:
                root = Path(f"{letter}:\\")
                if root.exists():
                    drives.append({"name": f"Drive {letter}:", "path": str(root), "is_dir": True})
        else:
            drives = [{"name": "Root (/)", "path": "/", "is_dir": True}]
        return jsonify({
            "current_path": "",
            "parent_path": "",
            "shortcuts": shortcuts,
            "entries": drives,
        })

    resolved, err = normalize_safe_path(raw_path)
    if err or resolved is None or not resolved.is_dir():
        return jsonify({"error": err or "Selected path is not a readable folder."}), 400

    entries = []
    try:
        children = sorted(
            resolved.iterdir(),
            key=lambda p: (not p.is_dir(), p.name.lower()),
        )
        for child in children[:250]:
            if child.name.startswith("."):
                continue
            try:
                is_dir = child.is_dir()
                entries.append({
                    "name": child.name,
                    "path": str(child),
                    "is_dir": is_dir,
                })
            except OSError:
                continue
    except OSError as exc:
        return jsonify({"error": f"Unable to open folder: {exc}"}), 403

    parent_path = str(resolved.parent) if resolved.parent != resolved else ""
    return jsonify({
        "current_path": str(resolved),
        "parent_path": parent_path,
        "shortcuts": shortcuts,
        "entries": entries,
    })


@api_bp.route("/monitoring/status")
@login_required
def monitoring_status():
    db = get_db()
    user = g.current_user
    mgr = current_app.extensions["monitoring_manager"]

    if user["role"] == "owner":
        owner_id = int(user["id"])
        active = mgr.is_owner_active(owner_id)
        latest_session = db.execute(
            "SELECT * FROM monitoring_sessions WHERE owner_id = ? ORDER BY id DESC LIMIT 1",
            (owner_id,),
        ).fetchone()
        events = [
            dict(r)
            for r in db.execute(
                "SELECT id, event_type, file_path, dest_path, honesty_label, wall_timestamp, sha256_after, details "
                "FROM file_events WHERE owner_id = ? ORDER BY id DESC LIMIT 20",
                (owner_id,),
            ).fetchall()
        ]
        gaps = [
            dict(r)
            for r in db.execute(
                "SELECT id, gap_type, started_at, ended_at, details "
                "FROM monitoring_gaps WHERE owner_id = ? ORDER BY id DESC LIMIT 10",
                (owner_id,),
            ).fetchall()
        ]
        recent_copytrace = [
            dict(r)
            for r in db.execute(
                "SELECT id, source_file_path, dest_file_path, hash_match, honesty_label, confidence_level, detected_at "
                "FROM copytrace_correlations WHERE owner_id = ? ORDER BY id DESC LIMIT 5",
                (owner_id,),
            ).fetchall()
        ]
        recent_time_anomalies = [
            dict(r)
            for r in db.execute(
                "SELECT id, drift_sec, severity, explanation, recorded_at "
                "FROM time_integrity_checks WHERE owner_id = ? AND is_anomaly = 1 ORDER BY id DESC LIMIT 5",
                (owner_id,),
            ).fetchall()
        ]
        return jsonify({
            "active": active,
            "session": dict(latest_session) if latest_session else None,
            "recent_events": events,
            "recent_gaps": gaps,
            "recent_copytrace": recent_copytrace,
            "recent_time_anomalies": recent_time_anomalies,
            "latest_event_id": events[0]["id"] if events else 0,
            "latest_copytrace_id": recent_copytrace[0]["id"] if recent_copytrace else 0,
            "latest_time_anomaly_id": recent_time_anomalies[0]["id"] if recent_time_anomalies else 0,
        })

    # Admin view
    owners = db.execute("SELECT id, username FROM users WHERE role = 'owner'").fetchall()
    active_owners = [o["username"] for o in owners if mgr.is_owner_active(int(o["id"]))]
    events = [
        dict(r)
        for r in db.execute(
            """
            SELECT fe.id, fe.event_type, fe.file_path, fe.honesty_label, fe.wall_timestamp, u.username AS owner_username
            FROM file_events fe JOIN users u ON u.id = fe.owner_id
            ORDER BY fe.id DESC LIMIT 15
            """
        ).fetchall()
    ]
    return jsonify({
        "active_owners": active_owners,
        "active_count": len(active_owners),
        "recent_events": events,
    })


@api_bp.route("/investigation/graph")
@login_required
def investigation_graph():
    db = get_db()
    user = g.current_user
    target_id = request.args.get("target_id", type=int)

    if user["role"] == "owner":
        owner_id = int(user["id"])
        if target_id is not None:
            get_owned_target_or_404(db, target_id, user)
    else:
        owner_id = request.args.get("owner_id", type=int)
        if owner_id is None:
            abort(400, description="owner_id query parameter required for admin.")

    graph_data = build_incident_graph(db, owner_id=owner_id, target_id=target_id)
    return jsonify(graph_data)


@api_bp.route("/investigation/timeline")
@login_required
def investigation_timeline():
    db = get_db()
    user = g.current_user
    target_id = request.args.get("target_id", type=int)

    if user["role"] == "owner":
        owner_id = int(user["id"])
        if target_id is not None:
            get_owned_target_or_404(db, target_id, user)
    else:
        owner_id = request.args.get("owner_id", type=int)
        if owner_id is None:
            abort(400, description="owner_id query parameter required for admin.")

    return jsonify({"timeline": build_leakpath_timeline(db, owner_id=owner_id, target_id=target_id)})


@api_bp.route("/investigation/compare-versions")
@login_required
def compare_versions():
    if g.current_user["role"] != "owner":
        abort(403)
    va = request.args.get("version_a", type=int)
    vb = request.args.get("version_b", type=int)
    if not va or not vb:
        abort(400, description="Both version_a and version_b are required.")
    db = get_db()
    diff = compare_version_pair(db, int(g.current_user["id"]), va, vb)
    if diff is None:
        abort(404)
    return jsonify(diff)


@api_bp.route("/ledger/verify", methods=["POST"])
@login_required
def api_verify_ledger():
    db = get_db()
    return jsonify(verify_ledger(db))
