"""SPILLWARE Flask application factory."""

from __future__ import annotations

import atexit
import os
from pathlib import Path
from typing import Any

from flask import Flask, g, jsonify, render_template, request

from spillware.config import Config
from spillware.database import close_db, connect_db, init_db
from spillware.routes.admin import admin_bp
from spillware.routes.api import api_bp
from spillware.routes.auth import auth_bp
from spillware.routes.owner import owner_bp
from spillware.security import get_csrf_token, hash_password, load_current_user, require_csrf
from spillware.services.monitoring import MonitoringManager, recover_stale_sessions
from spillware.services.time_integrity import capture_timestamps


def _ensure_bootstrap_admin(db_path: Path) -> None:
    """Create the initial Admin account only if no admin user exists in SQLite."""
    conn = connect_db(db_path)
    try:
        existing = conn.execute(
            "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone()
        if existing is None:
            admin_user = os.environ.get("SPILLWARE_ADMIN_USER", "admin")
            admin_pass = os.environ.get("SPILLWARE_ADMIN_PASS", "SpillwareAdmin#2026")
            wall_ts, _ = capture_timestamps()
            conn.execute(
                """
                INSERT INTO users (username, full_name, email, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, ?, 'admin', 1, ?)
                """,
                (
                    admin_user,
                    "SPILLWARE Security Administrator",
                    "admin@spillware.local",
                    hash_password(admin_pass),
                    wall_ts,
                ),
            )
            conn.commit()
    finally:
        conn.close()


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the SPILLWARE Flask application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    db_path = Path(app.config["DATABASE_PATH"])
    reports_dir = Path(app.config["REPORTS_DIR"])
    db_path.parent.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    init_db(db_path)
    _ensure_bootstrap_admin(db_path)
    recover_stale_sessions(db_path)

    monitoring_manager = MonitoringManager(db_path)
    app.extensions["monitoring_manager"] = monitoring_manager
    if not app.config.get("TESTING"):
        atexit.register(monitoring_manager.shutdown_all)

    app.before_request(load_current_user)
    app.before_request(require_csrf)
    app.teardown_appcontext(close_db)

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "app_name": app.config["APP_NAME"],
            "app_subtitle": app.config["APP_SUBTITLE"],
            "current_user": getattr(g, "current_user", None),
            "csrf_token": get_csrf_token,
        }

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(owner_bp)
    app.register_blueprint(api_bp)

    @app.errorhandler(403)
    def forbidden(err: Any):
        if request.path.startswith("/api/"):
            return jsonify({"error": getattr(err, "description", None) or "Forbidden."}), 403
        raw_desc = getattr(err, "description", "") or ""
        default_prefix = "You don't have the permission"
        msg = raw_desc if (raw_desc and not raw_desc.startswith(default_prefix)) else "You do not have permission to access this resource."
        return render_template("errors/error.html", code=403, title="Access Denied", message=msg), 403

    @app.errorhandler(404)
    def not_found(_err: Any):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Resource not found."}), 404
        return render_template("errors/error.html", code=404, title="Not Found", message="The requested investigation resource could not be found."), 404

    @app.errorhandler(405)
    def method_not_allowed(_err: Any):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Method not allowed."}), 405
        return render_template("errors/error.html", code=405, title="Action Not Allowed", message="This link cannot be opened directly with that request method. Use the buttons in SPILLWARE instead."), 405

    @app.errorhandler(500)
    def server_error(_err: Any):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return render_template("errors/error.html", code=500, title="Internal Error", message="An unexpected server error occurred."), 500

    return app
