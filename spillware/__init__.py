"""SPILLWARE Flask application factory."""

from __future__ import annotations

import atexit
import logging
import os
import secrets
from pathlib import Path
from typing import Any

from flask import Flask, g, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from spillware.config import Config
from spillware.database import close_db, connect_db, get_configured_db_target, get_db, init_db
from spillware.routes.admin import admin_bp
from spillware.routes.agent_api import agent_api_bp
from spillware.routes.api import api_bp
from spillware.routes.auth import auth_bp
from spillware.routes.demo import demo_bp
from spillware.routes.owner import owner_bp
from spillware.security import get_csrf_token, hash_password, load_current_user, require_csrf
from spillware.services.monitoring import CloudMonitorManager, MonitoringManager, recover_stale_sessions
from spillware.services.time_integrity import capture_timestamps

logger = logging.getLogger("spillware.app")


def _ensure_bootstrap_admin(db_target: Path | str, mode: str, is_testing: bool) -> None:
    """Create the initial Admin account only if no admin user exists in the database."""
    conn = connect_db(db_target)
    try:
        existing = conn.execute(
            "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone()
        if existing is None:
            admin_user = os.environ.get("SPILLWARE_ADMIN_USER", "admin").strip() or "admin"
            env_pass = (os.environ.get("SPILLWARE_ADMIN_PASS") or "").strip()
            if env_pass:
                admin_pass = env_pass
            elif mode == "cloud" and not is_testing:
                admin_pass = secrets.token_urlsafe(14)
                logger.warning(
                    "SPILLWARE_ADMIN_PASS not set in cloud mode; generated one-time bootstrap Admin password: %s",
                    admin_pass,
                )
            else:
                admin_pass = "SpillwareAdmin#2026"
            wall_ts, _ = capture_timestamps()
            conn.execute(
                """
                INSERT INTO users (username, full_name, email, password_hash, role, approval_status, is_active, created_at)
                VALUES (?, ?, ?, ?, 'admin', 'approved', 1, ?)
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

    # Honor reverse-proxy headers (Render / Cloudflare / Nginx HTTPS)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)  # type: ignore[method-assign]

    reports_dir = Path(app.config["REPORTS_DIR"])
    reports_dir.mkdir(parents=True, exist_ok=True)
    db_target = get_configured_db_target(app)
    if isinstance(db_target, Path):
        db_target.parent.mkdir(parents=True, exist_ok=True)

    app_mode = str(app.config.get("SPILLWARE_MODE") or "local").lower()
    is_testing = bool(app.config.get("TESTING"))

    init_db(db_target)
    _ensure_bootstrap_admin(db_target, mode=app_mode, is_testing=is_testing)

    if app_mode == "cloud":
        app.extensions["monitoring_manager"] = CloudMonitorManager(db_target)
    else:
        recover_stale_sessions(db_target)
        monitoring_manager = MonitoringManager(Path(db_target) if isinstance(db_target, Path) else Path(app.config["DATABASE_PATH"]))
        app.extensions["monitoring_manager"] = monitoring_manager
        if not is_testing:
            atexit.register(monitoring_manager.shutdown_all)

    app.before_request(load_current_user)
    app.before_request(require_csrf)
    app.teardown_appcontext(close_db)

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "app_name": app.config["APP_NAME"],
            "app_subtitle": app.config["APP_SUBTITLE"],
            "app_version": app.config.get("APP_VERSION", "1.0.0"),
            "app_mode": app.config.get("SPILLWARE_MODE", "local"),
            "current_user": getattr(g, "current_user", None),
            "csrf_token": get_csrf_token,
        }

    @app.route("/healthz")
    def healthz():
        try:
            db = get_db()
            db.execute("SELECT 1").fetchone()
            return jsonify({
                "status": "ok",
                "mode": app.config.get("SPILLWARE_MODE", "local"),
                "db_dialect": db.dialect,
                "version": app.config.get("APP_VERSION", "1.0.0"),
            }), 200
        except Exception as exc:
            return jsonify({"status": "error", "error": str(exc)}), 503

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(owner_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(agent_api_bp)
    app.register_blueprint(demo_bp)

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
