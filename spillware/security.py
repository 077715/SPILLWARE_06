"""Authentication, CSRF protection, role-based access control, and safe path utilities."""

from __future__ import annotations

import os
import secrets
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import abort, flash, g, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from spillware.database import get_db


def hash_password(password: str) -> str:
    """Hash a plaintext password with Werkzeug scrypt/pbkdf2."""
    return generate_password_hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against its stored hash."""
    return check_password_hash(password_hash, password)


def get_csrf_token() -> str:
    """Return or create the per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token() -> bool:
    """Validate CSRF token from form field or X-CSRF-Token header."""
    expected = session.get("_csrf_token")
    if not expected:
        return False
    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    return secrets.compare_digest(expected, submitted)


def require_csrf() -> None:
    """Enforce CSRF validation for browser state-changing requests (Agent API uses Bearer + HMAC/Nonce auth)."""
    if request.path.startswith("/api/agent/"):
        return
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if not validate_csrf_token():
            msg = "Your session expired or the page security check (CSRF token) timed out. Refresh the page or sign in again and retry."
            if request.path.startswith("/api/"):
                abort(403, description="Invalid or missing CSRF token.")
            if request.headers.get("X-Auth-Ajax") == "1":
                return jsonify({"ok": False, "csrf_expired": True, "category": "danger", "message": msg}), 403
            flash(msg, "danger")
            abort(403, description=msg)


def load_current_user() -> None:
    """Load the authenticated user from SQLite into flask.g for each request."""
    user_id = session.get("user_id")
    g.current_user = None
    if not user_id:
        return
    db = get_db()
    row = db.execute(
        "SELECT id, username, full_name, email, role, approval_status, is_active, created_at, last_login_at "
        "FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if row is None or not row["is_active"] or row["approval_status"] != "approved":
        session.clear()
        return
    g.current_user = dict(row)


def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated active user."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if getattr(g, "current_user", None) is None:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            flash("Please sign in to access SPILLWARE.", "warning")
            return redirect(url_for("auth.login"))
        return fn(*args, **kwargs)

    return wrapper


def role_required(*roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Require authenticated user to hold one of the specified roles."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        @login_required
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = g.current_user
            if user["role"] not in roles:
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Forbidden: insufficient role privileges."}), 403
                current_label = "Administrator" if user["role"] == "admin" else "File Owner"
                needed_label = "Administrator" if "admin" in roles and "owner" not in roles else "File Owner"
                abort(
                    403,
                    description=f"You are signed in as {current_label}. This page is only available in the {needed_label} portal.",
                )
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def normalize_safe_path(raw_path: str) -> tuple[Path | None, str | None]:
    """
    Validate and normalize a local filesystem path safely without null bytes or
    ambiguous relative traversal. Returns (resolved_path, error_message).
    """
    if not raw_path or not isinstance(raw_path, str):
        return None, "Path is required."
    cleaned = raw_path.strip().strip('"').strip("'")
    if not cleaned:
        return None, "Path cannot be empty."
    if "\x00" in cleaned:
        return None, "Path contains invalid null characters."

    try:
        candidate = Path(cleaned)
        if not candidate.is_absolute():
            return None, "Please provide a full absolute Windows path (e.g., C:\\Docs\\secret.docx)."
        resolved = Path(os.path.normpath(str(candidate.resolve(strict=False))))
    except (OSError, RuntimeError, ValueError) as exc:
        return None, f"Invalid path syntax: {exc}"

    if not resolved.exists():
        return None, f"Path does not exist on disk: {resolved}"

    # Prevent monitoring critical Windows OS directories directly to avoid runaway I/O
    forbidden_roots = {
        Path(os.environ.get("WINDIR", r"C:\Windows")).resolve(strict=False),
    }
    for root in forbidden_roots:
        if resolved == root or root in resolved.parents:
            return None, f"Monitoring system OS directory is restricted: {resolved}"

    return resolved, None


def validate_cloud_windows_path(raw_path: str) -> tuple[str | None, str | None]:
    """
    Validate a Windows target path entered from the Cloud Dashboard without requiring
    that path to exist on the Linux cloud server (it will be verified by the Windows Agent).
    """
    import ntpath

    if not raw_path or not isinstance(raw_path, str):
        return None, "Path is required."
    cleaned = raw_path.strip().strip('"').strip("'")
    if not cleaned:
        return None, "Path cannot be empty."
    if "\x00" in cleaned:
        return None, "Path contains invalid null characters."

    drive, tail = ntpath.splitdrive(cleaned)
    if not drive or not tail.startswith("\\"):
        return None, "Enter a full Windows path (e.g., C:\\Docs\\secret.docx or E:\\Omkar)."
    norm = ntpath.normpath(cleaned)
    lower = norm.lower()
    if lower == r"c:\windows" or lower.startswith("c:\\windows\\"):
        return None, f"Monitoring Windows OS directory is restricted: {norm}"
    return norm, None


def get_owned_target_or_404(db: Any, target_id: int, user: dict[str, Any]) -> dict[str, Any]:
    """
    Fetch a monitored_target enforcing strict ownership:
    - 'owner' can only access their own target_id (403/404 if owned by another user).
    - 'admin' can inspect any target in read-only investigative views.
    """
    row = db.execute(
        "SELECT mt.*, u.username AS owner_username, u.full_name AS owner_full_name "
        "FROM monitored_targets mt JOIN users u ON u.id = mt.owner_id "
        "WHERE mt.id = ?",
        (target_id,),
    ).fetchone()
    if row is None:
        abort(404)
    if user["role"] == "owner" and row["owner_id"] != user["id"]:
        abort(403)
    return dict(row)
