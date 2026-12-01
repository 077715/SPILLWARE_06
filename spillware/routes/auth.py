"""Authentication, common Home page, File Owner registration, and controlled Admin access routes."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path

from flask import Blueprint, Response, current_app, flash, g, redirect, render_template, request, session, url_for

from spillware.database import get_db
from spillware.security import get_csrf_token, hash_password, verify_password
from spillware.services.ledger import append_ledger_entry
from spillware.services.time_integrity import capture_timestamps

auth_bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

ADMIN_RATE_LIMIT_MAX = 5
ADMIN_RATE_LIMIT_WINDOW_SEC = 600
ADMIN_RATE_LIMIT_LOCK_SEC = 300
FORGOT_PW_RATE_LIMIT_MAX = 5


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _client_rate_key() -> str:
    return (request.remote_addr or "127.0.0.1").strip()


def _check_rate_limit(db, scope: str, rate_key: str) -> int | None:
    row = db.execute(
        "SELECT * FROM login_rate_limits WHERE scope = ? AND rate_key = ?",
        (scope, rate_key),
    ).fetchone()
    if row is None or not row["locked_until"]:
        return None
    try:
        locked_until = datetime.fromisoformat(row["locked_until"])
    except ValueError:
        return None
    now = _utc_now()
    if locked_until > now:
        return max(1, int((locked_until - now).total_seconds()))
    db.execute(
        "DELETE FROM login_rate_limits WHERE scope = ? AND rate_key = ?",
        (scope, rate_key),
    )
    db.commit()
    return None


def _record_failed_attempt(
    db,
    scope: str,
    rate_key: str,
    *,
    max_attempts: int,
    window_sec: int,
    lock_sec: int,
) -> tuple[int, int | None]:
    now = _utc_now()
    now_iso = now.isoformat()
    row = db.execute(
        "SELECT * FROM login_rate_limits WHERE scope = ? AND rate_key = ?",
        (scope, rate_key),
    ).fetchone()

    if row is None:
        failed_count = 1
        window_start = now_iso
        locked_until = now + timedelta(seconds=lock_sec) if failed_count >= max_attempts else None
        db.execute(
            """
            INSERT INTO login_rate_limits (scope, rate_key, failed_count, window_started_at, locked_until, last_attempt_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (scope, rate_key, failed_count, window_start, locked_until.isoformat() if locked_until else None, now_iso),
        )
    else:
        try:
            win_dt = datetime.fromisoformat(row["window_started_at"])
        except ValueError:
            win_dt = now - timedelta(seconds=window_sec + 1)

        if (now - win_dt).total_seconds() > window_sec:
            failed_count = 1
            window_start = now_iso
        else:
            failed_count = int(row["failed_count"]) + 1
            window_start = row["window_started_at"]

        locked_until = now + timedelta(seconds=lock_sec) if failed_count >= max_attempts else None
        db.execute(
            """
            UPDATE login_rate_limits
            SET failed_count = ?, window_started_at = ?, locked_until = ?, last_attempt_at = ?
            WHERE scope = ? AND rate_key = ?
            """,
            (failed_count, window_start, locked_until.isoformat() if locked_until else None, now_iso, scope, rate_key),
        )
    db.commit()
    if failed_count >= max_attempts:
        return 0, lock_sec
    return max_attempts - failed_count, None


def _clear_rate_limit(db, scope: str, rate_key: str) -> None:
    db.execute(
        "DELETE FROM login_rate_limits WHERE scope = ? AND rate_key = ?",
        (scope, rate_key),
    )


@auth_bp.route("/")
@auth_bp.route("/welcome")
def index():
    """Scroll-driven 3D homepage for SPILLWARE."""
    return render_template("spillware_home.html")


@auth_bp.route("/classic")
def classic_home():
    """Legacy static homepage."""
    return render_template("home/index.html")


@auth_bp.route("/favicon.ico")
def favicon():
    """Serve crisp SVG brand favicon so browsers never log a 404."""
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        '<rect width="32" height="32" rx="7" fill="#0f3a40"/>'
        '<path d="M7 11h18M7 16h12M7 21h18" stroke="#b8ff3b" stroke-width="2.6" stroke-linecap="round"/>'
        '<circle cx="24" cy="16" r="2.8" fill="#ff6b2c"/>'
        '</svg>'
    )
    return Response(svg, mimetype="image/svg+xml")


@auth_bp.route("/admin-access")
def admin_access():
    """Dedicated Administrator Sign In / Controlled Registration page."""
    if getattr(g, "current_user", None) is not None:
        if g.current_user["role"] == "admin":
            return redirect(url_for("admin.dashboard"))
        return redirect(url_for("owner.dashboard"))
    return render_template("auth/admin_access.html")


def _validate_login_identifier(identifier: str) -> str | None:
    if not identifier:
        return "Enter your username or email address."
    if identifier.isdigit():
        return "Username cannot contain numbers only. Include both letters and numbers (or enter your email)."
    if "@" in identifier:
        if not EMAIL_RE.match(identifier):
            return "Email address is incomplete. Enter a valid email like name@example.com."
        return None
    if not USERNAME_RE.match(identifier):
        return "Username must be 3-32 characters using letters, numbers, _, ., or -."
    return None


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if getattr(g, "current_user", None) is not None:
        if g.current_user["role"] == "admin":
            return redirect(url_for("admin.dashboard"))
        return redirect(url_for("owner.dashboard"))

    if request.method == "POST":
        identifier = (request.form.get("identifier") or request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        expected_role = (request.form.get("expected_role") or "").strip().lower()
        error_target = "auth.admin_access" if expected_role == "admin" else "auth.login"

        id_err = _validate_login_identifier(identifier)
        if id_err or not password or not password.strip():
            flash(id_err or "Enter your password.", "danger")
            return render_template(
                "auth/admin_access.html" if expected_role == "admin" else "auth/login.html"
            ), 400

        db = get_db()
        rate_key = _client_rate_key()
        if expected_role == "admin":
            wait_sec = _check_rate_limit(db, "admin_login", rate_key)
            if wait_sec is not None:
                flash(
                    f"Too many failed Admin sign-in attempts. Wait {wait_sec} second(s) before trying again.",
                    "danger",
                )
                return render_template("auth/admin_access.html"), 429

        user = db.execute(
            "SELECT * FROM users WHERE username = ? OR LOWER(email) = LOWER(?)",
            (identifier, identifier),
        ).fetchone()

        is_admin_target = expected_role == "admin" or (user is not None and user["role"] == "admin")
        if is_admin_target and expected_role != "admin":
            wait_sec = _check_rate_limit(db, "admin_login", rate_key)
            if wait_sec is not None:
                flash(
                    f"Too many failed Admin sign-in attempts. Wait {wait_sec} second(s) before trying again.",
                    "danger",
                )
                return render_template("auth/login.html"), 429

        if user is None or not verify_password(user["password_hash"], password):
            if is_admin_target:
                rem, lock_sec = _record_failed_attempt(
                    db,
                    "admin_login",
                    rate_key,
                    max_attempts=ADMIN_RATE_LIMIT_MAX,
                    window_sec=ADMIN_RATE_LIMIT_WINDOW_SEC,
                    lock_sec=ADMIN_RATE_LIMIT_LOCK_SEC,
                )
                if lock_sec is not None:
                    wall_ts, mono_ns = capture_timestamps()
                    append_ledger_entry(
                        db,
                        owner_id=None,
                        record_type="admin_login_rate_limited",
                        record_ref_id=user["id"] if user else None,
                        payload={"identifier": identifier, "rate_key": rate_key, "lock_seconds": lock_sec},
                        wall_timestamp=wall_ts,
                        mono_ns=mono_ns,
                    )
                    db.commit()
                    flash(
                        f"Too many failed Admin sign-in attempts. Locked for {lock_sec // 60} minutes.",
                        "danger",
                    )
                    return render_template(
                        "auth/admin_access.html" if expected_role == "admin" else "auth/login.html"
                    ), 429
                flash(
                    f"Invalid email/username or password. {rem} Admin attempt(s) left before temporary lockout.",
                    "danger",
                )
            else:
                flash("Invalid email/username or password.", "danger")
            return render_template(
                "auth/admin_access.html" if expected_role == "admin" else "auth/login.html"
            ), 401

        if expected_role in ("admin", "owner") and user["role"] != expected_role:
            flash(
                f"This account holds role '{user['role'].upper()}'. Use the {user['role'].title()} sign-in portal.",
                "warning",
            )
            return render_template(
                "auth/admin_access.html" if expected_role == "admin" else "auth/login.html"
            ), 403

        if user["approval_status"] == "pending":
            flash(
                "Waiting till Admin approves: your account registration is pending Administrator approval before you can sign in.",
                "warning",
            )
            return render_template(
                "auth/admin_access.html" if expected_role == "admin" else "auth/login.html"
            ), 403

        if user["approval_status"] == "rejected":
            flash("Your account registration was rejected by an Administrator.", "danger")
            return render_template(
                "auth/admin_access.html" if expected_role == "admin" else "auth/login.html"
            ), 403

        if not user["is_active"]:
            flash("This account is disabled. Contact your SPILLWARE administrator.", "danger")
            return render_template(
                "auth/admin_access.html" if expected_role == "admin" else "auth/login.html"
            ), 403

        if user["role"] == "admin":
            _clear_rate_limit(db, "admin_login", rate_key)

        wall_ts, mono_ns = capture_timestamps()
        db.execute(
            "UPDATE users SET last_login_at = ? WHERE id = ?",
            (wall_ts, user["id"]),
        )
        append_ledger_entry(
            db,
            owner_id=user["id"] if user["role"] == "owner" else None,
            record_type="user_login",
            record_ref_id=user["id"],
            payload={"username": user["username"], "role": user["role"]},
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )
        db.commit()

        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["role"] = user["role"]
        get_csrf_token()

        flash(f"Signed in as {user['full_name']} ({user['role'].upper()}).", "success")
        if user["role"] == "admin":
            return redirect(url_for("admin.dashboard"))
        return redirect(url_for("owner.dashboard"))

    return render_template("auth/login.html")


def _validate_registration_fields():
    username = (request.form.get("username") or "").strip()
    full_name = (request.form.get("full_name") or "").strip()
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""
    confirm_password = request.form.get("confirm_password") or ""

    if username.isdigit():
        return None, "Username cannot contain numbers only. Include both letters and numbers."
    if not USERNAME_RE.match(username):
        return None, "Username must be 3-32 characters (letters, numbers, _, ., -)."
    if len(full_name) < 2 or full_name.isdigit():
        return None, "Full name must be at least 2 characters and include letters."
    if not EMAIL_RE.match(email):
        return None, "Enter a valid email address."
    if len(password) < 8:
        return None, "Password must be at least 8 characters."
    if confirm_password != password:
        return None, "Password and Confirm Password must match."
    return {
        "username": username,
        "full_name": full_name,
        "email": email,
        "password": password,
    }, None


@auth_bp.route("/register", methods=["GET", "POST"])
def register_owner():
    """Self-registration strictly for File Owners (awaits Admin approval)."""
    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("auth.index"))
    if request.method == "GET":
        return redirect(url_for("auth.login", tab="register"))

    data, err = _validate_registration_fields()
    if err or data is None:
        flash(err or "Invalid registration details.", "danger")
        return redirect(url_for("auth.login", tab="register"))

    db = get_db()
    dup = db.execute(
        "SELECT id FROM users WHERE username = ? OR LOWER(email) = LOWER(?)",
        (data["username"], data["email"]),
    ).fetchone()
    if dup is not None:
        flash("Username or email address is already registered.", "danger")
        return redirect(url_for("auth.login", tab="register"))

    wall_ts, mono_ns = capture_timestamps()
    cur = db.execute(
        """
        INSERT INTO users (
            username, full_name, email, password_hash,
            role, approval_status, is_active, created_at
        ) VALUES (?, ?, ?, ?, 'owner', 'pending', 0, ?)
        """,
        (data["username"], data["full_name"], data["email"], hash_password(data["password"]), wall_ts),
    )
    new_id = int(cur.lastrowid)
    append_ledger_entry(
        db,
        owner_id=new_id,
        record_type="owner_self_registered",
        record_ref_id=new_id,
        payload={"username": data["username"], "email": data["email"], "approval_status": "pending"},
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )
    db.commit()

    flash(
        f"File Owner registration submitted for '{data['username']}'. An Administrator must approve your account before sign-in.",
        "info",
    )
    return redirect(url_for("auth.login"))


@auth_bp.route("/admin-register", methods=["GET", "POST"])
def register_admin():
    """
    Controlled Administrator registration:
    - Never grants immediate unrestricted admin privileges publicly.
    - If an approved admin already exists, the request is queued as 'pending' (is_active = 0)
      unless a valid host-configured SPILLWARE_ADMIN_SETUP_KEY is supplied.
    """
    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("auth.index"))
    if request.method == "GET":
        return redirect(url_for("auth.admin_access", tab="register"))

    data, err = _validate_registration_fields()
    if err or data is None:
        flash(err or "Invalid administrator registration details.", "danger")
        return redirect(url_for("auth.admin_access", tab="register"))

    db = get_db()
    dup = db.execute(
        "SELECT id FROM users WHERE username = ? OR LOWER(email) = LOWER(?)",
        (data["username"], data["email"]),
    ).fetchone()
    if dup is not None:
        flash("Username or email address is already registered.", "danger")
        return redirect(url_for("auth.admin_access", tab="register"))

    setup_key_submitted = (request.form.get("setup_key") or "").strip()
    configured_setup_key = os.environ.get("SPILLWARE_ADMIN_SETUP_KEY", "")
    existing_admin_count = int(
        db.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND approval_status = 'approved'").fetchone()[0]
    )

    has_valid_setup_key = bool(configured_setup_key) and secrets.compare_digest(
        setup_key_submitted, configured_setup_key
    )
    if existing_admin_count == 0 or has_valid_setup_key:
        approval_status = "approved"
        is_active = 1
    else:
        approval_status = "pending"
        is_active = 0

    wall_ts, mono_ns = capture_timestamps()
    cur = db.execute(
        """
        INSERT INTO users (
            username, full_name, email, password_hash,
            role, approval_status, is_active, created_at
        ) VALUES (?, ?, ?, ?, 'admin', ?, ?, ?)
        """,
        (
            data["username"],
            data["full_name"],
            data["email"],
            hash_password(data["password"]),
            approval_status,
            is_active,
            wall_ts,
        ),
    )
    new_id = int(cur.lastrowid)
    append_ledger_entry(
        db,
        owner_id=None,
        record_type="admin_registration_requested",
        record_ref_id=new_id,
        payload={
            "username": data["username"],
            "email": data["email"],
            "approval_status": approval_status,
        },
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )
    db.commit()

    if approval_status == "approved":
        flash(f"Administrator account '{data['username']}' created. You may now sign in.", "success")
    else:
        flash(
            f"Administrator request submitted for '{data['username']}'. An existing Administrator must approve this request before sign-in is allowed.",
            "info",
        )
    return redirect(url_for("auth.admin_access"))


def _mask_email(email: str) -> str:
    if "@" not in email:
        return email
    local, dom = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "***"
    else:
        masked_local = local[:2] + "***"
    return f"{masked_local}@{dom}"


def _send_owner_otp_email(recipient_email: str, full_name: str, otp_code: str) -> tuple[str, str]:
    """
    Send a 6-digit OTP email via configured SMTP settings, or store cleanly in local outbox when offline.
    Returns (delivery_mode, status_message).
    """
    masked = _mask_email(recipient_email)
    subject = "SPILLWARE One-Time Sign-In Code (OTP)"
    body = (
        f"Hello {full_name},\n\n"
        f"Your SPILLWARE File Owner verification code (OTP) is: {otp_code}\n"
        f"This code expires in 10 minutes and works once.\n"
    )

    smtp_host = (os.environ.get("SPILLWARE_SMTP_HOST") or "").strip()
    smtp_port = int(os.environ.get("SPILLWARE_SMTP_PORT") or "587")
    smtp_user = (os.environ.get("SPILLWARE_SMTP_USER") or "").strip()
    smtp_pass = os.environ.get("SPILLWARE_SMTP_PASS") or ""
    smtp_from = (os.environ.get("SPILLWARE_SMTP_FROM") or smtp_user or "noreply@spillware.local").strip()

    if smtp_host and not current_app.config.get("TESTING"):
        try:
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = smtp_from
            msg["To"] = recipient_email
            msg.set_content(body)
            if smtp_port == 465:
                with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10) as server:
                    if smtp_user:
                        server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                    server.starttls()
                    if smtp_user:
                        server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            return "smtp", f"A 6-digit OTP has been sent to {masked}."
        except Exception as exc:
            # Fall back cleanly to local outbox if host SMTP fails
            outbox_note = f"SMTP delivery failed ({exc}); "
    else:
        outbox_note = ""

    reports_dir = Path(current_app.config["REPORTS_DIR"])
    outbox_path = reports_dir.parent / "otp_outbox.log"
    outbox_path.parent.mkdir(parents=True, exist_ok=True)
    with outbox_path.open("a", encoding="utf-8") as fh:
        fh.write(f"--- TO: {recipient_email} | SUBJECT: {subject} ---\n{body}\n")

    return (
        "local_outbox",
        f"{outbox_note}Account approved! A 6-digit OTP was generated for {masked} (no live mail server configured, so use the local code shown below).",
    )


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """Step 1: Check Admin approval status for File Owner; if approved, email an OTP."""
    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("owner.dashboard" if g.current_user["role"] == "owner" else "admin.dashboard"))

    if request.method == "POST":
        identifier = (request.form.get("identifier") or request.form.get("email") or request.form.get("username") or "").strip()
        db = get_db()
        rate_key = _client_rate_key()

        wait_sec = _check_rate_limit(db, "forgot_password", rate_key)
        if wait_sec is not None:
            flash(f"Too many OTP requests. Wait {wait_sec} second(s) before trying again.", "danger")
            return render_template("auth/forgot_password.html"), 429

        id_err = _validate_login_identifier(identifier)
        if id_err:
            flash(id_err, "danger")
            return render_template("auth/forgot_password.html"), 400

        user = db.execute(
            "SELECT * FROM users WHERE (LOWER(email) = LOWER(?) OR username = ?) AND role = 'owner'",
            (identifier, identifier),
        ).fetchone()
        if user is None:
            rem, lock_sec = _record_failed_attempt(
                db,
                "forgot_password",
                rate_key,
                max_attempts=FORGOT_PW_RATE_LIMIT_MAX,
                window_sec=ADMIN_RATE_LIMIT_WINDOW_SEC,
                lock_sec=ADMIN_RATE_LIMIT_LOCK_SEC,
            )
            if lock_sec is not None:
                flash("Too many failed attempts. Please wait 5 minutes before trying again.", "danger")
                return render_template("auth/forgot_password.html"), 429
            flash(f"No File Owner account found for that email or username ({rem} attempt(s) left).", "danger")
            return render_template("auth/forgot_password.html"), 404

        if user["approval_status"] == "pending":
            flash(
                "Account not approved yet: Waiting till Admin approves your File Owner account before an OTP can be sent.",
                "warning",
            )
            return render_template("auth/forgot_password.html"), 403
        if user["approval_status"] == "rejected" or not user["is_active"]:
            flash("This File Owner account is disabled or rejected. Contact your Administrator.", "danger")
            return render_template("auth/forgot_password.html"), 403

        otp_code = f"{secrets.randbelow(1_000_000):06d}"
        otp_hash = hashlib.sha256(otp_code.encode("utf-8")).hexdigest()
        now = _utc_now()
        wall_ts, mono_ns = capture_timestamps()
        expires_at = (now + timedelta(minutes=10)).isoformat()

        delivery_mode, delivery_msg = _send_owner_otp_email(user["email"], user["full_name"], otp_code)

        db.execute(
            "UPDATE owner_otp_codes SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (wall_ts, user["id"]),
        )
        db.execute(
            """
            INSERT INTO owner_otp_codes (user_id, otp_hash, delivery_mode, failed_attempts, expires_at, created_at)
            VALUES (?, ?, ?, 0, ?, ?)
            """,
            (user["id"], otp_hash, delivery_mode, expires_at, wall_ts),
        )
        append_ledger_entry(
            db,
            owner_id=user["id"],
            record_type="owner_otp_sent",
            record_ref_id=user["id"],
            payload={"username": user["username"], "delivery_mode": delivery_mode},
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )
        _clear_rate_limit(db, "forgot_password", rate_key)
        db.commit()

        session["pending_otp_user_id"] = int(user["id"])
        if delivery_mode == "local_outbox":
            session["pending_otp_local_code"] = otp_code
        else:
            session.pop("pending_otp_local_code", None)

        flash(delivery_msg, "info")
        return redirect(url_for("auth.verify_otp"))

    return render_template("auth/forgot_password.html")


@auth_bp.route("/forgot-password/verify", methods=["GET", "POST"])
def verify_otp():
    """Step 2: Verify 6-digit OTP and sign the approved File Owner directly in (with optional new password)."""
    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("owner.dashboard" if g.current_user["role"] == "owner" else "admin.dashboard"))

    pending_uid = session.get("pending_otp_user_id")
    if not pending_uid:
        flash("Enter your File Owner email or username first to receive an OTP.", "warning")
        return redirect(url_for("auth.forgot_password"))

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ? AND role = 'owner'", (int(pending_uid),)).fetchone()
    if user is None or user["approval_status"] != "approved" or not user["is_active"]:
        session.pop("pending_otp_user_id", None)
        session.pop("pending_otp_local_code", None)
        flash("Account must be approved and active to sign in with OTP.", "warning")
        return redirect(url_for("auth.forgot_password"))

    otp_row = db.execute(
        "SELECT * FROM owner_otp_codes WHERE user_id = ? AND used_at IS NULL ORDER BY id DESC LIMIT 1",
        (int(pending_uid),),
    ).fetchone()

    expired_or_missing = otp_row is None
    if otp_row is not None:
        try:
            if datetime.fromisoformat(otp_row["expires_at"]) <= _utc_now():
                expired_or_missing = True
        except ValueError:
            expired_or_missing = True

    if expired_or_missing:
        session.pop("pending_otp_user_id", None)
        session.pop("pending_otp_local_code", None)
        flash("Your OTP code has expired. Please request a new OTP.", "danger")
        return redirect(url_for("auth.forgot_password"))

    masked_email = _mask_email(user["email"])
    local_otp_preview = session.get("pending_otp_local_code")

    if request.method == "POST":
        submitted_otp = (request.form.get("otp") or "").strip()
        new_password = request.form.get("new_password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        if not submitted_otp.isdigit() or len(submitted_otp) != 6:
            flash("Enter the 6-digit numeric OTP code.", "danger")
            return render_template(
                "auth/verify_otp.html",
                masked_email=masked_email,
                local_otp_preview=local_otp_preview,
            ), 400

        submitted_hash = hashlib.sha256(submitted_otp.encode("utf-8")).hexdigest()
        if not secrets.compare_digest(submitted_hash, otp_row["otp_hash"]):
            failed = int(otp_row["failed_attempts"]) + 1
            wall_ts, _ = capture_timestamps()
            if failed >= 5:
                db.execute(
                    "UPDATE owner_otp_codes SET failed_attempts = ?, used_at = ? WHERE id = ?",
                    (failed, wall_ts, otp_row["id"]),
                )
                db.commit()
                session.pop("pending_otp_user_id", None)
                session.pop("pending_otp_local_code", None)
                flash("Too many wrong OTP attempts. Request a new OTP code.", "danger")
                return redirect(url_for("auth.forgot_password"))

            db.execute(
                "UPDATE owner_otp_codes SET failed_attempts = ? WHERE id = ?",
                (failed, otp_row["id"]),
            )
            db.commit()
            flash(f"Wrong OTP code. {5 - failed} attempt(s) remaining.", "danger")
            return render_template(
                "auth/verify_otp.html",
                masked_email=masked_email,
                local_otp_preview=local_otp_preview,
            ), 401

        # Optional password update alongside OTP login
        if new_password or confirm_password:
            if len(new_password) < 8 or not re.search(r"[A-Za-z]", new_password) or not re.search(r"\d", new_password):
                flash("New password must be at least 8 characters with both letters and numbers.", "danger")
                return render_template(
                    "auth/verify_otp.html",
                    masked_email=masked_email,
                    local_otp_preview=local_otp_preview,
                ), 400
            if new_password != confirm_password:
                flash("New Password and Confirm Password must match.", "danger")
                return render_template(
                    "auth/verify_otp.html",
                    masked_email=masked_email,
                    local_otp_preview=local_otp_preview,
                ), 400

        wall_ts, mono_ns = capture_timestamps()
        db.execute(
            "UPDATE owner_otp_codes SET used_at = ? WHERE id = ?",
            (wall_ts, otp_row["id"]),
        )
        if new_password:
            db.execute(
                "UPDATE users SET password_hash = ?, last_login_at = ? WHERE id = ?",
                (hash_password(new_password), wall_ts, user["id"]),
            )
            append_ledger_entry(
                db,
                owner_id=user["id"],
                record_type="owner_password_reset_completed",
                record_ref_id=user["id"],
                payload={"username": user["username"], "via": "email_otp"},
                wall_timestamp=wall_ts,
                mono_ns=mono_ns,
            )
        else:
            db.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (wall_ts, user["id"]))

        append_ledger_entry(
            db,
            owner_id=user["id"],
            record_type="user_login",
            record_ref_id=user["id"],
            payload={"username": user["username"], "role": "owner", "method": "email_otp"},
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )
        db.commit()

        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["role"] = "owner"
        get_csrf_token()

        flash(f"Signed in with Email OTP as {user['full_name']}!", "success")
        return redirect(url_for("owner.dashboard"))

    return render_template(
        "auth/verify_otp.html",
        masked_email=masked_email,
        local_otp_preview=local_otp_preview,
    )


@auth_bp.route("/logout", methods=["POST"])
def logout():
    user = getattr(g, "current_user", None)
    if user is not None:
        db = get_db()
        wall_ts, mono_ns = capture_timestamps()
        append_ledger_entry(
            db,
            owner_id=user["id"] if user["role"] == "owner" else None,
            record_type="user_logout",
            record_ref_id=user["id"],
            payload={"username": user["username"], "role": user["role"]},
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )
        db.commit()
    session.clear()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.index"))
