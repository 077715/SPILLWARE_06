"""Centralized configuration for SPILLWARE (supports local Windows mode and hybrid Cloud mode)."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _normalize_database_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://") :]
    return url


def _detect_mode(database_url: str) -> str:
    explicit = (os.environ.get("SPILLWARE_MODE") or "").strip().lower()
    if explicit in ("local", "cloud"):
        return explicit
    if os.environ.get("RENDER") or database_url:
        return "cloud"
    return "local"


def _load_or_create_secret_key(instance_dir: Path) -> str:
    env_key = (os.environ.get("SPILLWARE_SECRET_KEY") or "").strip()
    if env_key:
        return env_key
    instance_dir.mkdir(parents=True, exist_ok=True)
    key_file = instance_dir / ".secret_key"
    if key_file.exists():
        stored = key_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    return generated


_RAW_DATABASE_URL = _normalize_database_url(
    os.environ.get("SPILLWARE_DATABASE_URL") or os.environ.get("DATABASE_URL") or ""
)
_APP_MODE = _detect_mode(_RAW_DATABASE_URL)
_HTTPS_MODE = _env_bool("SPILLWARE_HTTPS", default=bool(os.environ.get("RENDER")))


class Config:
    """Base configuration for SPILLWARE."""

    APP_NAME = "SPILLWARE"
    APP_SUBTITLE = "Evidence-Driven Data Leak Investigation System"
    APP_VERSION = "1.0.0"
    SPILLWARE_MODE = _APP_MODE  # "local" (Windows standalone) or "cloud" (hybrid dashboard/API)
    INSTANCE_DIR = BASE_DIR / "instance"
    DATABASE_PATH = INSTANCE_DIR / "spillware.db"
    DATABASE_URL = _RAW_DATABASE_URL
    REPORTS_DIR = INSTANCE_DIR / "reports"
    SECRET_KEY = _load_or_create_secret_key(INSTANCE_DIR)

    # Session, HTTPS & Auth hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _HTTPS_MODE
    SESSION_COOKIE_NAME = "spillware_session"
    PERMANENT_SESSION_LIFETIME = 60 * 60 * 8  # 8 hours
    PREFERRED_URL_SCHEME = "https" if _HTTPS_MODE else "http"
    ALLOW_LOCAL_OTP_PREVIEW = _env_bool(
        "SPILLWARE_ALLOW_LOCAL_OTP",
        default=(_APP_MODE == "local"),
    )

    # Monitoring, Agent & Integrity tuning
    HEARTBEAT_INTERVAL_SEC = 5.0
    USB_POLL_INTERVAL_SEC = 2.0
    COPYTRACE_WINDOW_SEC = 180.0
    TIME_DRIFT_WARNING_SEC = 3.0
    TIME_DRIFT_CRITICAL_SEC = 15.0
    MAX_HASH_FILE_BYTES = 256 * 1024 * 1024  # 256 MB safety cap for synchronous hashing
    DEFAULT_PAGE_SIZE = 25
    AGENT_REPLAY_WINDOW_SEC = 300
    AGENT_ONLINE_TIMEOUT_SEC = 180


class TestConfig(Config):
    """Isolated configuration for automated test runs."""

    TESTING = True
    SPILLWARE_MODE = "local"
    DATABASE_URL = ""
    SESSION_COOKIE_SECURE = False
    PREFERRED_URL_SCHEME = "http"
    ALLOW_LOCAL_OTP_PREVIEW = True
    SECRET_KEY = "spillware-test-secret-key-not-for-prod"
