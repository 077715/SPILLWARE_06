"""Centralized configuration for SPILLWARE."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_or_create_secret_key(instance_dir: Path) -> str:
    env_key = os.environ.get("SPILLWARE_SECRET_KEY")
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


class Config:
    """Base configuration for SPILLWARE."""

    APP_NAME = "SPILLWARE"
    APP_SUBTITLE = "Evidence-Driven Data Leak Investigation System"
    INSTANCE_DIR = BASE_DIR / "instance"
    DATABASE_PATH = INSTANCE_DIR / "spillware.db"
    REPORTS_DIR = INSTANCE_DIR / "reports"
    SECRET_KEY = _load_or_create_secret_key(INSTANCE_DIR)

    # Session & cookie security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_NAME = "spillware_session"
    PERMANENT_SESSION_LIFETIME = 60 * 60 * 8  # 8 hours

    # Monitoring & integrity tuning
    HEARTBEAT_INTERVAL_SEC = 5.0
    USB_POLL_INTERVAL_SEC = 2.0
    COPYTRACE_WINDOW_SEC = 180.0
    TIME_DRIFT_WARNING_SEC = 3.0
    TIME_DRIFT_CRITICAL_SEC = 15.0
    MAX_HASH_FILE_BYTES = 256 * 1024 * 1024  # 256 MB safety cap for synchronous hashing
    DEFAULT_PAGE_SIZE = 25


class TestConfig(Config):
    """Isolated configuration for automated test runs."""

    TESTING = True
    SECRET_KEY = "spillware-test-secret-key-not-for-prod"
