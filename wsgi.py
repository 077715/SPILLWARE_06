"""WSGI entrypoint for deploying SPILLWARE with production WSGI servers (e.g., Waitress)."""

from __future__ import annotations

from spillware import create_app

app = create_app()
