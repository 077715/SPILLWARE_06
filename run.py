"""Entrypoint for running the SPILLWARE web application locally on Windows."""

from __future__ import annotations

import os

from spillware import create_app

app = create_app()

if __name__ == "__main__":
    host = os.environ.get("SPILLWARE_HOST", "127.0.0.1")
    port = int(os.environ.get("SPILLWARE_PORT", "5000"))
    # use_reloader=False avoids spawning duplicate Watchdog Observer threads
    app.run(host=host, port=port, debug=False, use_reloader=False)
