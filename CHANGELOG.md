# Changelog

## v1.0.0 (2026-12-20)

### Added
- **Hybrid Cloud + Windows Agent Architecture:**
  - Dual-engine database compatibility layer (`spillware/database.py`) supporting local SQLite WAL and cloud PostgreSQL (`psycopg`), plus advisory-lock serialized hash-chain writes (`spillware/services/ledger.py`).
  - Standalone Windows Monitoring Agent (`agent/spillware_agent.py`, `agent/win_collector.py`, `agent/local_queue.py`) powered by `watchdog`, `psutil`, and `pywin32` with crash-safe local SQLite spooling (`agent_spool.db`).
  - Authenticated `/api/agent/*` HTTPS ingestion endpoints (`/heartbeat`, `/rotate-token`, `/events`, `/usb`, `/audit`) protected by SHA-256 hashed Bearer tokens, `X-Agent-Timestamp` replay windows, `X-Agent-Nonce` deduplication, and `X-Agent-Signature` HMAC-SHA256 payload digests.
  - Owner Dashboard agent management (register, one-time token display, rotate token, revoke).
- **Unified Manrope Typography:**
  - Applied Manrope consistently across the 3D homepage, auth pages, File Owner Dashboard, Admin Dashboard, ECharts charts, and HTML exports.
- **Cloud Deployment & Hardening:**
  - `render.yaml`, `.env.example`, updated `requirements.txt`, `agent/requirements-agent.txt`, `/healthz` endpoint, `Werkzeug ProxyFix`, conditional `SESSION_COOKIE_SECURE`, gated `ALLOW_LOCAL_OTP_PREVIEW`, randomized cloud bootstrap Admin secret if unset, and on-demand PDF/HTML report regeneration for ephemeral filesystems.
- **Automated Verification:**
  - Expanded test suite to 13 comprehensive test groups (`tests/test_spillware.py`).
