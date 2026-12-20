# SPILLWARE — Evidence-Driven Data Leak Investigation System

**Version:** `v1.0.0`

SPILLWARE is a Windows file-safety, integrity verification, and forensic leak investigation platform that separates **directly observed evidence** from **correlated**, **possible**, and **confirmed** findings — without fabricating timelines or hiding monitoring gaps.

---

## Hybrid Architecture

SPILLWARE supports two seamless modes:

1. **Local Standalone Mode (`SPILLWARE_MODE=local`, default):**
   - Runs Flask + Waitress/Werkzeug directly on Windows with local SQLite (WAL mode) and in-process Watchdog/USB/pywin32 telemetry.
2. **Cloud + Windows Agent Hybrid Mode (`SPILLWARE_MODE=cloud`):**
   - **Cloud Web & API Tier** (Render Free Web Service + Neon Free PostgreSQL): hosts the 3D landing page, File Owner & Admin portals, Read-Only Interactive Demo (`/demo`), evidence ledger verification, on-demand PDF/HTML report exports, and signed HTTPS ingestion endpoints (`/api/agent/*`).
   - **Windows Monitoring Agent** (`agent/spillware_agent.py`): runs locally on the File Owner's Windows PC using `watchdog`, `psutil`, and `pywin32`, buffers events in a local SQLite spool (`agent_spool.db`) during cloud cold starts or offline windows, and syncs over HTTPS using **Bearer token + timestamp + nonce replay protection + HMAC-SHA256 payload digest**.

---

## Core Modules & Evidence Honesty Model

Every finding is tagged explicitly:
- **Observed:** Directly seen file creation/modification/deletion/rename (`watchdog`), SHA-256 baseline/version digest, USB plug/unplug (`psutil` + `GetDriveTypeW` + `IOCTL_STORAGE_QUERY_PROPERTY` + `winreg`), Windows Event Log records (`pywin32`/`wevtutil`), or clock drift checks.
- **Correlated:** Temporal alignment between file modifications and USB drive insertion.
- **Possible:** Matching SHA-256 file digest found on a mounted USB drive (including renamed copies) with explicit statement of limitations (hash equality proves identical content, not operator intent).
- **Confirmed:** Cryptographically verified evidence-chain entries and confirmed target integrity events.

### Key Capabilities
- **File & Folder Integrity:** Streaming SHA-256 versioning and byte-delta version comparison.
- **Tamper-Evident Evidence Ledger:** Append-only SHA-256 hash chain (`verify_ledger()` + advisory lock serialization on PostgreSQL).
- **Monitoring Gap Transparency:** Honest `monitoring_gaps` logged on stops, restarts, or agent crashes.
- **Windows Clock Checks:** Compares UTC wall clock against `time.monotonic_ns()` across reboots and logs anomalies.
- **Windows Audit Collector:** Collects `System`, `Application`, `Kernel-PnP`, and `Security` (`4656`/`4663`/`4660`) Event Logs when permitted.
- **On-Demand PDF & HTML Exports:** Generates ReportLab PDF and HTML reports directly from persistent database records (works even on ephemeral cloud containers).
- **Read-Only Interactive Demo (`/demo`):** Safe simulated incident for visitors without a Windows Agent.

---

## Quick Start (Local Windows Mode)

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\python.exe run.py
```

Open `http://127.0.0.1:5000` in your browser.
- Initial local bootstrap Admin account defaults to `admin` unless overridden by `SPILLWARE_ADMIN_USER` / `SPILLWARE_ADMIN_PASS`.
- Run automated tests:
  ```powershell
  .\.venv\Scripts\pytest.exe -v
  ```

---

## Free Cloud Deployment (Render + Neon PostgreSQL)

1. Provision a free PostgreSQL database on **Neon** (`neon.tech`) and copy its `DATABASE_URL` (`postgresql://...?sslmode=require`).
2. Create a **Render** Web Service connected to this GitHub repository (using [`render.yaml`](render.yaml)):
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn --workers 2 --threads 2 --timeout 120 --bind 0.0.0.0:$PORT wsgi:app`
   - **Health Check:** `/healthz`
   - **Required Env Vars:** `SPILLWARE_MODE=cloud`, `SPILLWARE_HTTPS=true`, `SPILLWARE_ALLOW_LOCAL_OTP=false`, `DATABASE_URL`, `SPILLWARE_SECRET_KEY`, `SPILLWARE_ADMIN_PASS`.
3. Pair your Windows PC Agent:
   - Sign in as an Admin-approved File Owner on your live HTTPS dashboard.
   - Click **+ Generate Token** under **Windows Monitoring Agent**.
   - On Windows:
     ```powershell
     pip install -r agent\requirements-agent.txt
     python -m agent.spillware_agent --server https://your-app.onrender.com --token spw_... --watch "E:\YourFolder"
     ```

### Honest Free-Tier Constraints
- **Container Sleep:** Free Render web instances sleep after ~15 minutes of inactivity (~50–60s cold start). The Windows Agent automatically spools events locally in SQLite and uploads them when the server wakes.
- **No Cloud-Side Local File Watching:** Remote cloud servers cannot watch your Windows folders or USB ports directly — real endpoint observation requires running `agent/spillware_agent.py` on Windows.
- **Ephemeral Container Disk:** All persistent state lives in PostgreSQL (`DATABASE_URL`), and downloadable PDF/HTML reports regenerate dynamically from DB evidence.
- **Public OTP Security:** `SPILLWARE_ALLOW_LOCAL_OTP=false` prevents on-screen OTP exposure in public cloud deployments; configure `SPILLWARE_SMTP_*` environment variables to enable live email OTPs.
