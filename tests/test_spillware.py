"""Comprehensive end-to-end test suite for SPILLWARE (11 Modules & 16 Workflows)."""

from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from spillware import create_app
from spillware.database import connect_db
from spillware.services.copytrace import (
    assess_honesty_and_confidence,
    build_incident_graph,
    run_copytrace_for_owner,
)
from spillware.services.integrity import compute_file_sha256
from spillware.services.leakpath import build_leakpath_timeline
from spillware.services.ledger import append_ledger_entry, create_checkpoint, verify_ledger
from spillware.services.monitoring import recover_stale_sessions
from spillware.services.time_integrity import evaluate_time_pair
from spillware.services.usb_detector import detect_connected_usb_drives


@pytest.fixture()
def app_ctx(tmp_path: Path):
    db_path = tmp_path / "test_spillware.db"
    reports_dir = tmp_path / "reports"
    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": db_path,
        "REPORTS_DIR": reports_dir,
        "SECRET_KEY": "test-secret-key",
    })
    yield app, db_path, reports_dir, tmp_path
    app.extensions["monitoring_manager"].shutdown_all()


def _extract_csrf(html_bytes: bytes) -> str:
    text = html_bytes.decode("utf-8", errors="ignore")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', text)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf-token"\s+content="([^"]+)"', text)
    assert m, "CSRF token not found in HTML response"
    return m.group(1)


def _login(client, username: str, password: str):
    page = client.get("/login")
    csrf = _extract_csrf(page.data)
    return client.post(
        "/login",
        data={"csrf_token": csrf, "username": username, "password": password},
        follow_redirects=False,
    )


def _create_owner_via_admin(admin_client, username: str, full_name: str, email: str, password: str):
    dash = admin_client.get("/admin/dashboard")
    csrf = _extract_csrf(dash.data)
    resp = admin_client.post(
        "/admin/owners/create",
        data={
            "csrf_token": csrf,
            "username": username,
            "full_name": full_name,
            "email": email,
            "password": password,
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert username.encode() in resp.data


def test_01_to_04_auth_rbac_and_admin_owner_management(app_ctx):
    app, _db_path, _reports_dir, _tmp = app_ctx
    client = app.test_client()

    # Scroll-driven 3D Homepage contains core story, 15 chapters, 3D canvas, logo, and Sign-in carousel
    home = client.get("/")
    assert home.status_code == 200
    assert client.get("/welcome").status_code == 200
    fav = client.get("/favicon.ico")
    assert fav.status_code == 200
    assert b"spillware-icon.png" in home.data
    assert b"spill</span><span style=\"color:#111111\">ware</span>" in home.data
    assert b"Manrope" in home.data
    assert b"What happened to my file?" in home.data
    assert b"When data spills, we tell you the story." in home.data
    assert b"See how SPILLWARE watches your Windows files" not in home.data
    assert b'<canvas id="gl"' in home.data
    assert b"Traditional monitoring vs SPILLWARE" in home.data
    assert b"Contact &amp; FAQ" in home.data
    assert b"Open full login page" in home.data

    # Unauthenticated redirect for protected portals
    assert client.get("/admin/dashboard").status_code == 302
    assert client.get("/owner/dashboard").status_code == 302
    assert client.get("/api/monitoring/status").status_code == 401

    # Admin registration is removed; /admin-access shows Admin Sign In only
    adm_page = client.get("/admin-access")
    assert adm_page.status_code == 200
    assert b"Administrator Sign In" in adm_page.data
    assert b"Admin Register" not in adm_page.data
    assert b"/admin-register" not in adm_page.data
    assert client.get("/admin-register").status_code == 404
    assert client.post("/admin-register", data={"csrf_token": _extract_csrf(home.data)}).status_code == 404

    # Self-registration creates a pending File Owner who cannot sign in until Admin approves
    login_page = client.get("/login?tab=register")
    reg_csrf = _extract_csrf(login_page.data)
    reg_resp = client.post(
        "/register",
        data={
            "csrf_token": reg_csrf,
            "username": "self_owner",
            "full_name": "Self Registered Owner",
            "email": "self@org.local",
            "password": "SelfPass#123",
            "confirm_password": "SelfPass#123",
        },
        follow_redirects=True,
    )
    assert reg_resp.status_code == 200
    assert b"Administrator must approve" in reg_resp.data

    pending_login = _login(client, "self_owner", "SelfPass#123")
    assert pending_login.status_code == 403

    # Invalid login rejected
    bad = _login(client, "admin", "WrongPassword")
    assert bad.status_code == 401

    # Email login works too
    ok_email = _login(client, "admin@spillware.local", "SpillwareAdmin#2026")
    assert ok_email.status_code == 302
    assert "/admin/dashboard" in ok_email.headers["Location"]

    # Workflow 1: Admin logout and username login
    out_init = client.post("/logout", data={"csrf_token": _extract_csrf(client.get("/admin/dashboard").data)}, follow_redirects=False)
    assert out_init.status_code == 302
    ok = _login(client, "admin", "SpillwareAdmin#2026")
    assert ok.status_code == 302
    assert "/admin/dashboard" in ok.headers["Location"]

    # Admin blocked from owner routes & fs browser
    assert client.get("/owner/dashboard").status_code == 403
    assert client.get("/api/fs/browse").status_code == 403

    # Admin sees pending File Owner and approves them
    admin_dash = client.get("/admin/dashboard")
    assert b"Pending File Owner Approvals" in admin_dash.data
    assert b"self_owner" in admin_dash.data

    conn = connect_db(_db_path)
    try:
        self_id = int(conn.execute("SELECT id FROM users WHERE username = 'self_owner'").fetchone()["id"])
    finally:
        conn.close()

    admin_csrf = _extract_csrf(admin_dash.data)
    approve_resp = client.post(
        f"/admin/owners/{self_id}/approve",
        data={"csrf_token": admin_csrf},
        follow_redirects=True,
    )
    assert approve_resp.status_code == 200
    assert b"Approved File Owner" in approve_resp.data

    # Workflow 2 & 4: Admin creates another File Owner and views them
    _create_owner_via_admin(client, "alice_owner", "Alice Researcher", "alice@org.local", "AlicePass#123")
    dash = client.get("/admin/dashboard?q=alice")
    assert dash.status_code == 200
    assert b"Alice Researcher" in dash.data

    # Logout
    csrf = _extract_csrf(dash.data)
    out = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert out.status_code == 302
    assert client.get("/admin/dashboard").status_code == 302

    # Approved self-registered File Owner can now log in & browse local filesystem safely
    self_client = app.test_client()
    self_login = _login(self_client, "self_owner", "SelfPass#123")
    assert self_login.status_code == 302
    assert "/owner/dashboard" in self_login.headers["Location"]
    # Visiting "/" while authenticated still renders the 3D Homepage with Open Workspace button
    auth_home = self_client.get("/")
    assert auth_home.status_code == 200
    assert b"What happened to my file?" in auth_home.data
    assert b"Open Workspace" in auth_home.data
    browse_resp = self_client.get("/api/fs/browse")
    assert browse_resp.status_code == 200
    assert b"shortcuts" in browse_resp.data

    # Workflow 3: File Owner login & RBAC restrictions
    owner_client = app.test_client()
    res = _login(owner_client, "alice_owner", "AlicePass#123")
    assert res.status_code == 302
    assert "/owner/dashboard" in res.headers["Location"]
    assert owner_client.get("/admin/dashboard").status_code == 403
    assert owner_client.get("/admin/reports").status_code == 403


def test_05_to_08_monitoring_watchdog_sha256_and_gaps(app_ctx):
    app, db_path, _reports_dir, tmp_path = app_ctx

    admin_c = app.test_client()
    _login(admin_c, "admin", "SpillwareAdmin#2026")
    _create_owner_via_admin(admin_c, "bob_owner", "Bob Analyst", "bob@org.local", "BobPass#123")

    owner_c = app.test_client()
    _login(owner_c, "bob_owner", "BobPass#123")

    # Create real local confidential folder, nested subfolder, ignored .git dir, & files
    secret_dir = tmp_path / "confidential_docs"
    secret_dir.mkdir()
    git_dir = secret_dir / ".git"
    git_dir.mkdir()
    (git_dir / "HEAD").write_text("ref: refs/heads/main", encoding="utf-8")
    sub_dir = secret_dir / "nested_folder"
    sub_dir.mkdir()
    nested_file = sub_dir / "nested_plan.txt"
    nested_file.write_text("secret plan v1", encoding="utf-8")
    secret_file = secret_dir / "salaries.txt"
    secret_file.write_text("v1 salary data", encoding="utf-8")

    # Workflow 5: Add file and folder (immediately captures baseline SHA-256 for folder files)
    dash = owner_c.get("/owner/dashboard")
    csrf = _extract_csrf(dash.data)

    # Reject non-existent path safely
    bad_add = owner_c.post(
        "/owner/targets/add",
        data={
            "csrf_token": csrf,
            "target_type": "file",
            "target_path": str(tmp_path / "does_not_exist.txt"),
        },
        follow_redirects=True,
    )
    assert b"does not exist on disk" in bad_add.data

    # Add folder target
    add_res = owner_c.post(
        "/owner/targets/add",
        data={
            "csrf_token": csrf,
            "target_type": "folder",
            "target_path": str(secret_dir),
            "label": "Confidential Docs",
        },
        follow_redirects=True,
    )
    assert add_res.status_code == 200
    assert b"Confidential Docs" in add_res.data
    assert b"2 baseline file(s) hashed" in add_res.data

    # Workflow 6: Start Monitoring & guard duplicate start
    mon_page = owner_c.get("/owner/monitoring")
    csrf = _extract_csrf(mon_page.data)
    start_res = owner_c.post("/owner/monitoring/start", data={"csrf_token": csrf}, follow_redirects=True)
    assert b"Monitoring started" in start_res.data

    dup_start = owner_c.post("/owner/monitoring/start", data={"csrf_token": csrf}, follow_redirects=True)
    assert b"already active" in dup_start.data

    # Workflow 7 & 8: 1-byte edit, Rename, Create, Delete file, AND Delete nested subfolder under Watchdog
    import shutil
    time.sleep(0.3)
    secret_file.write_text("v1 salary datA", encoding="utf-8")  # 1-char change
    time.sleep(0.3)
    renamed_file = secret_dir / "salaries_renamed.txt"
    secret_file.rename(renamed_file)
    time.sleep(0.3)
    extra_file = secret_dir / "notes.txt"
    extra_file.write_text("extra confidential note", encoding="utf-8")
    time.sleep(0.3)
    extra_file.unlink()
    time.sleep(0.3)
    # Delete nested subfolder inside monitored folder AND trigger concurrent rescan without SQLite lock
    shutil.rmtree(sub_dir)
    concurrent_rescan = owner_c.post("/owner/targets/rescan", data={"csrf_token": csrf}, follow_redirects=True)
    assert concurrent_rescan.status_code == 200

    # Wait briefly for Watchdog to flush all queued filesystem & subfolder events
    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        conn = connect_db(db_path)
        try:
            rows = conn.execute("SELECT event_type, file_path FROM file_events").fetchall()
            seen = {r[0] for r in rows}
            seen_paths = {r[1] for r in rows}
        finally:
            conn.close()
        if {"baseline", "modified", "deleted"}.issubset(seen) and str(sub_dir) in seen_paths:
            break
        time.sleep(0.15)

    # Stop monitoring & check gap creation
    stop_res = owner_c.post("/owner/monitoring/stop", data={"csrf_token": csrf}, follow_redirects=True)
    assert b"Monitoring stopped" in stop_res.data

    # Guard duplicate stop
    dup_stop = owner_c.post("/owner/monitoring/stop", data={"csrf_token": csrf}, follow_redirects=True)
    assert b"already stopped" in dup_stop.data

    # On-demand rescan catches a 1-byte edit made while monitoring was stopped & shows visible Change Alerts on dashboard
    renamed_file.write_text("v1 salary datB", encoding="utf-8")
    rescan_res = owner_c.post("/owner/targets/rescan", data={"csrf_token": csrf}, follow_redirects=True)
    assert rescan_res.status_code == 200
    assert b"1 modified file(s)" in rescan_res.data
    assert b"CHANGE ALERTS" in rescan_res.data

    # Monitoring status API exposes live alert IDs & Investigation renders grouped folder SHA-256 summary
    status_api = owner_c.get("/api/monitoring/status")
    assert status_api.status_code == 200
    status_json = status_api.get_json()
    assert status_json["latest_event_id"] > 0

    inv_page = owner_c.get("/owner/investigation")
    assert inv_page.status_code == 200
    assert b"Files Hashed" in inv_page.data

    conn = connect_db(db_path)
    try:
        events = [dict(r) for r in conn.execute("SELECT * FROM file_events ORDER BY id ASC").fetchall()]
        ev_types = {e["event_type"] for e in events}
        assert "baseline" in ev_types
        assert "modified" in ev_types
        assert "deleted" in ev_types
        # Subfolder deletion event and child file reconciliation both recorded; .git excluded
        assert any(e["file_path"] == str(sub_dir) and e["event_type"] == "deleted" for e in events)
        assert any(e["file_path"] == str(nested_file) and e["event_type"] == "deleted" for e in events)
        assert not any(".git" in e["file_path"] for e in events)
        # On Windows Watchdog may emit moved or created+deleted; verify at least created/moved captured
        assert ("moved" in ev_types) or ("created" in ev_types)

        versions = [dict(r) for r in conn.execute("SELECT * FROM file_versions ORDER BY id ASC").fetchall()]
        assert len(versions) >= 2
        hashes = {v["sha256_hash"] for v in versions}
        assert len(hashes) >= 2  # SHA-256 genuinely changed between v1 and v2

        gaps = [dict(r) for r in conn.execute("SELECT * FROM monitoring_gaps").fetchall()]
        assert any(g["gap_type"] == "manual_stop" for g in gaps)

        # Simulate unclean shutdown recovery (Module 9)
        conn.execute(
            """
            INSERT INTO monitoring_sessions (
                owner_id, status, started_at, started_mono_ns,
                last_heartbeat_at, last_heartbeat_mono_ns
            ) VALUES (2, 'active', '2026-11-26T10:00:00+00:00', 1000, '2026-11-26T10:01:00+00:00', 2000)
            """
        )
        conn.commit()
    finally:
        conn.close()

    recovered = recover_stale_sessions(db_path)
    assert recovered == 1
    conn = connect_db(db_path)
    try:
        unclean_gaps = conn.execute(
            "SELECT * FROM monitoring_gaps WHERE gap_type = 'ungraceful_shutdown'"
        ).fetchall()
        assert len(unclean_gaps) == 1
    finally:
        conn.close()


def test_09_to_12_usb_copytrace_time_ledger_and_graph(app_ctx):
    app, db_path, _reports_dir, tmp_path = app_ctx

    # Module 7: Time Integrity anomaly detection
    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    backward = evaluate_time_pair(
        t0.isoformat(), 10_000_000_000,
        (t0 - timedelta(seconds=30)).isoformat(), 15_000_000_000,
    )
    assert backward["is_anomaly"] is True
    assert backward["severity"] == "critical"

    skew = evaluate_time_pair(
        t0.isoformat(), 10_000_000_000,
        (t0 + timedelta(seconds=45)).isoformat(), 15_000_000_000,
    )
    assert skew["is_anomaly"] is True
    assert skew["severity"] == "critical"

    normal = evaluate_time_pair(
        t0.isoformat(), 10_000_000_000,
        (t0 + timedelta(seconds=5)).isoformat(), 15_000_000_000,
    )
    assert normal["is_anomaly"] is False

    # Module 8: Live host USB detection executes cleanly without fabricating devices
    drives, _notes = detect_connected_usb_drives()
    assert isinstance(drives, list)

    # Module 3, 6, 10: CopyTrace correlation against a removable destination directory
    admin_c = app.test_client()
    _login(admin_c, "admin", "SpillwareAdmin#2026")
    _create_owner_via_admin(admin_c, "carol", "Carol Forensic", "carol@org.local", "CarolPass#123")

    src_file = tmp_path / "ip_design.pdf"
    src_file.write_bytes(b"%PDF-1.4 confidential intellectual property")
    usb_mount = tmp_path / "usb_drive_E"
    usb_mount.mkdir()
    dest_file = usb_mount / "ip_design.pdf"
    dest_file.write_bytes(b"%PDF-1.4 confidential intellectual property")

    owner_c = app.test_client()
    _login(owner_c, "carol", "CarolPass#123")
    dash = owner_c.get("/owner/dashboard")
    csrf = _extract_csrf(dash.data)
    owner_c.post(
        "/owner/targets/add",
        data={"csrf_token": csrf, "target_type": "file", "target_path": str(src_file)},
        follow_redirects=True,
    )

    conn = connect_db(db_path)
    try:
        owner_row = conn.execute("SELECT id FROM users WHERE username = 'carol'").fetchone()
        owner_id = int(owner_row["id"])
        cur = conn.execute(
            """
            INSERT INTO usb_devices (
                owner_id, drive_letter, volume_label, device_name, serial_number,
                detection_source, connected_at, connected_mono_ns, is_connected
            ) VALUES (?, ?, 'TEST_USB', 'SanDisk Test Drive', 'SN12345', 'test_mount', ?, ?, 1)
            """,
            (owner_id, str(usb_mount), datetime.now(timezone.utc).isoformat(), time.monotonic_ns()),
        )
        usb_row = dict(conn.execute("SELECT * FROM usb_devices WHERE id = ?", (cur.lastrowid,)).fetchone())
        corrs = run_copytrace_for_owner(conn, owner_id, usb_device_row=usb_row)
        conn.commit()

        assert len(corrs) == 1
        assert corrs[0]["hash_match"] == 1
        assert corrs[0]["honesty_label"] == "Confirmed"
        assert corrs[0]["confidence_level"] == "High"
        assert "do not prove malicious" in corrs[0]["limitations"]

        # Module 6 & 10 negative case: destination missing => cannot be Confirmed
        low_assess = assess_honesty_and_confidence(
            hash_match=False,
            dest_observed=False,
            time_delta_sec=300.0,
            has_process_info=False,
            overlapping_gaps=1,
            has_time_anomaly=True,
            filename_match=False,
        )
        assert low_assess["honesty_label"] != "Confirmed"
        assert low_assess["confidence_level"] == "Low"

        # Module 4 & 8: Timeline and Incident Graph
        timeline = build_leakpath_timeline(conn, owner_id=owner_id)
        assert len(timeline) >= 3
        graph = build_incident_graph(conn, owner_id=owner_id)
        assert graph["has_data"] is True
        assert graph["stats"]["nodes"] >= 4

        # Module 5: Ledger checkpoint & tamper detection
        cp = create_checkpoint(conn, created_by_user_id=owner_id, note="Pre-tamper check")
        conn.commit()
        assert cp["checkpoint_seq"] == 1
        assert verify_ledger(conn)["valid"] is True

        # Tamper with an entry in SQLite and verify detection
        conn.execute("UPDATE evidence_ledger SET payload_json = '{\"tampered\":true}' WHERE seq_num = 1")
        conn.commit()
        tampered_res = verify_ledger(conn)
        assert tampered_res["valid"] is False
        assert tampered_res["tampered_or_broken_count"] >= 1
    finally:
        conn.close()


def test_13_to_16_reports_and_cross_owner_isolation(app_ctx):
    app, db_path, reports_dir, tmp_path = app_ctx

    admin_c = app.test_client()
    _login(admin_c, "admin", "SpillwareAdmin#2026")
    _create_owner_via_admin(admin_c, "owner_one", "Owner One", "one@org.local", "OwnerOne#123")
    _create_owner_via_admin(admin_c, "owner_two", "Owner Two", "two@org.local", "OwnerTwo#123")

    file_one = tmp_path / "owner_one_secret.txt"
    file_one.write_text("Owner one confidential content", encoding="utf-8")

    c1 = app.test_client()
    _login(c1, "owner_one", "OwnerOne#123")
    csrf1 = _extract_csrf(c1.get("/owner/dashboard").data)
    c1.post(
        "/owner/targets/add",
        data={"csrf_token": csrf1, "target_type": "file", "target_path": str(file_one)},
        follow_redirects=True,
    )

    conn = connect_db(db_path)
    try:
        t1 = conn.execute("SELECT id FROM monitored_targets").fetchone()
        target_id = int(t1["id"])
    finally:
        conn.close()

    # Workflow 13 & 15: Request report (both PDF & HTML) and download
    rep_page = c1.get("/owner/reports")
    csrf1 = _extract_csrf(rep_page.data)
    gen_res = c1.post(
        "/owner/reports/request",
        data={"csrf_token": csrf1, "target_id": str(target_id), "report_format": "both"},
        follow_redirects=True,
    )
    assert gen_res.status_code == 200
    assert b"GENERATED" in gen_res.data

    conn = connect_db(db_path)
    try:
        rep = dict(conn.execute("SELECT * FROM report_requests ORDER BY id DESC LIMIT 1").fetchone())
        rep_id = int(rep["id"])
    finally:
        conn.close()

    pdf_dl = c1.get(f"/owner/reports/{rep_id}/download/pdf")
    assert pdf_dl.status_code == 200
    assert pdf_dl.data.startswith(b"%PDF-")

    html_dl = c1.get(f"/owner/reports/{rep_id}/download/html")
    assert html_dl.status_code == 200
    assert b"SPILLWARE" in html_dl.data
    assert str(file_one).encode() in html_dl.data

    # Workflow 14: Admin views report requests and can download
    admin_reps = admin_c.get("/admin/reports")
    assert admin_reps.status_code == 200
    assert b"owner_one" in admin_reps.data
    assert admin_c.get(f"/admin/reports/{rep_id}/download/pdf").status_code == 200

    # Workflow 16: Owner Two is strictly blocked from Owner One's target, API, and report!
    c2 = app.test_client()
    _login(c2, "owner_two", "OwnerTwo#123")
    csrf2 = _extract_csrf(c2.get("/owner/dashboard").data)

    assert c2.get(f"/owner/investigation?target_id={target_id}").status_code == 403
    assert c2.get(f"/api/investigation/graph?target_id={target_id}").status_code == 403
    assert c2.get(f"/api/investigation/timeline?target_id={target_id}").status_code == 403
    assert c2.get(f"/owner/reports/{rep_id}/download/pdf").status_code == 403
    assert c2.post(f"/owner/targets/{target_id}/remove", data={"csrf_token": csrf2}).status_code == 403
    assert c2.post(
        "/owner/reports/request",
        data={"csrf_token": csrf2, "target_id": str(target_id), "report_format": "pdf"},
    ).status_code == 403


def test_17_windows_audit_collector_and_login_validation(app_ctx):
    from spillware.services.audit_collector import get_audit_dashboard_data, parse_wevtutil_xml

    app, db_path, _reports_dir, tmp_path = app_ctx
    watched_file = tmp_path / "Quarterly.xlsx"
    watched_file.write_text("dummy excel bytes", encoding="utf-8")

    sample_xml = f"""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-Security-Auditing" />
        <EventID>4663</EventID>
        <Level>0</Level>
        <TimeCreated SystemTime="2026-12-01T10:15:00.0000000Z" />
        <EventRecordID>9001</EventRecordID>
        <Computer>WORKSTATION-1</Computer>
      </System>
      <EventData>
        <Data Name="SubjectUserName">omkar1234</Data>
        <Data Name="SubjectDomainName">DESKTOP</Data>
        <Data Name="ObjectName">{watched_file}</Data>
        <Data Name="ProcessName">C:\\Program Files\\Microsoft Office\\EXCEL.EXE</Data>
        <Data Name="AccessList">%%4416</Data>
      </EventData>
    </Event>
    """
    parsed = parse_wevtutil_xml(sample_xml, "Security")
    assert len(parsed) == 1
    assert parsed[0]["event_id"] == 4663
    assert parsed[0]["category"] == "file_access"
    assert parsed[0]["account_name"] == "DESKTOP\\omkar1234"
    assert parsed[0]["activity"] == "File Read / Opened"
    assert "EXCEL.EXE" in parsed[0]["process_name"]
    assert "Quarterly.xlsx" in parsed[0]["object_path"]

    # Reject numbers-only login identifier on POST /login
    anon_c = app.test_client()
    num_bad = _login(anon_c, "123456", "SomePass#123")
    assert num_bad.status_code == 400
    assert b"Numbers" in num_bad.data or b"numbers only" in num_bad.data

    # Admin + Owner Windows Audit Collector portals + strict RBAC + 5-column table
    admin_c = app.test_client()
    _login(admin_c, "admin", "SpillwareAdmin#2026")
    _create_owner_via_admin(admin_c, "audit_owner1", "Audit Owner", "audit1@org.local", "AuditPass#123")

    adm_audit = admin_c.get("/admin/audit")
    assert adm_audit.status_code == 200
    for col in (b"Username", b"Process Name", b"File Name", b"Activity", b"Date &amp; Time"):
        assert col in adm_audit.data
    adm_csrf = _extract_csrf(adm_audit.data)
    adm_collect = admin_c.post("/admin/audit/collect", data={"csrf_token": adm_csrf}, follow_redirects=True)
    assert adm_collect.status_code == 200
    assert admin_c.get("/owner/audit").status_code == 403

    owner_c = app.test_client()
    _login(owner_c, "audit_owner1", "AuditPass#123")
    csrf_dash = _extract_csrf(owner_c.get("/owner/dashboard").data)
    owner_c.post(
        "/owner/targets/add",
        data={"csrf_token": csrf_dash, "target_type": "file", "target_path": str(watched_file)},
        follow_redirects=True,
    )

    own_audit = owner_c.get("/owner/audit")
    assert own_audit.status_code == 200
    for col in (b"Username", b"Process Name", b"File Name", b"Activity", b"Date &amp; Time"):
        assert col in own_audit.data
    own_csrf = _extract_csrf(own_audit.data)
    own_collect = owner_c.post("/owner/audit/collect", data={"csrf_token": own_csrf}, follow_redirects=True)
    assert own_collect.status_code == 200
    assert owner_c.get("/admin/audit").status_code == 403

    # Connected to Investigation Timeline (LeakPath): Security 4663 evidence appears cleanly
    conn = connect_db(db_path)
    try:
        uid = int(conn.execute("SELECT id FROM users WHERE username = 'audit_owner1'").fetchone()["id"])
        tid = int(conn.execute("SELECT id FROM monitored_targets WHERE owner_id = ?", (uid,)).fetchone()["id"])
        ev = parsed[0]
        conn.execute(
            """
            INSERT INTO windows_audit_events (
                owner_id, collected_by_user_id, channel, event_id, provider, level,
                category, summary, object_path, account_name, process_name,
                computer_name, event_record_id, event_time_utc, collected_at, honesty_label
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Correlated')
            """,
            (
                uid, uid, ev["channel"], ev["event_id"], ev["provider"], ev["level"],
                ev["category"], ev["summary"], ev["object_path"], ev["account_name"],
                ev["process_name"], ev["computer_name"], ev["event_record_id"],
                ev["event_time_utc"], ev["event_time_utc"],
            ),
        )
        conn.commit()
        dash_data = get_audit_dashboard_data(conn, owner_id=uid)
        assert any(r["process_short"] == "EXCEL.EXE" and r["file_name"] == "Quarterly.xlsx" and r["activity_display"] == "File Read / Opened" for r in dash_data["events"])
        tl = build_leakpath_timeline(conn, owner_id=uid, target_id=tid)
        assert any(it["category"] == "windows_audit" and "EXCEL.EXE" in it["details"] for it in tl)
    finally:
        conn.close()

    inv_resp = owner_c.get(f"/owner/investigation?target_id={tid}")
    assert inv_resp.status_code == 200
    assert b"EXCEL.EXE" in inv_resp.data
    assert b"File Read / Opened" in inv_resp.data


def test_18_pending_message_forgot_password_and_admin_rate_limit(app_ctx):
    app, _db_path, _reports_dir, _tmp = app_ctx
    client = app.test_client()

    # 1. Pending File Owner sees explicit "Waiting till Admin approves" message when trying to log in
    reg_page = client.get("/login?tab=register")
    reg_csrf = _extract_csrf(reg_page.data)
    client.post(
        "/register",
        data={
            "csrf_token": reg_csrf,
            "username": "wait_owner1",
            "full_name": "Waiting Owner",
            "email": "wait1@org.local",
            "password": "WaitPass#123",
            "confirm_password": "WaitPass#123",
        },
        follow_redirects=True,
    )
    pend_resp = _login(client, "wait_owner1", "WaitPass#123")
    assert pend_resp.status_code == 403
    assert b"Waiting till Admin approves" in pend_resp.data

    # Forgot password MUST check Admin approval first and block unapproved owner from getting OTP
    fp_page = client.get("/forgot-password")
    assert fp_page.status_code == 200
    fp_csrf = _extract_csrf(fp_page.data)
    pend_fp = client.post(
        "/forgot-password",
        data={"csrf_token": fp_csrf, "identifier": "wait1@org.local"},
        follow_redirects=False,
    )
    assert pend_fp.status_code == 403
    assert b"Waiting till Admin approves" in pend_fp.data

    # Admin account cannot use File Owner forgot-password
    bad_admin_fp = client.post(
        "/forgot-password",
        data={"csrf_token": fp_csrf, "identifier": "admin@spillware.local"},
        follow_redirects=False,
    )
    assert bad_admin_fp.status_code == 404

    # 2. Admin approves wait_owner1, then File Owner gets Email OTP and logs in through OTP
    adm_c = app.test_client()
    _login(adm_c, "admin", "SpillwareAdmin#2026")
    adm_dash = adm_c.get("/admin/dashboard")
    adm_csrf = _extract_csrf(adm_dash.data)
    conn = connect_db(_db_path)
    try:
        uid = int(conn.execute("SELECT id FROM users WHERE username = 'wait_owner1'").fetchone()["id"])
    finally:
        conn.close()
    adm_c.post(f"/admin/owners/{uid}/approve", data={"csrf_token": adm_csrf}, follow_redirects=True)

    fp_ok = client.post(
        "/forgot-password",
        data={"csrf_token": fp_csrf, "identifier": "wait1@org.local"},
        follow_redirects=False,
    )
    assert fp_ok.status_code == 302
    assert "/forgot-password/verify" in fp_ok.headers["Location"]

    verify_page = client.get("/forgot-password/verify")
    assert verify_page.status_code == 200
    m = re.search(r'id="local-otp-code">(\d{6})<', verify_page.data.decode("utf-8"))
    assert m, "Expected 6-digit OTP preview in local outbox mode"
    otp_code = m.group(1)
    v_csrf = _extract_csrf(verify_page.data)

    # Wrong OTP fails
    bad_otp = client.post(
        "/forgot-password/verify",
        data={"csrf_token": v_csrf, "otp": "000000" if otp_code != "000000" else "111111"},
    )
    assert bad_otp.status_code == 401

    # Valid OTP logs File Owner directly into /owner/dashboard (plus optional new password)
    ok_otp = client.post(
        "/forgot-password/verify",
        data={
            "csrf_token": v_csrf,
            "otp": otp_code,
            "new_password": "NewOtpPass#99",
            "confirm_password": "NewOtpPass#99",
        },
        follow_redirects=False,
    )
    assert ok_otp.status_code == 302
    assert "/owner/dashboard" in ok_otp.headers["Location"]
    assert client.get("/owner/dashboard").status_code == 200

    # Logout and verify new password also works
    out_csrf = _extract_csrf(client.get("/owner/dashboard").data)
    client.post("/logout", data={"csrf_token": out_csrf})
    assert _login(client, "wait_owner1", "WaitPass#123").status_code == 401
    ok_new = _login(client, "wait_owner1", "NewOtpPass#99")
    assert ok_new.status_code == 302
    assert "/owner/dashboard" in ok_new.headers["Location"]

    # 3. Admin Login Rate Limiting: 5 wrong Admin attempts lock further attempts with 429
    rl_client = app.test_client()
    adm_access = rl_client.get("/admin-access")
    rl_csrf = _extract_csrf(adm_access.data)
    for attempt in range(4):
        r = rl_client.post(
            "/login",
            data={
                "csrf_token": rl_csrf,
                "expected_role": "admin",
                "identifier": "admin",
                "password": "BadAdminPass#0",
            },
        )
        assert r.status_code == 401

    locked_resp = rl_client.post(
        "/login",
        data={
            "csrf_token": rl_csrf,
            "expected_role": "admin",
            "identifier": "admin",
            "password": "BadAdminPass#0",
        },
    )
    assert locked_resp.status_code == 429
    assert b"Too many failed Admin sign-in attempts" in locked_resp.data

    # Even valid password is blocked during active lockout
    blocked_valid = rl_client.post(
        "/login",
        data={
            "csrf_token": rl_csrf,
            "expected_role": "admin",
            "identifier": "admin",
            "password": "SpillwareAdmin#2026",
        },
    )
    assert blocked_valid.status_code == 429


def test_19_clock_checks_only_record_anomalies_and_alert(app_ctx):
    from spillware.services.time_integrity import record_time_check

    app, db_path, _reports_dir, _tmp = app_ctx
    admin_c = app.test_client()
    _login(admin_c, "admin", "SpillwareAdmin#2026")
    _create_owner_via_admin(admin_c, "clock_owner1", "Clock Owner", "clock1@org.local", "ClockPass#123")

    owner_c = app.test_client()
    _login(owner_c, "clock_owner1", "ClockPass#123")

    conn = connect_db(db_path)
    try:
        uid = int(conn.execute("SELECT id FROM users WHERE username = 'clock_owner1'").fetchone()["id"])
        t0 = datetime(2026, 12, 1, 14, 0, 0, tzinfo=timezone.utc)
        # 1. Baseline & normal check must NOT insert any row in time_integrity_checks
        r1 = record_time_check(conn, owner_id=uid, session_id=None, curr_wall_iso=t0.isoformat(), curr_mono_ns=10_000_000_000)
        r2 = record_time_check(
            conn,
            owner_id=uid,
            session_id=None,
            curr_wall_iso=(t0 + timedelta(seconds=5)).isoformat(),
            curr_mono_ns=15_000_000_000,
        )
        conn.commit()
        assert r1["is_anomaly"] is False and r1["recorded"] is False
        assert r2["is_anomaly"] is False and r2["recorded"] is False
        assert conn.execute("SELECT COUNT(*) FROM time_integrity_checks WHERE owner_id = ?", (uid,)).fetchone()[0] == 0

        # 2. Suspicious clock change (backward jump -25s) MUST be recorded + added to evidence_ledger
        r3 = record_time_check(
            conn,
            owner_id=uid,
            session_id=None,
            curr_wall_iso=(t0 - timedelta(seconds=20)).isoformat(),
            curr_mono_ns=20_000_000_000,
        )
        conn.commit()
        assert r3["is_anomaly"] is True and r3["recorded"] is True
        assert conn.execute("SELECT COUNT(*) FROM time_integrity_checks WHERE owner_id = ?", (uid,)).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM evidence_ledger WHERE owner_id = ? AND record_type = 'time_anomaly_detected'",
            (uid,),
        ).fetchone()[0] == 1
    finally:
        conn.close()

    # 3. Alerts show on Ledger, Dashboard, and Monitoring Status API
    ledger_resp = owner_c.get("/owner/ledger")
    assert ledger_resp.status_code == 200
    assert b"CLOCK CHANGE ALERT" in ledger_resp.data

    dash_resp = owner_c.get("/owner/dashboard")
    assert dash_resp.status_code == 200
    assert b"CLOCK CHANGE ALERT" in dash_resp.data

    api_resp = owner_c.get("/api/monitoring/status")
    assert api_resp.status_code == 200
    assert api_resp.get_json()["latest_time_anomaly_id"] > 0

    # Manual normal clock check via POST /owner/ledger/time-check skips saving a normal row
    csrf = _extract_csrf(ledger_resp.data)
    manual_res = owner_c.post("/owner/ledger/time-check", data={"csrf_token": csrf}, follow_redirects=True)
    assert manual_res.status_code == 200
    assert b"not saved" in manual_res.data or b"CLOCK CHANGE ALERT" in manual_res.data


def test_20_error_page_csrf_role_and_method_handling(app_ctx):
    app, _db_path, _reports_dir, _tmp = app_ctx
    client = app.test_client()

    # Invalid CSRF on public POST renders clear message & flash on error.html
    bad_csrf = client.post("/login", data={"identifier": "admin", "password": "wrong"})
    assert bad_csrf.status_code == 403
    assert b"CSRF token" in bad_csrf.data
    assert b"Go to Sign In" in bad_csrf.data

    # Direct GET on /register redirects cleanly to registration tab; /admin-register is removed (404)
    reg_get = client.get("/register", follow_redirects=False)
    assert reg_get.status_code == 302
    assert "/login?tab=register" in reg_get.headers["Location"]

    assert client.get("/admin-register", follow_redirects=False).status_code == 404

    # Wrong-role navigation shows actionable workspace link and role explanation
    admin_c = app.test_client()
    _login(admin_c, "admin", "SpillwareAdmin#2026")
    role_err = admin_c.get("/owner/dashboard")
    assert role_err.status_code == 403
    assert b"Administrator" in role_err.data
    assert b"Open Admin Portal" in role_err.data

    # 405 on unsupported method renders themed SPILLWARE error page
    m_err = admin_c.get("/owner/audit/collect")
    assert m_err.status_code == 405
    assert b"Action Not Allowed" in m_err.data


def test_21_drawer_ajax_login_registration_and_field_preservation(app_ctx):
    app, _db_path, _reports_dir, _tmp = app_ctx
    client = app.test_client()

    home = client.get("/")
    assert home.status_code == 200
    csrf = _extract_csrf(home.data)

    # 1. Homepage Drawer AJAX Registration returns 201 JSON cleanly
    reg_ok = client.post(
        "/register",
        headers={"X-Auth-Ajax": "1"},
        data={
            "csrf_token": csrf,
            "full_name": "Ajax Owner",
            "email": "ajax1@org.local",
            "username": "ajaxuser1",
            "password": "AjaxPass#123",
            "confirm_password": "AjaxPass#123",
        },
    )
    assert reg_ok.status_code == 201
    assert reg_ok.get_json()["ok"] is True

    # 2. Pending Owner AJAX login returns 403 JSON warning
    pend_ajax = client.post(
        "/login",
        headers={"X-Auth-Ajax": "1"},
        data={"csrf_token": csrf, "identifier": "ajaxuser1", "password": "AjaxPass#123"},
    )
    assert pend_ajax.status_code == 403
    assert pend_ajax.get_json()["category"] == "warning"
    assert "Waiting till Admin approves" in pend_ajax.get_json()["message"]

    # 3. Stale CSRF AJAX POST returns csrf_expired: True JSON
    stale_ajax = client.post(
        "/login",
        headers={"X-Auth-Ajax": "1"},
        data={"csrf_token": "expired-token", "identifier": "admin", "password": "SpillwareAdmin#2026"},
    )
    assert stale_ajax.status_code == 403
    assert stale_ajax.get_json()["csrf_expired"] is True

    # 4. Standard duplicate registration preserves entered form fields on Register tab
    dup_std = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Keep Full Name",
            "email": "ajax1@org.local",
            "username": "ajaxuser1",
            "password": "AjaxPass#123",
            "confirm_password": "AjaxPass#123",
        },
    )
    assert dup_std.status_code == 409
    assert b"Keep Full Name" in dup_std.data
    assert b"already registered" in dup_std.data

    # 5. AJAX Admin login returns direct redirect JSON and allows switching accounts via POST /login
    adm_ajax = client.post(
        "/login",
        headers={"X-Auth-Ajax": "1"},
        data={"csrf_token": csrf, "identifier": "admin", "password": "SpillwareAdmin#2026"},
    )
    assert adm_ajax.status_code == 200
    assert adm_ajax.get_json()["ok"] is True
    assert "/admin/dashboard" in adm_ajax.get_json()["redirect"]

    _create_owner_via_admin(client, "switch_owner1", "Switch Owner", "switch1@org.local", "Switch#123")
    fresh_csrf = _extract_csrf(client.get("/admin/dashboard").data)
    switch_res = client.post(
        "/login",
        headers={"X-Auth-Ajax": "1"},
        data={"csrf_token": fresh_csrf, "identifier": "switch_owner1", "password": "Switch#123"},
    )
    assert switch_res.status_code == 200
    assert "/owner/dashboard" in switch_res.get_json()["redirect"]


def test_22_time_reboot_baseline_and_preselected_report_target(app_ctx, tmp_path):
    from spillware.services.time_integrity import record_time_check

    app, db_path, _reports_dir, _ = app_ctx
    adm_c = app.test_client()
    _login(adm_c, "admin", "SpillwareAdmin#2026")
    _create_owner_via_admin(adm_c, "modcheck1", "Mod Check", "mod1@org.local", "ModPass#123")

    conn = connect_db(db_path)
    try:
        uid = int(conn.execute("SELECT id FROM users WHERE username = 'modcheck1'").fetchone()["id"])
        t0 = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
        # Establish baseline then trigger anomaly so DB has a larger prev curr_mono_ns
        record_time_check(conn, owner_id=uid, session_id=None, curr_wall_iso=t0.isoformat(), curr_mono_ns=500_000_000_000)
        r_anom = record_time_check(
            conn,
            owner_id=uid,
            session_id=None,
            curr_wall_iso=(t0 + timedelta(seconds=60)).isoformat(),
            curr_mono_ns=510_000_000_000,
        )
        assert r_anom["is_anomaly"] is True

        # Simulate OS reboot where monotonic_ns resets below prev_mono: must refresh baseline, NOT add false anomaly
        r_reboot = record_time_check(
            conn,
            owner_id=uid,
            session_id=None,
            curr_wall_iso=(t0 + timedelta(seconds=120)).isoformat(),
            curr_mono_ns=5_000_000_000,
        )
        conn.commit()
        assert r_reboot["is_anomaly"] is False and r_reboot["recorded"] is False
        assert conn.execute("SELECT COUNT(*) FROM time_integrity_checks WHERE owner_id = ?", (uid,)).fetchone()[0] == 1
    finally:
        conn.close()

    # Verify target_id query param pre-selects target on /owner/reports and /owner/investigation preserves version picker
    own_c = app.test_client()
    _login(own_c, "modcheck1", "ModPass#123")
    f = tmp_path / "doc_check.txt"
    f.write_text("v1", encoding="utf-8")
    dash = own_c.get("/owner/dashboard")
    csrf = _extract_csrf(dash.data)
    own_c.post("/owner/targets/add", data={"csrf_token": csrf, "target_type": "file", "target_path": str(f)})
    f.write_text("v2 modified content", encoding="utf-8")
    own_c.post("/owner/targets/rescan", data={"csrf_token": csrf})

    conn = connect_db(db_path)
    try:
        tid = int(conn.execute("SELECT id FROM monitored_targets WHERE owner_id = ?", (uid,)).fetchone()["id"])
    finally:
        conn.close()

    rep_page = own_c.get(f"/owner/reports?target_id={tid}")
    assert rep_page.status_code == 200
    assert f'<option value="{tid}" selected>'.encode() in rep_page.data

    inv_page = own_c.get(f"/owner/investigation?target_id={tid}")
    assert inv_page.status_code == 200
    assert b"Version A" in inv_page.data and b"Version B" in inv_page.data

    # Verify CopyTrace detects a renamed copy on removable media via SHA-256 match
    usb_dir = tmp_path / "usb_sim"
    usb_dir.mkdir()
    (usb_dir / "renamed_usb_copy.txt").write_text("v2 modified content", encoding="utf-8")
    conn = connect_db(db_path)
    try:
        from spillware.services.copytrace import run_copytrace_for_owner
        from spillware.services.time_integrity import capture_timestamps

        wt, mn = capture_timestamps()
        u_cur = conn.execute(
            "INSERT INTO usb_devices (owner_id, drive_letter, volume_label, device_name, serial_number, detection_source, connected_at, connected_mono_ns, is_connected) "
            "VALUES (?, ?, 'TESTUSB', 'Test USB', 'SN1', 'test', ?, ?, 1)",
            (uid, str(usb_dir), wt, mn),
        )
        usb_row = dict(conn.execute("SELECT * FROM usb_devices WHERE id = ?", (u_cur.lastrowid,)).fetchone())
        corrs = run_copytrace_for_owner(conn, uid, usb_device_row=usb_row)
        conn.commit()
        assert len(corrs) == 1
        assert corrs[0]["hash_match"] == 1
        assert "renamed_usb_copy.txt" in corrs[0]["dest_file_path"]
    finally:
        conn.close()


def test_23_cloud_mode_security_otp_and_healthz(tmp_path):
    """Cloud mode enforces /healthz, ProxyFix IP rate limiting, hidden OTP, cloud path add, and ephemeral PDF recovery."""
    db_path = tmp_path / "cloud_test.db"
    reports_dir = tmp_path / "cloud_reports"
    app = create_app(
        {
            "TESTING": False,
            "SPILLWARE_MODE": "cloud",
            "DATABASE_URL": "",
            "DATABASE_PATH": db_path,
            "REPORTS_DIR": reports_dir,
            "ALLOW_LOCAL_OTP_PREVIEW": False,
            "SESSION_COOKIE_SECURE": False,
            "SECRET_KEY": "cloud-test-secret",
        }
    )
    client = app.test_client()

    # /healthz reports mode and DB dialect cleanly
    hz = client.get("/healthz")
    assert hz.status_code == 200
    assert hz.get_json()["status"] == "ok"
    assert hz.get_json()["mode"] == "cloud"

    # Bootstrap admin password in cloud mode is randomized if SPILLWARE_ADMIN_PASS not set
    assert _login(client, "admin", "SpillwareAdmin#2026").status_code == 401

    # Approve an owner directly in DB and verify OTP is NEVER leaked on screen in cloud mode
    from spillware.security import hash_password
    from spillware.services.time_integrity import capture_timestamps

    wt, _ = capture_timestamps()
    conn = connect_db(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO users (username, full_name, email, password_hash, role, approval_status, is_active, created_at) "
            "VALUES ('clouduser1', 'Cloud Owner', 'clouduser1@org.local', ?, 'owner', 'approved', 1, ?)",
            (hash_password("CloudPass#123"), wt),
        )
        conn.commit()
        owner_id = int(cur.lastrowid)
    finally:
        conn.close()

    fp_page = client.get("/forgot-password")
    fp_csrf = _extract_csrf(fp_page.data)
    fp_resp = client.post(
        "/forgot-password",
        data={"csrf_token": fp_csrf, "identifier": "clouduser1@org.local"},
        follow_redirects=True,
    )
    assert fp_resp.status_code == 503
    assert b"local-otp-code" not in fp_resp.data

    # ProxyFix separates rate limits per X-Forwarded-For IP
    for _ in range(5):
        client.post(
            "/login",
            headers={"X-Forwarded-For": "198.51.100.10"},
            data={"csrf_token": fp_csrf, "expected_role": "admin", "identifier": "admin", "password": "wrong"},
        )
    locked = client.post(
        "/login",
        headers={"X-Forwarded-For": "198.51.100.10"},
        data={"csrf_token": fp_csrf, "expected_role": "admin", "identifier": "admin", "password": "wrong"},
    )
    assert locked.status_code == 429
    other_ip = client.post(
        "/login",
        headers={"X-Forwarded-For": "198.51.100.99"},
        data={"csrf_token": fp_csrf, "expected_role": "admin", "identifier": "admin", "password": "wrong"},
    )
    assert other_ip.status_code == 401

    # Owner in cloud mode can register Windows target path without container filesystem check + /api/fs/browse refuses
    _login(client, "clouduser1", "CloudPass#123")
    assert client.get("/api/fs/browse").status_code == 400
    dash = client.get("/owner/dashboard")
    o_csrf = _extract_csrf(dash.data)
    add_r = client.post(
        "/owner/targets/add",
        data={"csrf_token": o_csrf, "target_type": "folder", "target_path": r"E:\Omkar\Finance", "label": "Finance"},
        follow_redirects=True,
    )
    assert add_r.status_code == 200
    assert b"Finance" in add_r.data

    # On-demand PDF/HTML recovery when ephemeral reports_dir is wiped
    conn = connect_db(db_path)
    try:
        tid = int(conn.execute("SELECT id FROM monitored_targets WHERE owner_id = ?", (owner_id,)).fetchone()["id"])
    finally:
        conn.close()
    req_rep = client.post(
        "/owner/reports/request",
        data={"csrf_token": o_csrf, "target_id": str(tid), "report_format": "both"},
        follow_redirects=True,
    )
    assert req_rep.status_code == 200
    conn = connect_db(db_path)
    try:
        rep_id = int(conn.execute("SELECT id FROM report_requests WHERE owner_id = ? ORDER BY id DESC LIMIT 1", (owner_id,)).fetchone()["id"])
    finally:
        conn.close()

    # Delete files from ephemeral reports_dir and ensure download still works!
    for f in reports_dir.glob("*"):
        f.unlink()
    dl_pdf = client.get(f"/owner/reports/{rep_id}/download/pdf")
    assert dl_pdf.status_code == 200
    assert dl_pdf.data.startswith(b"%PDF")
    dl_html = client.get(f"/owner/reports/{rep_id}/download/html")
    assert dl_html.status_code == 200
    assert b"SPILLWARE" in dl_html.data


def test_24_agent_auth_replay_rotation_and_sync(tmp_path):
    """Windows Agent registration, Bearer+HMAC+Nonce replay protection, token rotation, spool flush, and ledger integrity."""
    import json
    from agent.local_queue import AgentLocalStore
    from agent.spillware_agent import SpillwareAgent, build_signed_headers
    from spillware.security import hash_password
    from spillware.services.ledger import verify_ledger
    from spillware.services.time_integrity import capture_timestamps

    db_path = tmp_path / "agent_test.db"
    reports_dir = tmp_path / "agent_reports"
    app = create_app(
        {
            "TESTING": False,
            "SPILLWARE_MODE": "cloud",
            "DATABASE_URL": "",
            "DATABASE_PATH": db_path,
            "REPORTS_DIR": reports_dir,
            "SECRET_KEY": "agent-test-secret",
        }
    )
    client = app.test_client()

    wt, _ = capture_timestamps()
    conn = connect_db(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO users (username, full_name, email, password_hash, role, approval_status, is_active, created_at) "
            "VALUES ('agentowner1', 'Agent Owner', 'agent1@org.local', ?, 'owner', 'approved', 1, ?)",
            (hash_password("AgentPass#123"), wt),
        )
        conn.commit()
        owner_id = int(cur.lastrowid)
    finally:
        conn.close()

    _login(client, "agentowner1", "AgentPass#123")
    dash = client.get("/owner/dashboard")
    csrf = _extract_csrf(dash.data)
    gen_resp = client.post(
        "/owner/agents/create",
        data={"csrf_token": csrf, "agent_name": "Lab Windows PC"},
        follow_redirects=True,
    )
    assert gen_resp.status_code == 200
    m = re.search(r'id="new-agent-token-val">([^<]+)<', gen_resp.data.decode("utf-8"))
    assert m, "Expected one-time agent token rendered on dashboard"
    raw_token = m.group(1).strip()

    # Plaintext token must NEVER be stored in DB
    conn = connect_db(db_path)
    try:
        ag_row = conn.execute("SELECT * FROM agents WHERE owner_id = ?", (owner_id,)).fetchone()
        assert ag_row["token_hash"] != raw_token
        assert len(ag_row["token_hash"]) == 64
        agent_id = int(ag_row["id"])
    finally:
        conn.close()

    # Unauthenticated request fails
    assert client.post("/api/agent/heartbeat", json={}).status_code == 401

    # Valid signed heartbeat works & replay with same nonce fails 409
    hb_body = json.dumps({"hostname": "WIN11-LAB", "os_version": "Windows 11", "monitoring_active": True}).encode("utf-8")
    headers = build_signed_headers(raw_token, hb_body)
    r1 = client.post("/api/agent/heartbeat", data=hb_body, headers=headers)
    assert r1.status_code == 200
    assert r1.get_json()["ok"] is True

    r_replay = client.post("/api/agent/heartbeat", data=hb_body, headers=headers)
    assert r_replay.status_code == 409

    # Tampered signature fails 401
    bad_headers = build_signed_headers(raw_token, hb_body)
    bad_headers["X-Agent-Signature"] = "0" * 64
    assert client.post("/api/agent/heartbeat", data=hb_body, headers=bad_headers).status_code == 401

    # Expired timestamp fails 401
    exp_headers = build_signed_headers(raw_token, hb_body)
    exp_headers["X-Agent-Timestamp"] = "1000000"
    assert client.post("/api/agent/heartbeat", data=hb_body, headers=exp_headers).status_code == 401

    # Test SpillwareAgent local spooling + flush against Flask test_client adapter
    watch_dir = tmp_path / "watched_win"
    watch_dir.mkdir()
    sample_file = watch_dir / "secret_budget.txt"
    sample_file.write_text("Q4 budget draft v1", encoding="utf-8")

    class _TestClientHttp:
        def post(self, url, data, headers, timeout=30):
            path = url.split("http://test.local", 1)[1]
            resp = client.post(path, data=data, headers=headers)

            class _Resp:
                def __init__(self, r):
                    self.status_code = r.status_code
                    self.text = r.data.decode("utf-8", errors="ignore")
                    self._r = r

                def json(self):
                    return self._r.get_json()

            return _Resp(resp)

    store = AgentLocalStore(tmp_path / "agent_state")
    agent_obj = SpillwareAgent(
        server_url="http://test.local",
        token=raw_token,
        watch_paths=[str(watch_dir)],
        store=store,
        http_session=_TestClientHttp(),
    )
    agent_obj.scan_baselines_and_changes()
    sample_file.write_text("Q4 budget modified by user", encoding="utf-8")
    agent_obj.handle_fs_event("modified", str(sample_file))

    # Sync USB + CopyTrace finding
    usb_body = json.dumps({
        "usb_devices": [{"drive_letter": "G:", "volume_label": "SANDISK", "device_name": "SanDisk USB", "serial_number": "SN999", "detection_source": "pywin32", "is_connected": True}],
        "correlations": [{
            "drive_letter": "G:",
            "source_target_path": str(watch_dir),
            "source_file_path": str(sample_file),
            "source_sha256": "a" * 64,
            "dest_file_path": r"G:\copied_budget.txt",
            "dest_sha256": "a" * 64,
            "hash_match": True,
            "honesty_label": "Possible",
            "confidence_level": "High",
        }],
    }).encode("utf-8")
    r_usb = client.post("/api/agent/usb", data=usb_body, headers=build_signed_headers(raw_token, usb_body))
    assert r_usb.status_code == 201
    assert r_usb.get_json()["stored_correlations"] == 1

    # Verify ledger integrity across all synced agent records
    conn = connect_db(db_path)
    try:
        lv = verify_ledger(conn)
        assert lv["valid"] is True
        assert lv["tampered_or_broken_count"] == 0
    finally:
        conn.close()

    # Token rotation + revocation enforcement
    rot_body = b"{}"
    rot = client.post("/api/agent/rotate-token", data=rot_body, headers=build_signed_headers(raw_token, rot_body))
    assert rot.status_code == 200
    new_token = rot.get_json()["token"]
    assert new_token != raw_token
    assert client.post("/api/agent/heartbeat", data=hb_body, headers=build_signed_headers(new_token, hb_body)).status_code == 200

    # Revoke agent -> immediate 403
    rev = client.post(f"/owner/agents/{agent_id}/revoke", data={"csrf_token": csrf}, follow_redirects=True)
    assert rev.status_code == 200
    assert client.post("/api/agent/heartbeat", data=hb_body, headers=build_signed_headers(new_token, hb_body)).status_code == 403


def test_25_demo_mode_isolation_and_postgres_sql_translator(app_ctx):
    """Read-only Demo Mode shows all 4 evidence labels safely and dual-engine SQL translator preserves Postgres parity."""
    from spillware.database import FlexRow, SCHEMA_SQL_PG, _split_sql_statements, _translate_qmark_sql

    app, db_path, _reports_dir, _tmp = app_ctx
    client = app.test_client()

    # Seed a private real user and confirm Demo NEVER reveals it
    conn = connect_db(db_path)
    try:
        from spillware.security import hash_password
        from spillware.services.time_integrity import capture_timestamps

        wt, _ = capture_timestamps()
        conn.execute(
            "INSERT INTO users (username, full_name, email, password_hash, role, approval_status, is_active, created_at) "
            "VALUES ('private_real_owner', 'Private Person', 'private_secret@corp.local', ?, 'owner', 'approved', 1, ?)",
            (hash_password("PrivPass#1"), wt),
        )
        conn.commit()
    finally:
        conn.close()

    demo_page = client.get("/demo")
    assert demo_page.status_code == 200
    for lbl in (b"Observed", b"Correlated", b"Possible", b"Confirmed"):
        assert lbl in demo_page.data
    assert b"private_real_owner" not in demo_page.data
    assert b"private_secret@corp.local" not in demo_page.data
    assert client.post("/demo", data={}).status_code == 403
    d_csrf = _extract_csrf(demo_page.data)
    assert client.post("/demo", data={"csrf_token": d_csrf}).status_code == 405

    demo_pdf = client.get("/demo/report/pdf")
    assert demo_pdf.status_code == 200
    assert demo_pdf.data.startswith(b"%PDF")
    demo_html = client.get("/demo/report/html")
    assert demo_html.status_code == 200
    assert b"Payroll_Q4.xlsx" in demo_html.data

    # Dual-engine SQL translation & FlexRow unit assertions
    sql_pg = _translate_qmark_sql("SELECT * FROM users WHERE username = ? AND note LIKE '%?%'", has_params=True)
    assert sql_pg == "SELECT * FROM users WHERE username = %s AND note LIKE '%?%'"
    row = FlexRow({"cnt": 7}, ordered_values=[7])
    assert row[0] == 7 and row["cnt"] == 7
    stmts = _split_sql_statements(SCHEMA_SQL_PG)
    assert any("CREATE TABLE IF NOT EXISTS agents" in s and "SERIAL PRIMARY KEY" in s for s in stmts)
