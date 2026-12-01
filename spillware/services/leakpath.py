"""Module 4: LeakPath Timeline builder from actual stored chronological evidence."""

from __future__ import annotations

import ntpath
import sqlite3
from typing import Any


def build_leakpath_timeline(
    conn: sqlite3.Connection,
    owner_id: int,
    target_id: int | None = None,
    limit: int = 120,
) -> list[dict[str, Any]]:
    """
    Build a unified chronological LeakPath Timeline combining:
    - File events (Observed)
    - USB device connections/disconnections (Observed)
    - CopyTrace correlations (Correlated / Possible / Confirmed)
    - Monitoring gaps (Observed system state)
    - Time integrity anomalies (Observed clock divergence)
    """
    items: list[dict[str, Any]] = []

    ev_sql = "SELECT * FROM file_events WHERE owner_id = ?"
    ev_params: list[Any] = [owner_id]
    if target_id is not None:
        ev_sql += " AND target_id = ?"
        ev_params.append(target_id)
    ev_sql += " ORDER BY id DESC LIMIT ?"
    ev_params.append(limit)

    for r in conn.execute(ev_sql, ev_params).fetchall():
        ev = dict(r)
        summary = f"{ev['event_type'].upper()}: {ev['file_path']}"
        if ev["dest_path"]:
            summary += f" -> {ev['dest_path']}"
        items.append({
            "category": "file_event",
            "module": "Module 1 / 2",
            "timestamp": ev["wall_timestamp"],
            "mono_ns": ev["mono_ns"],
            "honesty_label": ev["honesty_label"],
            "title": f"File {ev['event_type']}",
            "summary": summary,
            "sha256_before": ev["sha256_before"],
            "sha256_after": ev["sha256_after"],
            "details": ev["details"] or "",
            "time_anomaly": bool(ev["time_anomaly"]),
        })

    for r in conn.execute(
        "SELECT * FROM usb_devices WHERE owner_id = ? ORDER BY id DESC LIMIT ?",
        (owner_id, 50),
    ).fetchall():
        usb = dict(r)
        items.append({
            "category": "usb_event",
            "module": "Module 8",
            "timestamp": usb["connected_at"],
            "mono_ns": usb["connected_mono_ns"],
            "honesty_label": "Observed",
            "title": f"USB Connected ({usb['drive_letter'] or 'Removable'})",
            "summary": f"{usb['device_name']} [{usb['volume_label']}] detected via {usb['detection_source']}",
            "sha256_before": None,
            "sha256_after": None,
            "details": f"Serial: {usb['serial_number']}",
            "time_anomaly": False,
        })
        if usb["disconnected_at"]:
            items.append({
                "category": "usb_event",
                "module": "Module 8",
                "timestamp": usb["disconnected_at"],
                "mono_ns": usb["disconnected_mono_ns"] or usb["connected_mono_ns"],
                "honesty_label": "Observed",
                "title": f"USB Disconnected ({usb['drive_letter'] or 'Removable'})",
                "summary": f"{usb['device_name']} disconnected.",
                "sha256_before": None,
                "sha256_after": None,
                "details": "",
                "time_anomaly": False,
            })

    ct_sql = "SELECT * FROM copytrace_correlations WHERE owner_id = ?"
    ct_params: list[Any] = [owner_id]
    if target_id is not None:
        ct_sql += " AND source_target_id = ?"
        ct_params.append(target_id)
    ct_sql += " ORDER BY id DESC LIMIT ?"
    ct_params.append(50)

    for r in conn.execute(ct_sql, ct_params).fetchall():
        ct = dict(r)
        items.append({
            "category": "copytrace",
            "module": "Module 3 / 10",
            "timestamp": ct["detected_at"],
            "mono_ns": ct["mono_ns"],
            "honesty_label": ct["honesty_label"],
            "confidence_level": ct["confidence_level"],
            "title": f"CopyTrace Finding ({ct['confidence_level']} Confidence)",
            "summary": f"Source {ct['source_file_path']} -> Destination {ct['dest_file_path']}",
            "sha256_before": ct["source_sha256"],
            "sha256_after": ct["dest_sha256"],
            "details": ct["confidence_explanation"],
            "time_anomaly": False,
        })

    for r in conn.execute(
        "SELECT * FROM monitoring_gaps WHERE owner_id = ? ORDER BY id DESC LIMIT 40",
        (owner_id,),
    ).fetchall():
        gap = dict(r)
        items.append({
            "category": "monitoring_gap",
            "module": "Module 9",
            "timestamp": gap["started_at"],
            "mono_ns": 0,
            "honesty_label": "Observed",
            "title": f"Monitoring Gap ({gap['gap_type']})",
            "summary": gap["details"],
            "sha256_before": None,
            "sha256_after": None,
            "details": f"Ended: {gap['ended_at'] or 'Ongoing'}",
            "time_anomaly": False,
        })

    for r in conn.execute(
        "SELECT * FROM time_integrity_checks WHERE owner_id = ? AND is_anomaly = 1 ORDER BY id DESC LIMIT 30",
        (owner_id,),
    ).fetchall():
        chk = dict(r)
        items.append({
            "category": "time_anomaly",
            "module": "Module 7",
            "timestamp": chk["recorded_at"],
            "mono_ns": chk["curr_mono_ns"],
            "honesty_label": "Observed",
            "title": f"Time Integrity Anomaly ({chk['severity'].upper()})",
            "summary": chk["explanation"],
            "sha256_before": None,
            "sha256_after": None,
            "details": f"Wall delta: {chk['wall_delta_sec']}s | Mono delta: {chk['mono_delta_sec']}s",
            "time_anomaly": True,
        })

    # Connect collected Windows Audit Collector evidence (file access, USB/PnP, security events)
    t_sql = "SELECT target_path FROM monitored_targets WHERE owner_id = ?"
    t_params: list[Any] = [owner_id]
    if target_id is not None:
        t_sql += " AND id = ?"
        t_params.append(target_id)
    target_paths = [str(tr["target_path"]).lower() for tr in conn.execute(t_sql, t_params).fetchall()]

    for r in conn.execute(
        """
        SELECT * FROM windows_audit_events
        WHERE owner_id = ? OR (owner_id IS NULL AND honesty_label = 'Correlated')
        ORDER BY event_time_utc DESC, id DESC LIMIT 60
        """,
        (owner_id,),
    ).fetchall():
        wa = dict(r)
        obj_path = (wa.get("object_path") or "").strip()
        obj_low = obj_path.lower()
        matches_scope = any(tp and (tp in obj_low or obj_low in tp) for tp in target_paths)
        if target_id is not None and not matches_scope:
            continue
        if wa["owner_id"] is None and not matches_scope:
            continue
        if wa["category"] not in ("file_access", "usb_pnp") and not matches_scope:
            continue

        proc_short = ntpath.basename(wa["process_name"]) if wa.get("process_name") else (wa.get("provider") or wa["channel"])
        acct = wa.get("account_name") or "Windows System"
        items.append({
            "category": "windows_audit",
            "module": "Windows Audit Collector",
            "timestamp": wa["event_time_utc"],
            "mono_ns": 0,
            "honesty_label": "Correlated" if matches_scope else wa["honesty_label"],
            "title": f"Windows Audit #{wa['event_id']} ({proc_short})",
            "summary": wa["summary"],
            "sha256_before": None,
            "sha256_after": None,
            "details": f"Username: {acct} | Process: {wa.get('process_name') or proc_short} | File: {obj_path or '—'}",
            "time_anomaly": False,
        })

    items.sort(key=lambda item: (item["timestamp"], item["mono_ns"]))
    return items
