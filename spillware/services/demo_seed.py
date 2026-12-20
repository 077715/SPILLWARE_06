"""Synthetic isolated evidence dataset for SPILLWARE Read-Only Demo Mode (/demo)."""

from __future__ import annotations

import hashlib


def _demo_hash(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def get_demo_bundle() -> dict:
    """
    Return completely synthetic, self-contained investigation data.
    Never queries or exposes any real database tables.
    """
    h_v1 = _demo_hash("democorp-payroll-q4-v1")
    h_v2 = _demo_hash("democorp-payroll-q4-v2-edited")
    h_notes = _demo_hash("democorp-vendor-nda-v1")

    targets = [
        {
            "id": 9001,
            "label": "Payroll_Q4.xlsx",
            "target_path": r"C:\DemoCorp\Finance\Payroll_Q4.xlsx",
            "target_type": "file",
            "version_count": 2,
            "event_count": 3,
            "latest_sha256": h_v2,
        },
        {
            "id": 9002,
            "label": "Vendor_Contracts",
            "target_path": r"C:\DemoCorp\Legal\Vendor_Contracts",
            "target_type": "folder",
            "version_count": 1,
            "event_count": 1,
            "latest_sha256": h_notes,
        },
    ]

    timeline = [
        {
            "category": "file_event",
            "module": "Module 1 / 2",
            "timestamp": "2026-12-18T09:10:00+00:00",
            "honesty_label": "Observed",
            "title": "Baseline SHA-256 Captured",
            "summary": r"BASELINE: C:\DemoCorp\Finance\Payroll_Q4.xlsx (48,128 B)",
            "sha256_before": None,
            "sha256_after": h_v1,
            "details": "Initial cryptographic baseline stored locally by Windows Agent.",
        },
        {
            "category": "monitoring_gap",
            "module": "Module 9",
            "timestamp": "2026-12-18T11:45:00+00:00",
            "honesty_label": "Observed",
            "title": "Monitoring Gap (manual_stop)",
            "summary": "Monitoring paused by owner for 22 minutes; no events claimed during gap.",
            "sha256_before": None,
            "sha256_after": None,
            "details": "Ended: 2026-12-18T12:07:00+00:00",
        },
        {
            "category": "file_event",
            "module": "Module 1 / 2",
            "timestamp": "2026-12-18T14:22:08+00:00",
            "honesty_label": "Observed",
            "title": "File Modified (EXCEL.EXE)",
            "summary": r"MODIFIED: C:\DemoCorp\Finance\Payroll_Q4.xlsx (+1,024 B)",
            "sha256_before": h_v1,
            "sha256_after": h_v2,
            "details": "Watchdog observed content edit + pywin32 Security Event 4663 for EXCEL.EXE.",
        },
        {
            "category": "usb_event",
            "module": "Module 8",
            "timestamp": "2026-12-18T14:22:19+00:00",
            "honesty_label": "Observed",
            "title": "USB Connected (F:\\)",
            "summary": "Kingston DataTraveler 3.0 [DEMO_USB] detected via Win32 USBSTOR + GetDriveTypeW.",
            "sha256_before": None,
            "sha256_after": None,
            "details": "Serial: DEMO_KS_948102A",
        },
        {
            "category": "copytrace",
            "module": "Module 3 / 10",
            "timestamp": "2026-12-18T14:22:22+00:00",
            "honesty_label": "Correlated",
            "title": "Temporal Activity Correlation",
            "summary": r"Payroll_Q4.xlsx edited 11s before USB drive F:\ was mounted.",
            "sha256_before": h_v2,
            "sha256_after": h_v2,
            "details": "Timing correlation across Watchdog and USB PnP logs.",
        },
        {
            "category": "copytrace",
            "module": "Module 3 / 10",
            "timestamp": "2026-12-18T14:22:31+00:00",
            "honesty_label": "Possible",
            "title": "CopyTrace USB Hash Match (Renamed File)",
            "summary": r"Source Payroll_Q4.xlsx -> Destination F:\Backup_Dec18.xlsx (exact SHA-256 match)",
            "sha256_before": h_v2,
            "sha256_after": h_v2,
            "details": "Exact SHA-256 match even though renamed. Limitation: Hash match proves identical file bytes, not operator intent.",
        },
        {
            "category": "ledger_verified",
            "module": "Module 6",
            "timestamp": "2026-12-18T14:22:35+00:00",
            "honesty_label": "Confirmed",
            "title": "Evidence Ledger Chain Verified",
            "summary": "SHA-256 chain entries #1-#7 verified intact with zero tampered gaps.",
            "sha256_before": None,
            "sha256_after": h_v2,
            "details": "Confirmed cryptographic hash equality between Payroll_Q4.xlsx v2 and F:\\Backup_Dec18.xlsx.",
        },
        {
            "category": "time_anomaly",
            "module": "Module 7",
            "timestamp": "2026-12-18T14:25:10+00:00",
            "honesty_label": "Observed",
            "title": "Clock Drift Alert (WARNING)",
            "summary": "Wall-clock jumped +18.40s relative to monotonic timer.",
            "sha256_before": None,
            "sha256_after": None,
            "details": "Wall delta: +19.40s | Monotonic delta: +1.00s",
        },
    ]

    graph_data = {
        "has_data": True,
        "nodes": [
            {"id": "src_1", "name": "Payroll_Q4.xlsx", "category": "Monitored File", "detail": r"C:\DemoCorp\Finance\Payroll_Q4.xlsx"},
            {"id": "proc_1", "name": "EXCEL.EXE", "category": "Process", "detail": "Windows Audit Event 4663"},
            {"id": "usb_1", "name": "Kingston USB (F:\\)", "category": "USB Device", "detail": "Serial: DEMO_KS_948102A"},
            {"id": "dst_1", "name": "F:\\Backup_Dec18.xlsx", "category": "USB Copy (Possible)", "detail": f"SHA-256 Match: {h_v2[:16]}..."},
        ],
        "edges": [
            {"source": "proc_1", "target": "src_1", "label": "Observed Edit"},
            {"source": "src_1", "target": "usb_1", "label": "Correlated (11s)"},
            {"source": "usb_1", "target": "dst_1", "label": "Possible Copy (SHA-256)"},
        ],
        "stats": {"nodes": 4, "edges": 3},
    }

    evidence_for_report = {
        "target": {
            "id": 9001,
            "target_path": r"C:\DemoCorp\Finance\Payroll_Q4.xlsx",
            "target_type": "file",
            "owner_username": "demo_visitor",
            "owner_full_name": "SPILLWARE Read-Only Demo",
            "owner_email": "demo@spillware.local",
        },
        "versions": [
            {
                "version_num": 2,
                "change_type": "modified",
                "sha256_hash": h_v2,
                "file_size": 49152,
                "captured_at": "2026-12-18T14:22:08+00:00",
            },
            {
                "version_num": 1,
                "change_type": "baseline",
                "sha256_hash": h_v1,
                "file_size": 48128,
                "captured_at": "2026-12-18T09:10:00+00:00",
            },
        ],
        "timeline": timeline,
        "correlations": [
            {
                "source_file_path": r"C:\DemoCorp\Finance\Payroll_Q4.xlsx",
                "dest_file_path": r"F:\Backup_Dec18.xlsx",
                "hash_match": 1,
                "honesty_label": "Possible",
                "confidence_level": "High",
                "confidence_explanation": "Exact SHA-256 digest match (renamed copy detected on F:\\).",
                "limitations": "DEMO DATA: Hash match alone does not prove who physically copied the file.",
            }
        ],
        "usb_devices": [
            {
                "drive_letter": "F:",
                "device_name": "Kingston DataTraveler 3.0",
                "volume_label": "DEMO_USB",
                "serial_number": "DEMO_KS_948102A",
            }
        ],
        "gaps": [
            {
                "gap_type": "manual_stop",
                "started_at": "2026-12-18T11:45:00+00:00",
                "ended_at": "2026-12-18T12:07:00+00:00",
                "details": "Demo monitoring pause window (honest gap recorded).",
            }
        ],
        "time_anomalies": [
            {
                "severity": "warning",
                "drift_sec": 18.4,
                "explanation": "Demo wall-clock shift (+18.40s) vs monotonic clock.",
            }
        ],
        "ledger_status": {
            "valid": True,
            "total_records": 7,
            "verified_records": 7,
            "tampered_or_broken_count": 0,
            "checkpoint_count": 1,
            "head_chain_hash": _demo_hash("demo-ledger-head"),
            "nature_note": "Simulated demo dataset: read-only demonstration of tamper-evident SHA-256 chain verification.",
        },
    }

    return {
        "targets": targets,
        "timeline": timeline,
        "graph_data": graph_data,
        "evidence_for_report": evidence_for_report,
        "event_breakdown": {"baseline": 2, "modified": 1, "created": 1},
        "audit_sample": [
            {
                "account_name": r"DESKTOP-DEMO\finance_user",
                "process_name": "EXCEL.EXE",
                "object_path": r"C:\DemoCorp\Finance\Payroll_Q4.xlsx",
                "summary": "File or folder opened / changed",
                "event_time_utc": "2026-12-18T14:22:08+00:00",
            },
            {
                "account_name": "SYSTEM",
                "process_name": "USBSTOR / Kernel-PnP",
                "object_path": "USB\\VID_0951&PID_1666\\DEMO_KS_948102A",
                "summary": "USB storage device plugged in (F:\\)",
                "event_time_utc": "2026-12-18T14:22:19+00:00",
            },
        ],
    }
