"""Windows Audit Collector: reads genuine Windows Event Logs via wevtutil without fabricating data."""

from __future__ import annotations

import json
import ntpath
import re
import sqlite3
import subprocess
import sys
import xml.etree.ElementTree as ET
from typing import Any

from spillware.services.ledger import append_ledger_entry
from spillware.services.time_integrity import capture_timestamps

EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

LEVEL_MAP = {
    "0": "Information",
    "1": "Critical",
    "2": "Error",
    "3": "Warning",
    "4": "Information",
    "5": "Verbose",
}

CHANNEL_SPECS = [
    {
        "channel": "Security",
        "label": "Security & File Access Log",
        "limit": 25,
        "query": "*[System[(EventID=4656 or EventID=4663 or EventID=4660 or EventID=4624 or EventID=4625 or EventID=4688 or EventID=6416)]]",
    },
    {
        "channel": "Microsoft-Windows-Kernel-PnP/Configuration",
        "label": "USB & Device Plug-In Log",
        "limit": 20,
        "query": None,
    },
    {
        "channel": "System",
        "label": "Windows Clock & System Log",
        "limit": 25,
        "query": None,
    },
    {
        "channel": "Application",
        "label": "Programs & Apps Log",
        "limit": 15,
        "query": None,
    },
]

PLAIN_EVENT_TITLES: dict[int, str] = {
    4656: "Program asked to open a file",
    4663: "File or folder opened / changed",
    4660: "File or folder deleted",
    4624: "Signed into Windows",
    4625: "Wrong Windows sign-in password",
    4688: "Program started",
    6416: "New USB or hardware device connected",
    400: "USB or device setup started",
    410: "USB or device started working",
    420: "USB or device unplugged / removed",
    430: "Device needs setup finished",
    1: "Computer clock or sleep state updated",
    35: "Windows clock synced with time server",
    37: "Windows clock updated automatically",
    41: "Computer restarted unexpectedly",
    42: "Computer went to sleep",
    107: "Computer woke up from sleep",
    6005: "Windows activity logging started",
    6006: "Computer shut down normally",
    6008: "Previous shutdown was unexpected",
}

FRIENDLY_PROVIDERS: dict[str, str] = {
    "microsoft-windows-kernel-pnp": "Windows USB & Device Manager",
    "microsoft-windows-kernel-general": "Windows Core System",
    "microsoft-windows-time-service": "Windows Clock Sync",
    "microsoft-windows-power-troubleshooter": "Windows Sleep & Power",
    "service control manager": "Windows Background Services",
    "microsoft-windows-security-spp": "Windows License Check",
    "microsoft-windows-eventlog": "Windows Activity Logger",
    "microsoft-windows-distributedcom": "Windows App Helper",
    "microsoft-windows-security-auditing": "Windows Security Monitor",
    "vss": "Windows Backup Service",
}


WELL_KNOWN_SIDS: dict[str, str] = {
    "S-1-5-18": "SYSTEM",
    "S-1-5-19": "LOCAL SERVICE",
    "S-1-5-20": "NETWORK SERVICE",
}


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _describe_activity(event_id: int, access_list: str, access_mask: str, channel: str, provider: str) -> str:
    acc = (access_list or "").lower()
    mask = (access_mask or "").lower()
    if event_id == 4660 or "%%1537" in acc or "delete" in acc:
        return "File Deleted"
    if "%%4417" in acc or "writedata" in acc or mask in ("0x2", "0x6", "0x120116"):
        return "File Modified / Written"
    if "%%4418" in acc or "appenddata" in acc or mask == "0x4":
        return "File Appended"
    if "%%4416" in acc or "readdata" in acc or mask in ("0x1", "0x120089"):
        return "File Read / Opened"
    if "%%4419" in acc or "%%4420" in acc:
        return "File Properties Changed"
    if event_id == 4656:
        return "File Access Requested"
    if event_id == 4663:
        return "File Accessed"
    if event_id in PLAIN_EVENT_TITLES:
        return PLAIN_EVENT_TITLES[event_id]
    if provider:
        return f"{provider} (Event #{event_id})"
    return f"{channel} Event #{event_id}"


def _classify_event(channel: str, event_id: int, provider: str, object_path: str) -> str:
    low_ch = channel.lower()
    low_prov = (provider or "").lower()
    low_obj = (object_path or "").lower()

    if "kernel-pnp" in low_ch or event_id in (6416, 400, 410, 420, 430) or "usbstor" in low_obj:
        return "usb_pnp"
    if event_id in (4656, 4663, 4660) or (channel == "Security" and "\\" in low_obj):
        return "file_access"
    if event_id in (4624, 4625, 4688):
        return "logon_session"
    if event_id in (1, 35, 37, 41, 42, 107, 6005, 6006, 6008) or "time" in low_prov or "power" in low_prov or "kernel-general" in low_prov:
        return "clock_power"
    return "system_app"


def parse_wevtutil_xml(xml_text: str, channel: str) -> list[dict[str, Any]]:
    """Parse XML output from `wevtutil qe ... /f:xml` into normalized dicts."""
    raw = (xml_text or "").strip()
    if not raw:
        return []

    wrapped = f"<Events>{raw}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError:
        return []

    results: list[dict[str, Any]] = []
    for ev in root.iter():
        if _strip_ns(ev.tag) != "Event":
            continue

        sys_el = None
        data_el = None
        for child in ev:
            name = _strip_ns(child.tag)
            if name == "System":
                sys_el = child
            elif name == "EventData":
                data_el = child

        if sys_el is None:
            continue

        event_id = 0
        provider = ""
        level = "Information"
        computer = ""
        event_record_id = None
        event_time = ""
        sec_user_id = ""

        for s in sys_el:
            sname = _strip_ns(s.tag)
            if sname == "EventID" and (s.text or "").strip().isdigit():
                event_id = int((s.text or "").strip())
            elif sname == "Provider":
                provider = s.attrib.get("Name", "").strip()
            elif sname == "Level":
                level = LEVEL_MAP.get((s.text or "").strip(), (s.text or "").strip() or "Information")
            elif sname == "TimeCreated":
                event_time = s.attrib.get("SystemTime", "").strip()
            elif sname == "EventRecordID" and (s.text or "").strip().isdigit():
                event_record_id = int((s.text or "").strip())
            elif sname == "Computer":
                computer = (s.text or "").strip()
            elif sname == "Security":
                sec_user_id = s.attrib.get("UserID", "").strip()

        kv: dict[str, str] = {}
        unnamed_vals: list[str] = []
        if data_el is not None:
            for d in data_el:
                k = d.attrib.get("Name", "").strip()
                v = (d.text or "").strip()
                if k:
                    kv[k] = v
                elif v:
                    unnamed_vals.append(v)

        object_path = (
            kv.get("ObjectName")
            or kv.get("DeviceInstanceId")
            or kv.get("DeviceName")
            or kv.get("DriverName")
            or ""
        )
        subj_user = kv.get("SubjectUserName") or kv.get("TargetUserName") or ""
        subj_dom = kv.get("SubjectDomainName") or kv.get("TargetDomainName") or ""
        if subj_user and subj_dom and subj_dom not in ("-", ".") and not subj_user.endswith("$"):
            account_name = f"{subj_dom}\\{subj_user}"
        elif subj_user:
            account_name = subj_user
        else:
            account_name = WELL_KNOWN_SIDS.get(sec_user_id, sec_user_id)

        process_name = kv.get("ProcessName") or kv.get("NewProcessName") or ""
        if not object_path and unnamed_vals:
            object_path = unnamed_vals[0][:240]

        category = _classify_event(channel, event_id, provider, object_path)
        activity = _describe_activity(
            event_id,
            kv.get("AccessList", ""),
            kv.get("AccessMask", ""),
            channel,
            provider,
        )
        summary = activity
        if object_path and len(object_path) <= 140:
            summary = f"{activity}: {object_path}"

        results.append({
            "channel": channel,
            "event_id": event_id,
            "provider": provider or channel,
            "level": level,
            "category": category,
            "activity": activity,
            "summary": summary[:320],
            "object_path": object_path[:300],
            "account_name": account_name[:120],
            "process_name": process_name[:180],
            "computer_name": computer[:120],
            "event_record_id": event_record_id,
            "event_time_utc": event_time or "",
        })

    return results


def check_object_access_audit_policy() -> dict[str, Any]:
    """Safely check Windows Object Access audit policy via `auditpol` without modifying host config."""
    if sys.platform != "win32":
        return {"supported": False, "status": "unavailable", "note": "Windows tracking checks only run on Windows computers."}
    try:
        proc = subprocess.run(
            ["auditpol", "/get", "/category:Object Access"],
            capture_output=True,
            text=True,
            timeout=6,
        )
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if proc.returncode != 0:
            return {
                "supported": True,
                "status": "restricted",
                "note": "Needs Windows Administrator rights to check file tracking settings. Launch SPILLWARE as Admin to view or turn on detailed file open tracking.",
            }
        has_success = bool(re.search(r"File System\s+.*Success", out, re.IGNORECASE))
        if has_success:
            return {
                "supported": True,
                "status": "enabled",
                "note": "Windows file access tracking is turned ON (Windows records when programs open or edit watched files).",
            }
        return {
            "supported": True,
            "status": "disabled",
            "note": "Windows detailed file tracking is currently OFF. USB plug-in, clock, and program logs still work normally.",
        }
    except Exception as exc:
        return {"supported": True, "status": "error", "note": f"Could not check Windows tracking settings: {exc}"}


def collect_windows_audit(
    conn: sqlite3.Connection,
    *,
    collected_by_user_id: int,
    owner_id: int | None = None,
) -> dict[str, Any]:
    """
    Collect genuine recent Windows Event Log entries using `wevtutil` and store new records in SQLite.
    Honors permission restrictions explicitly instead of fabricating audit entries.
    """
    wall_ts, mono_ns = capture_timestamps()
    policy_info = check_object_access_audit_policy()

    if owner_id is not None:
        target_paths = [
            str(r["target_path"]).lower()
            for r in conn.execute(
                "SELECT target_path FROM monitored_targets WHERE owner_id = ? AND is_active = 1",
                (owner_id,),
            ).fetchall()
        ]
    else:
        target_paths = [
            str(r["target_path"]).lower()
            for r in conn.execute(
                "SELECT target_path FROM monitored_targets WHERE is_active = 1"
            ).fetchall()
        ]

    channel_statuses: list[dict[str, Any]] = []
    parsed_events: list[dict[str, Any]] = []

    if sys.platform != "win32":
        for spec in CHANNEL_SPECS:
            channel_statuses.append({
                "channel": spec["channel"],
                "label": spec["label"],
                "status": "unavailable",
                "count": 0,
                "note": "Not running on Windows.",
            })
    else:
        for spec in CHANNEL_SPECS:
            cmd = ["wevtutil", "qe", spec["channel"], f"/c:{spec['limit']}", "/rd:true", "/f:xml"]
            if spec["query"]:
                cmd.append(f"/q:{spec['query']}")
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
            except Exception as exc:
                channel_statuses.append({
                    "channel": spec["channel"],
                    "label": spec["label"],
                    "status": "error",
                    "count": 0,
                    "note": str(exc),
                })
                continue

            if proc.returncode != 0:
                err_txt = (proc.stderr or "").strip()
                is_denied = "denied" in err_txt.lower() or proc.returncode == 5
                note = (
                    "Needs Windows Administrator rights to see who opened or edited files. USB, Clock, and App logs still work."
                    if is_denied and spec["channel"] == "Security"
                    else (err_txt or f"Could not read this Windows log (code {proc.returncode}).")
                )
                channel_statuses.append({
                    "channel": spec["channel"],
                    "label": spec["label"],
                    "status": "restricted" if is_denied else "error",
                    "count": 0,
                    "note": note,
                })
                continue

            items = parse_wevtutil_xml(proc.stdout or "", spec["channel"])
            channel_statuses.append({
                "channel": spec["channel"],
                "label": spec["label"],
                "status": "ok",
                "count": len(items),
                "note": f"Working — {len(items)} recent event(s) found.",
            })
            parsed_events.extend(items)

    cur_run = conn.execute(
        """
        INSERT INTO windows_audit_runs (
            owner_id, collected_by_user_id, total_collected,
            channel_statuses_json, audit_policy_note, collected_at
        ) VALUES (?, ?, 0, ?, ?, ?)
        """,
        (
            owner_id,
            collected_by_user_id,
            json.dumps(channel_statuses),
            policy_info["note"],
            wall_ts,
        ),
    )
    run_id = int(cur_run.lastrowid)

    inserted = 0
    for item in parsed_events:
        # Avoid duplicates for the same owner/scope + channel + record id + timestamp
        if owner_id is None:
            dup = conn.execute(
                """
                SELECT id FROM windows_audit_events
                WHERE owner_id IS NULL AND channel = ? AND event_id = ?
                  AND IFNULL(event_record_id, -1) = ? AND event_time_utc = ?
                LIMIT 1
                """,
                (
                    item["channel"],
                    item["event_id"],
                    item["event_record_id"] if item["event_record_id"] is not None else -1,
                    item["event_time_utc"] or wall_ts,
                ),
            ).fetchone()
        else:
            dup = conn.execute(
                """
                SELECT id FROM windows_audit_events
                WHERE owner_id = ? AND channel = ? AND event_id = ?
                  AND IFNULL(event_record_id, -1) = ? AND event_time_utc = ?
                LIMIT 1
                """,
                (
                    owner_id,
                    item["channel"],
                    item["event_id"],
                    item["event_record_id"] if item["event_record_id"] is not None else -1,
                    item["event_time_utc"] or wall_ts,
                ),
            ).fetchone()

        if dup is not None:
            continue

        obj_low = (item["object_path"] or "").lower()
        sum_low = (item["summary"] or "").lower()
        correlated = any(tp and (tp in obj_low or tp in sum_low) for tp in target_paths)
        honesty_label = "Correlated" if correlated else "Observed"

        conn.execute(
            """
            INSERT INTO windows_audit_events (
                owner_id, collected_by_user_id, run_id, channel, event_id, provider,
                level, category, summary, object_path, account_name, process_name,
                computer_name, event_record_id, event_time_utc, collected_at, honesty_label
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                owner_id,
                collected_by_user_id,
                run_id,
                item["channel"],
                item["event_id"],
                item["provider"],
                item["level"],
                item["category"],
                item["summary"],
                item["object_path"] or None,
                item["account_name"] or None,
                item["process_name"] or None,
                item["computer_name"] or None,
                item["event_record_id"],
                item["event_time_utc"] or wall_ts,
                wall_ts,
                honesty_label,
            ),
        )
        inserted += 1

    conn.execute(
        "UPDATE windows_audit_runs SET total_collected = ? WHERE id = ?",
        (inserted, run_id),
    )

    append_ledger_entry(
        conn,
        owner_id=owner_id,
        record_type="windows_audit_collected",
        record_ref_id=run_id,
        payload={
            "run_id": run_id,
            "new_events": inserted,
            "parsed_events": len(parsed_events),
            "channels_ok": [c["channel"] for c in channel_statuses if c["status"] == "ok"],
            "channels_restricted": [c["channel"] for c in channel_statuses if c["status"] == "restricted"],
        },
        wall_timestamp=wall_ts,
        mono_ns=mono_ns,
    )

    return {
        "run_id": run_id,
        "new_events": inserted,
        "parsed_events": len(parsed_events),
        "channel_statuses": channel_statuses,
        "audit_policy": policy_info,
    }


def _friendly_process_label(proc: str, provider: str, channel: str) -> str:
    if proc:
        return ntpath.basename(proc)
    raw = (provider or channel or "Windows").strip()
    mapped = FRIENDLY_PROVIDERS.get(raw.lower())
    if mapped:
        return mapped
    if raw.startswith("Microsoft-Windows-"):
        return "Windows " + raw[len("Microsoft-Windows-"):].replace("-", " ")
    return raw


def _enrich_audit_row(row: dict[str, Any]) -> dict[str, Any]:
    obj = (row.get("object_path") or "").strip()
    proc = (row.get("process_name") or "").strip()
    acct = (row.get("account_name") or "").strip()
    summ = (row.get("summary") or "").strip()
    ts = (row.get("event_time_utc") or "").strip()

    row["username_display"] = acct or "Windows System"
    row["process_short"] = _friendly_process_label(proc, row.get("provider") or "", row.get("channel") or "")
    row["file_name"] = ntpath.basename(obj) if obj else "—"
    if obj and summ.endswith(": " + obj):
        row["activity_display"] = summ[: -(len(obj) + 2)]
    else:
        row["activity_display"] = summ.split(": ", 1)[0] if ": " in summ else summ
    row["plain_certainty"] = "Matched watched file" if row.get("honesty_label") == "Correlated" else "Recorded by Windows"
    row["datetime_display"] = ts[:19].replace("T", " ") + " UTC" if ts else "—"
    return row


def get_audit_dashboard_data(
    conn: sqlite3.Connection,
    *,
    owner_id: int | None = None,
    include_all_owners: bool = False,
    channel_filter: str = "all",
    category_filter: str = "all",
    q: str = "",
    limit: int = 100,
) -> dict[str, Any]:
    """Fetch stored Windows audit events, channel statuses from latest run, and category counts."""
    where_parts: list[str] = []
    params: list[Any] = []

    if not include_all_owners:
        if owner_id is None:
            where_parts.append("wa.owner_id IS NULL")
        else:
            where_parts.append("wa.owner_id = ?")
            params.append(owner_id)
    elif owner_id is not None:
        where_parts.append("wa.owner_id = ?")
        params.append(owner_id)

    if channel_filter != "all":
        where_parts.append("wa.channel = ?")
        params.append(channel_filter)
    if category_filter != "all":
        where_parts.append("wa.category = ?")
        params.append(category_filter)
    if q.strip():
        like = f"%{q.strip()}%"
        where_parts.append(
            "(wa.summary LIKE ? OR IFNULL(wa.object_path, '') LIKE ? OR IFNULL(wa.account_name, '') LIKE ? "
            "OR IFNULL(wa.process_name, '') LIKE ? OR CAST(wa.event_id AS TEXT) LIKE ?)"
        )
        params.extend([like, like, like, like, like])

    where_sql = ("WHERE " + " AND ".join(where_parts)) if where_parts else ""
    events = [
        _enrich_audit_row(dict(r))
        for r in conn.execute(
            f"""
            SELECT wa.*, u.username AS owner_username
            FROM windows_audit_events wa
            LEFT JOIN users u ON u.id = wa.owner_id
            {where_sql}
            ORDER BY wa.event_time_utc DESC, wa.id DESC
            LIMIT ?
            """,
            (*params, limit),
        ).fetchall()
    ]

    # Category counts for scope (unfiltered by category/channel so summary strip stays accurate)
    cnt_where = ""
    cnt_params: list[Any] = []
    if not include_all_owners:
        if owner_id is None:
            cnt_where = "WHERE owner_id IS NULL"
        else:
            cnt_where = "WHERE owner_id = ?"
            cnt_params.append(owner_id)
    elif owner_id is not None:
        cnt_where = "WHERE owner_id = ?"
        cnt_params.append(owner_id)

    cat_rows = conn.execute(
        f"SELECT category, COUNT(*) AS cnt FROM windows_audit_events {cnt_where} GROUP BY category",
        cnt_params,
    ).fetchall()
    category_counts = {r["category"]: int(r["cnt"]) for r in cat_rows}
    total_stored = sum(category_counts.values())

    run_where = cnt_where
    latest_run_row = conn.execute(
        f"SELECT * FROM windows_audit_runs {run_where} ORDER BY id DESC LIMIT 1",
        cnt_params,
    ).fetchone()
    latest_run = dict(latest_run_row) if latest_run_row else None
    channel_statuses: list[dict[str, Any]] = []
    if latest_run:
        try:
            channel_statuses = json.loads(latest_run["channel_statuses_json"])
        except Exception:
            channel_statuses = []

    return {
        "events": events,
        "total_stored": total_stored,
        "category_counts": category_counts,
        "latest_run": latest_run,
        "channel_statuses": channel_statuses,
        "audit_policy": check_object_access_audit_policy(),
    }
