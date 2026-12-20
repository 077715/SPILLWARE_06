"""Windows native telemetry helper using pywin32, psutil, and existing SPILLWARE forensic services."""

from __future__ import annotations

import platform
import socket
import sys
from datetime import datetime, timezone
from typing import Any

from spillware.services.audit_collector import (
    CHANNEL_SPECS,
    _classify_event,
    _describe_activity,
    parse_wevtutil_xml,
)
from spillware.services.usb_detector import detect_connected_usb_drives


def get_host_identity() -> dict[str, str]:
    return {
        "hostname": socket.gethostname(),
        "os_version": f"{platform.system()} {platform.release()} ({platform.version()})",
    }


def collect_host_usb_drives() -> tuple[list[dict[str, Any]], list[str]]:
    return detect_connected_usb_drives()


def collect_pywin32_audit_events(max_per_channel: int = 20) -> dict[str, Any]:
    """
    Collect genuine Windows Event Logs via pywin32 (win32evtlog EvtQuery + EvtRender XML),
    with clean fallback status notes on restricted channels (e.g. Security without Admin rights).
    """
    if sys.platform != "win32":
        return {
            "events": [],
            "channel_statuses": [{"channel": "Host", "label": "Host Audit", "status": "unavailable", "count": 0, "note": "Windows Event Log collection requires Windows."}],
            "audit_policy_note": "Non-Windows environment detected.",
        }

    try:
        import win32evtlog  # type: ignore[import-not-found]
    except ImportError:
        win32evtlog = None  # type: ignore[assignment]

    events: list[dict[str, Any]] = []
    statuses: list[dict[str, Any]] = []

    if win32evtlog is None:
        return {
            "events": [],
            "channel_statuses": [{"channel": "pywin32", "label": "pywin32", "status": "unavailable", "count": 0, "note": "Install pywin32 for native Event Log queries."}],
            "audit_policy_note": "pywin32 is not installed.",
        }

    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
    for spec in CHANNEL_SPECS:
        ch = spec["channel"]
        label = spec["label"]
        query = spec["query"] or "*"
        try:
            q_handle = win32evtlog.EvtQuery(ch, flags, query)
            raw_handles = win32evtlog.EvtNext(q_handle, min(max_per_channel, int(spec["limit"])))
            xml_parts = []
            for h in raw_handles:
                xml_parts.append(win32evtlog.EvtRender(h, win32evtlog.EvtRenderEventXml))
            parsed = parse_wevtutil_xml("".join(xml_parts), ch)
            for item in parsed:
                item["category"] = item.get("category") or _classify_event(ch, int(item.get("event_id") or 0), item.get("provider") or "", item.get("object_path") or "")
                item["summary"] = item.get("summary") or _describe_activity(int(item.get("event_id") or 0), "", "", ch, item.get("provider") or "")
            events.extend(parsed)
            statuses.append({
                "channel": ch,
                "label": label,
                "status": "ok",
                "count": len(parsed),
                "note": "Collected via pywin32 EvtQuery",
            })
        except Exception as exc:
            err_msg = str(exc)
            is_denied = "5" in err_msg or "Access" in err_msg.lower() or "denied" in err_msg.lower()
            statuses.append({
                "channel": ch,
                "label": label,
                "status": "restricted" if is_denied else "error",
                "count": 0,
                "note": (
                    "Administrator privilege required to inspect Security Event Log."
                    if is_denied
                    else err_msg[:180]
                ),
            })

    return {
        "events": events,
        "channel_statuses": statuses,
        "audit_policy_note": f"Collected at {datetime.now(timezone.utc).isoformat()} via pywin32 EvtQuery.",
    }
