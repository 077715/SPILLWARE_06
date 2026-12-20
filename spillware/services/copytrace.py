"""Modules 3, 6, 8, 10: CopyTrace correlation, Honesty Labels, Incident Graph, and Explainable Confidence."""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

import networkx as nx
import psutil

from spillware.config import Config
from spillware.services.integrity import compute_file_sha256
from spillware.services.ledger import append_ledger_entry
from spillware.services.time_integrity import capture_timestamps


VALID_HONESTY_LABELS = ("Observed", "Correlated", "Possible", "Confirmed")
VALID_CONFIDENCE_LEVELS = ("High", "Medium", "Low")


import time


def find_process_touching_path(file_path: str, max_seconds: float = 0.12) -> tuple[str | None, int | None]:
    """
    Best-effort inspection of active processes with an open handle to file_path.
    Time-bounded so Watchdog event dispatch never stalls on Windows.
    Handles AccessDenied/NoSuchProcess cleanly without failing.
    """
    target_norm = os.path.normcase(os.path.normpath(file_path))
    deadline = time.monotonic() + max_seconds
    try:
        for proc in psutil.process_iter(["pid", "name"]):
            if time.monotonic() > deadline:
                break
            pid = proc.info.get("pid")
            if pid in (0, 4):
                continue
            try:
                open_files = proc.open_files()
                for opened in open_files:
                    if os.path.normcase(os.path.normpath(opened.path)) == target_norm:
                        return proc.info.get("name"), pid
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue
    except Exception:
        pass
    return None, None


def assess_honesty_and_confidence(
    hash_match: bool,
    dest_observed: bool,
    time_delta_sec: float | None,
    has_process_info: bool,
    overlapping_gaps: int,
    has_time_anomaly: bool,
    filename_match: bool,
) -> dict[str, str]:
    """
    Determine Module 6 Evidence Honesty Label and Module 10 Explainable Confidence.
    Never claims correlation proves malicious intent.
    """
    reasons: list[str] = []
    limitations: list[str] = []

    if dest_observed and hash_match and not has_time_anomaly and overlapping_gaps == 0:
        honesty_label = "Confirmed"
    elif dest_observed and (hash_match or filename_match):
        honesty_label = "Correlated"
    elif time_delta_sec is not None and abs(time_delta_sec) <= Config.COPYTRACE_WINDOW_SEC:
        honesty_label = "Correlated"
    else:
        honesty_label = "Possible"

    score = 0
    if dest_observed:
        score += 2
        reasons.append("Destination file was directly observed on removable storage.")
    else:
        limitations.append("Destination file could not be directly inspected or was not present on removable media.")

    if hash_match:
        score += 3
        reasons.append("Source and destination SHA-256 digests match identically.")
    elif dest_observed:
        limitations.append("SHA-256 digest of destination did not match source file.")

    if filename_match:
        score += 1
        reasons.append("Destination filename matches the monitored source filename.")

    if time_delta_sec is not None and abs(time_delta_sec) <= Config.COPYTRACE_WINDOW_SEC:
        score += 2
        reasons.append(f"Activity occurred within {abs(time_delta_sec):.1f}s of USB presence/source event.")
    elif time_delta_sec is not None:
        limitations.append(f"Time gap between events was {abs(time_delta_sec):.1f}s (outside tight window).")
    else:
        limitations.append("Exact temporal delta between source access and destination creation could not be established.")

    if has_process_info:
        score += 1
        reasons.append("OS process metadata was captured at event time.")
    else:
        limitations.append("Process handle attribution was unavailable (Windows user-mode handle visibility limitation).")

    if overlapping_gaps > 0:
        score -= 2
        limitations.append(f"{overlapping_gaps} monitoring gap(s) overlapped this investigation window.")

    if has_time_anomaly:
        score -= 2
        limitations.append("Time-integrity anomaly detected in this period, reducing timestamp certainty.")

    if score >= 6 and hash_match and overlapping_gaps == 0 and not has_time_anomaly:
        confidence = "High"
    elif score >= 3:
        confidence = "Medium"
    else:
        confidence = "Low"

    limitations.append(
        "Technical correlation and matching hashes identify identical content/temporal proximity only; "
        "they do not prove malicious copying or user intent."
    )

    explanation = (
        f"Confidence is {confidence} ({honesty_label}): " + " ".join(reasons)
        if reasons
        else f"Confidence is {confidence} ({honesty_label}): Limited direct evidence available."
    )

    return {
        "honesty_label": honesty_label,
        "confidence_level": confidence,
        "confidence_explanation": explanation,
        "supporting_evidence": " ".join(reasons) if reasons else "Temporal proximity only.",
        "limitations": " ".join(limitations),
    }


def _scan_removable_drive_for_matches(
    drive_letter: str,
    monitored_files: list[dict[str, Any]],
    max_scanned_files: int = 1500,
) -> list[dict[str, Any]]:
    """
    Safely scan files on a mounted removable drive for matching filenames OR matching
    exact sizes + SHA-256 digests against an owner's monitored files.
    """
    matches: list[dict[str, Any]] = []
    root = Path(drive_letter)
    if not root.exists():
        return matches

    by_name: dict[str, list[dict[str, Any]]] = {}
    by_size: dict[int, list[dict[str, Any]]] = {}
    by_sha: dict[str, list[dict[str, Any]]] = {}
    for mf in monitored_files:
        name_lower = Path(mf["file_path"]).name.lower()
        by_name.setdefault(name_lower, []).append(mf)
        fsize = mf.get("file_size")
        if fsize is not None and int(fsize) > 0:
            by_size.setdefault(int(fsize), []).append(mf)
        if mf.get("sha256_hash"):
            by_sha.setdefault(str(mf["sha256_hash"]), []).append(mf)

    seen_pairs: set[tuple[str, str]] = set()
    scanned = 0
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d for d in dirnames
                if d.lower() not in ("$recycle.bin", "system volume information")
            ]
            for fname in filenames:
                scanned += 1
                if scanned > max_scanned_files:
                    return matches
                fname_lower = fname.lower()
                candidate_path = Path(dirpath) / fname
                name_candidates = by_name.get(fname_lower, [])

                size_match = False
                if not name_candidates and by_size:
                    try:
                        size_match = candidate_path.stat().st_size in by_size
                    except OSError:
                        size_match = False

                if not name_candidates and not size_match:
                    continue

                dest_sha, dest_size, err = compute_file_sha256(candidate_path)
                if err or dest_sha is None:
                    continue

                matched_mfs: list[dict[str, Any]] = []
                matched_mfs.extend(name_candidates)
                for smf in by_sha.get(dest_sha, []):
                    if smf not in matched_mfs:
                        matched_mfs.append(smf)

                for mf in matched_mfs:
                    pair_key = (mf["file_path"], str(candidate_path))
                    if pair_key in seen_pairs:
                        continue
                    seen_pairs.add(pair_key)
                    matches.append({
                        "monitored_file": mf,
                        "dest_file_path": str(candidate_path),
                        "dest_sha256": dest_sha,
                        "dest_size": dest_size,
                        "hash_match": mf["sha256_hash"] == dest_sha,
                        "filename_match": Path(mf["file_path"]).name.lower() == fname_lower,
                    })
    except OSError:
        pass
    return matches


def run_copytrace_for_owner(
    conn: sqlite3.Connection,
    owner_id: int,
    usb_device_row: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """
    Execute CopyTrace correlation for an owner using real monitored files, recent events,
    and connected USB removable drives. Only creates records when real evidence exists.
    """
    wall_ts, mono_ns = capture_timestamps()
    created: list[dict[str, Any]] = []

    # Latest known SHA-256 per monitored file owned by this owner
    latest_files = conn.execute(
        """
        SELECT fv.target_id, fv.file_path, fv.sha256_hash, fv.file_size, fv.captured_at
        FROM file_versions fv
        INNER JOIN (
            SELECT file_path, MAX(version_num) AS max_ver
            FROM file_versions
            WHERE owner_id = ?
            GROUP BY file_path
        ) latest ON latest.file_path = fv.file_path AND latest.max_ver = fv.version_num
        WHERE fv.owner_id = ?
        """,
        (owner_id, owner_id),
    ).fetchall()
    monitored_files = [dict(r) for r in latest_files]
    if not monitored_files:
        return created

    usb_rows = (
        [usb_device_row]
        if usb_device_row is not None
        else [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM usb_devices WHERE owner_id = ? AND is_connected = 1 ORDER BY id DESC",
                (owner_id,),
            ).fetchall()
        ]
    )
    if not usb_rows:
        return created

    gaps_count = int(
        conn.execute(
            "SELECT COUNT(*) AS cnt FROM monitoring_gaps WHERE owner_id = ?",
            (owner_id,),
        ).fetchone()["cnt"]
    )
    anomaly_count = int(
        conn.execute(
            "SELECT COUNT(*) AS cnt FROM time_integrity_checks WHERE owner_id = ? AND is_anomaly = 1",
            (owner_id,),
        ).fetchone()["cnt"]
    )

    for usb in usb_rows:
        drive_letter = usb.get("drive_letter")
        if not drive_letter:
            continue
        matches = _scan_removable_drive_for_matches(drive_letter, monitored_files)
        for m in matches:
            mf = m["monitored_file"]
            src_event = conn.execute(
                "SELECT * FROM file_events WHERE owner_id = ? AND file_path = ? ORDER BY id DESC LIMIT 1",
                (owner_id, mf["file_path"]),
            ).fetchone()

            existing = conn.execute(
                """
                SELECT id FROM copytrace_correlations
                WHERE owner_id = ? AND source_file_path = ? AND usb_device_id = ?
                  AND dest_file_path = ? AND dest_sha256 = ?
                """,
                (owner_id, mf["file_path"], usb["id"], m["dest_file_path"], m["dest_sha256"]),
            ).fetchone()
            if existing:
                continue

            time_delta = None
            if src_event is not None:
                try:
                    t1 = datetime.fromisoformat(src_event["wall_timestamp"])
                    t2 = datetime.fromisoformat(usb["connected_at"])
                    time_delta = round((t2 - t1).total_seconds(), 2)
                except ValueError:
                    time_delta = None

            proc_name = src_event["process_name"] if src_event else None
            proc_pid = src_event["process_pid"] if src_event else None
            assessment = assess_honesty_and_confidence(
                hash_match=bool(m["hash_match"]),
                dest_observed=True,
                time_delta_sec=time_delta,
                has_process_info=bool(proc_name),
                overlapping_gaps=gaps_count,
                has_time_anomaly=anomaly_count > 0,
                filename_match=bool(m.get("filename_match", True)),
            )

            cursor = conn.execute(
                """
                INSERT INTO copytrace_correlations (
                    owner_id, source_target_id, source_file_path, source_event_id,
                    source_sha256, usb_device_id, dest_file_path, dest_sha256,
                    hash_match, time_delta_seconds, process_name, process_pid,
                    honesty_label, confidence_level, confidence_explanation,
                    supporting_evidence, limitations, detected_at, mono_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    owner_id,
                    mf["target_id"],
                    mf["file_path"],
                    src_event["id"] if src_event else None,
                    mf["sha256_hash"],
                    usb["id"],
                    m["dest_file_path"],
                    m["dest_sha256"],
                    1 if m["hash_match"] else 0,
                    time_delta,
                    proc_name,
                    proc_pid,
                    assessment["honesty_label"],
                    assessment["confidence_level"],
                    assessment["confidence_explanation"],
                    assessment["supporting_evidence"],
                    assessment["limitations"],
                    wall_ts,
                    mono_ns,
                ),
            )
            corr_id = cursor.lastrowid
            row = dict(
                conn.execute("SELECT * FROM copytrace_correlations WHERE id = ?", (corr_id,)).fetchone()
            )
            append_ledger_entry(
                conn,
                owner_id=owner_id,
                record_type="copytrace_correlation",
                record_ref_id=corr_id,
                payload={
                    "source_file_path": mf["file_path"],
                    "dest_file_path": m["dest_file_path"],
                    "hash_match": bool(m["hash_match"]),
                    "honesty_label": assessment["honesty_label"],
                    "confidence_level": assessment["confidence_level"],
                },
                wall_timestamp=wall_ts,
                mono_ns=mono_ns,
            )
            created.append(row)

    return created


def build_incident_graph(
    conn: sqlite3.Connection,
    owner_id: int,
    target_id: int | None = None,
) -> dict[str, Any]:
    """
    Module 8: Build an investigation graph using NetworkX from actual stored SQLite data
    and serialize it for locally hosted vis-network rendering.
    """
    graph = nx.DiGraph()

    target_filter_sql = ""
    params: list[Any] = [owner_id]
    if target_id is not None:
        target_filter_sql = " AND id = ?"
        params.append(target_id)

    targets = [
        dict(r)
        for r in conn.execute(
            f"SELECT * FROM monitored_targets WHERE owner_id = ?{target_filter_sql}",
            params,
        ).fetchall()
    ]
    if not targets:
        return {"has_data": False, "nodes": [], "edges": [], "stats": {"nodes": 0, "edges": 0}}

    owner_row = conn.execute(
        "SELECT id, username, full_name FROM users WHERE id = ?",
        (owner_id,),
    ).fetchone()
    if owner_row:
        owner_node_id = f"owner:{owner_id}"
        graph.add_node(
            owner_node_id,
            label=f"Owner: {owner_row['username']}",
            group="owner",
            title=f"File Owner: {owner_row['full_name']} ({owner_row['username']})",
        )

    for tgt in targets:
        tgt_node = f"target:{tgt['id']}"
        short_name = Path(tgt["target_path"]).name or tgt["target_path"]
        graph.add_node(
            tgt_node,
            label=short_name,
            group="file",
            title=f"Monitored {tgt['target_type']}: {tgt['target_path']}",
        )
        if owner_row:
            graph.add_edge(f"owner:{owner_id}", tgt_node, label="monitors", dashes=False)

    ev_params: list[Any] = [owner_id]
    ev_target_sql = ""
    if target_id is not None:
        ev_target_sql = " AND target_id = ?"
        ev_params.append(target_id)

    events = [
        dict(r)
        for r in conn.execute(
            f"SELECT * FROM file_events WHERE owner_id = ?{ev_target_sql} ORDER BY id DESC LIMIT 30",
            ev_params,
        ).fetchall()
    ]
    for ev in events:
        ev_node = f"event:{ev['id']}"
        ev_short = f"{ev['event_type']} ({ev['honesty_label']})"
        graph.add_node(
            ev_node,
            label=ev_short,
            group="event",
            title=(
                f"{ev['event_type']} | {ev['file_path']}\n"
                f"Time: {ev['wall_timestamp']}\n"
                f"Label: {ev['honesty_label']}"
            ),
        )
        if ev["target_id"] and f"target:{ev['target_id']}" in graph:
            graph.add_edge(f"target:{ev['target_id']}", ev_node, label=ev["event_type"], dashes=False)

    usb_devices = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM usb_devices WHERE owner_id = ? ORDER BY id DESC LIMIT 20",
            (owner_id,),
        ).fetchall()
    ]
    for usb in usb_devices:
        usb_node = f"usb:{usb['id']}"
        graph.add_node(
            usb_node,
            label=f"USB {usb['drive_letter'] or ''}\n{usb['volume_label'] or 'Removable'}",
            group="usb",
            title=(
                f"Device: {usb['device_name']}\n"
                f"Drive: {usb['drive_letter']} | Serial: {usb['serial_number']}\n"
                f"Connected: {usb['connected_at']}"
            ),
        )

    ct_params: list[Any] = [owner_id]
    ct_sql = ""
    if target_id is not None:
        ct_sql = " AND source_target_id = ?"
        ct_params.append(target_id)
    correlations = [
        dict(r)
        for r in conn.execute(
            f"SELECT * FROM copytrace_correlations WHERE owner_id = ?{ct_sql} ORDER BY id DESC LIMIT 25",
            ct_params,
        ).fetchall()
    ]
    for corr in correlations:
        corr_node = f"corr:{corr['id']}"
        graph.add_node(
            corr_node,
            label=f"CopyTrace\n{corr['honesty_label']} ({corr['confidence_level']})",
            group="incident",
            title=(
                f"Source: {corr['source_file_path']}\n"
                f"Destination: {corr['dest_file_path']}\n"
                f"Hash Match: {'Yes' if corr['hash_match'] else 'No'}\n"
                f"{corr['confidence_explanation']}"
            ),
        )
        if corr["source_target_id"] and f"target:{corr['source_target_id']}" in graph:
            graph.add_edge(
                f"target:{corr['source_target_id']}",
                corr_node,
                label="hash match" if corr["hash_match"] else "correlated",
                dashes=not bool(corr["hash_match"]),
            )
        if corr["usb_device_id"] and f"usb:{corr['usb_device_id']}" in graph:
            graph.add_edge(
                corr_node,
                f"usb:{corr['usb_device_id']}",
                label="destination media",
                dashes=not bool(corr["hash_match"]),
            )

    # Only report graph data if there are actual events, USB records, or correlations beyond bare target
    has_investigation_data = (len(events) + len(usb_devices) + len(correlations)) > 0

    nodes = [
        {
            "id": node_id,
            "label": attrs.get("label", str(node_id)),
            "group": attrs.get("group", "event"),
            "title": attrs.get("title", ""),
        }
        for node_id, attrs in graph.nodes(data=True)
    ]
    edges = [
        {
            "from": u,
            "to": v,
            "label": attrs.get("label", ""),
            "dashes": bool(attrs.get("dashes", False)),
        }
        for u, v, attrs in graph.edges(data=True)
    ]
    return {
        "has_data": has_investigation_data,
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "nodes": graph.number_of_nodes(),
            "edges": graph.number_of_edges(),
            "events": len(events),
            "usb_devices": len(usb_devices),
            "correlations": len(correlations),
        },
    }
