"""Modules 1 & 9: Selective File Monitoring (Watchdog) and Monitoring Health & Gaps."""

from __future__ import annotations

import getpass
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from spillware.config import Config
from spillware.database import db_transaction
from spillware.services.copytrace import find_process_touching_path, run_copytrace_for_owner
from spillware.services.integrity import compute_file_sha256, get_latest_version, record_file_version
from spillware.services.ledger import append_ledger_entry
from spillware.services.time_integrity import capture_timestamps, record_time_check
from spillware.services.usb_detector import detect_connected_usb_drives

logger = logging.getLogger("spillware.monitoring")


def _norm_case(path_str: str) -> str:
    return os.path.normcase(os.path.normpath(path_str))


_IGNORED_DIR_NAMES = {
    ".git",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    "dist",
    "build",
    ".next",
    "site-packages",
}
_IGNORED_FILE_SUFFIXES = (".db-wal", ".db-shm", ".db-journal", ".tmp")


def _is_excluded_internal_path(path_str: str, db_path: Path | None = None) -> bool:
    """
    Exclude internal VCS/venv/cache directories and SPILLWARE's own SQLite/instance files
    so monitoring a parent directory (e.g. E:\\Omkar) never loops on spillware.db-wal
    or fills baseline slots with .git hook files.
    """
    norm = _norm_case(path_str)
    parts = {p.lower() for p in Path(norm).parts}
    if parts & _IGNORED_DIR_NAMES:
        return True
    if norm.endswith(_IGNORED_FILE_SUFFIXES):
        return True
    instance_norm = _norm_case(str(Config.INSTANCE_DIR))
    if norm == instance_norm or norm.startswith(instance_norm + os.sep):
        return True
    if db_path is not None:
        db_dir_norm = _norm_case(str(Path(db_path).parent))
        db_file_norm = _norm_case(str(db_path))
        if norm == db_file_norm or norm.startswith(db_file_norm + "-") or norm == db_dir_norm:
            return True
    return False


def _record_missing_files_for_target(
    conn: sqlite3.Connection,
    owner_id: int,
    session_id: int | None,
    target_id: int,
    wall_ts: str,
    mono_ns: int,
    prefix_dir: str | None = None,
    reason_prefix: str = "File no longer present on disk",
) -> int:
    """
    Compare previously hashed files under a target (or subfolder prefix) against disk.
    Records an Observed 'deleted' event for any file whose latest event is not already 'deleted'.
    """
    rows = conn.execute(
        """
        SELECT fv.file_path, fv.sha256_hash
        FROM file_versions fv
        INNER JOIN (
            SELECT file_path, MAX(version_num) AS max_ver
            FROM file_versions
            WHERE owner_id = ? AND target_id = ?
            GROUP BY file_path
        ) latest ON latest.file_path = fv.file_path AND latest.max_ver = fv.version_num
        WHERE fv.owner_id = ? AND fv.target_id = ?
        """,
        (owner_id, target_id, owner_id, target_id),
    ).fetchall()

    prefix_norm = _norm_case(prefix_dir) + os.sep if prefix_dir else None
    recorded = 0
    for r in rows:
        fpath = r["file_path"]
        if prefix_norm and not _norm_case(fpath).startswith(prefix_norm):
            continue
        if Path(fpath).exists():
            continue

        last_ev = conn.execute(
            "SELECT event_type FROM file_events WHERE owner_id = ? AND file_path = ? ORDER BY id DESC LIMIT 1",
            (owner_id, fpath),
        ).fetchone()
        if last_ev and last_ev["event_type"] == "deleted":
            continue

        cur = conn.execute(
            """
            INSERT INTO file_events (
                owner_id, target_id, session_id, event_type,
                file_path, sha256_before, honesty_label,
                wall_timestamp, mono_ns, details
            ) VALUES (?, ?, ?, 'deleted', ?, ?, 'Observed', ?, ?, ?)
            """,
            (
                owner_id,
                target_id,
                session_id,
                fpath,
                r["sha256_hash"],
                wall_ts,
                mono_ns,
                f"{reason_prefix}: {fpath}",
            ),
        )
        append_ledger_entry(
            conn,
            owner_id=owner_id,
            record_type="file_event_deleted",
            record_ref_id=cur.lastrowid,
            payload={
                "target_id": target_id,
                "event_type": "deleted",
                "file_path": fpath,
                "sha256_before": r["sha256_hash"],
                "honesty_label": "Observed",
            },
            wall_timestamp=wall_ts,
            mono_ns=mono_ns,
        )
        recorded += 1
    return recorded


def capture_target_snapshot(
    conn: sqlite3.Connection,
    owner_id: int,
    session_id: int | None,
    targets: list[dict[str, Any]],
    wall_ts: str,
    mono_ns: int,
    reason_for_change: str = "Snapshot scan",
    db_path: Path | None = None,
) -> dict[str, int]:
    """
    Walk selected files & folders, compute SHA-256 digests, record baselines/changes
    (including 1-byte edits), and reconcile any files missing/deleted since the last snapshot.
    """
    max_folder_files = 4000
    stats = {"baselines": 0, "modified": 0, "deleted": 0}

    for tgt in targets:
        p = Path(tgt["target_path"])
        files_to_hash: list[Path] = []
        if tgt["target_type"] == "file":
            if p.is_file():
                files_to_hash.append(p)
        else:
            if p.is_dir():
                count = 0
                for root_dir, dirs, fnames in os.walk(p):
                    dirs[:] = [
                        d for d in dirs
                        if d.lower() not in _IGNORED_DIR_NAMES
                        and not _is_excluded_internal_path(os.path.join(root_dir, d), db_path=db_path)
                    ]
                    for fn in fnames:
                        candidate = Path(root_dir) / fn
                        if _is_excluded_internal_path(str(candidate), db_path=db_path):
                            continue
                        files_to_hash.append(candidate)
                        count += 1
                        if count >= max_folder_files:
                            break
                    if count >= max_folder_files:
                        break

        for fpath in files_to_hash:
            sha, fsize, err = compute_file_sha256(fpath)
            if err or sha is None or fsize is None:
                if err and "Permission denied" in err:
                    conn.execute(
                        """
                        INSERT INTO monitoring_gaps (
                            owner_id, session_id, gap_type, started_at, affected_path, details
                        ) VALUES (?, ?, 'permission_error', ?, ?, ?)
                        """,
                        (owner_id, session_id, wall_ts, str(fpath), err),
                    )
                continue

            prev = get_latest_version(conn, owner_id, str(fpath))
            ver, created_new = record_file_version(
                conn,
                owner_id=owner_id,
                target_id=int(tgt["id"]),
                file_path=str(fpath),
                sha256_hash=sha,
                file_size=fsize,
                change_type="baseline" if prev is None else "modified",
                wall_timestamp=wall_ts,
                mono_ns=mono_ns,
            )
            if created_new:
                ev_type = "baseline" if prev is None else "modified"
                if prev is None:
                    stats["baselines"] += 1
                    detail_txt = f"Baseline SHA-256 captured (v{ver['version_num']}, {fsize} B)."
                else:
                    stats["modified"] += 1
                    size_diff = fsize - int(prev["file_size"])
                    detail_txt = (
                        f"{reason_for_change}: SHA-256 changed to v{ver['version_num']} "
                        f"({size_diff:+d} B)."
                    )
                ev_cur = conn.execute(
                    """
                    INSERT INTO file_events (
                        owner_id, target_id, session_id, event_type,
                        file_path, sha256_before, sha256_after, file_size,
                        honesty_label, wall_timestamp, mono_ns, details
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Observed', ?, ?, ?)
                    """,
                    (
                        owner_id,
                        tgt["id"],
                        session_id,
                        ev_type,
                        str(fpath),
                        prev["sha256_hash"] if prev else None,
                        sha,
                        fsize,
                        wall_ts,
                        mono_ns,
                        detail_txt,
                    ),
                )
                append_ledger_entry(
                    conn,
                    owner_id=owner_id,
                    record_type=f"file_{ev_type}",
                    record_ref_id=ev_cur.lastrowid,
                    payload={
                        "file_path": str(fpath),
                        "sha256": sha,
                        "version_num": ver["version_num"],
                    },
                    wall_timestamp=wall_ts,
                    mono_ns=mono_ns,
                )

        stats["deleted"] += _record_missing_files_for_target(
            conn,
            owner_id=owner_id,
            session_id=session_id,
            target_id=int(tgt["id"]),
            wall_ts=wall_ts,
            mono_ns=mono_ns,
            reason_prefix=f"{reason_for_change}: file absent from monitored target",
        )

    return stats


class _SelectiveTargetHandler(FileSystemEventHandler):
    """Watchdog handler filtering events strictly to an owner's selected targets (files and subfolders)."""

    def __init__(
        self,
        db_path: Path,
        owner_id: int,
        session_id: int,
        targets: list[dict[str, Any]],
    ) -> None:
        super().__init__()
        self.db_path = db_path
        self.owner_id = owner_id
        self.session_id = session_id
        self.file_targets: dict[str, int] = {}
        self.folder_targets: list[tuple[str, int]] = []
        for t in targets:
            norm = _norm_case(t["target_path"])
            if t["target_type"] == "file":
                self.file_targets[norm] = int(t["id"])
            else:
                self.folder_targets.append((norm, int(t["id"])))

    def _match_target(self, path_str: str) -> int | None:
        norm = _norm_case(path_str)
        if norm in self.file_targets:
            return self.file_targets[norm]
        for folder_norm, tid in self.folder_targets:
            if norm == folder_norm or norm.startswith(folder_norm + os.sep):
                return tid
        return None

    def _is_root_folder_path(self, path_str: str) -> bool:
        norm = _norm_case(path_str)
        return any(norm == folder_norm for folder_norm, _ in self.folder_targets)

    def on_any_event(self, event: FileSystemEvent) -> None:
        src = str(event.src_path)
        dest = str(getattr(event, "dest_path", "") or "")
        if _is_excluded_internal_path(src, db_path=self.db_path) or (
            dest and _is_excluded_internal_path(dest, db_path=self.db_path)
        ):
            return
        target_id = self._match_target(src) or (self._match_target(dest) if dest else None)
        if target_id is None:
            return

        ev_type = event.event_type
        if ev_type not in ("created", "modified", "deleted", "moved"):
            return

        # Directory events inside monitored folders (subfolder create/delete/rename)
        if event.is_directory:
            # Windows fires DirModified on parent dirs on every child edit; skip noisy dir modified
            if ev_type == "modified":
                return
            # Only log root folder itself if it was deleted/moved
            if self._is_root_folder_path(src) and ev_type == "created":
                return
            self._handle_directory_event(target_id, ev_type, src, dest)
            return

        self._handle_file_event(target_id, ev_type, src, dest)

    def _handle_directory_event(self, target_id: int, ev_type: str, src: str, dest: str) -> None:
        wall_ts, mono_ns = capture_timestamps()
        os_user = getpass.getuser()
        details = f"Folder {ev_type} inside monitored target (OS session user: {os_user})."
        if ev_type == "moved" and dest:
            details = f"Folder moved/renamed: {src} -> {dest} (OS session user: {os_user})."

        try:
            with db_transaction(self.db_path) as conn:
                time_res = record_time_check(
                    conn,
                    owner_id=self.owner_id,
                    session_id=self.session_id,
                    curr_wall_iso=wall_ts,
                    curr_mono_ns=mono_ns,
                )
                cursor = conn.execute(
                    """
                    INSERT INTO file_events (
                        owner_id, target_id, session_id, event_type,
                        file_path, dest_path, honesty_label,
                        wall_timestamp, mono_ns, time_anomaly, time_anomaly_note, details
                    ) VALUES (?, ?, ?, ?, ?, ?, 'Observed', ?, ?, ?, ?, ?)
                    """,
                    (
                        self.owner_id,
                        target_id,
                        self.session_id,
                        ev_type,
                        src,
                        dest or None,
                        wall_ts,
                        mono_ns,
                        1 if time_res["is_anomaly"] else 0,
                        time_res["explanation"] if time_res["is_anomaly"] else None,
                        details,
                    ),
                )
                append_ledger_entry(
                    conn,
                    owner_id=self.owner_id,
                    record_type=f"folder_event_{ev_type}",
                    record_ref_id=cursor.lastrowid,
                    payload={
                        "target_id": target_id,
                        "is_directory": True,
                        "event_type": ev_type,
                        "file_path": src,
                        "dest_path": dest or None,
                        "honesty_label": "Observed",
                    },
                    wall_timestamp=wall_ts,
                    mono_ns=mono_ns,
                )

                # If a subfolder was deleted or moved away, reconcile any tracked files that lived inside it
                if ev_type in ("deleted", "moved"):
                    _record_missing_files_for_target(
                        conn,
                        owner_id=self.owner_id,
                        session_id=self.session_id,
                        target_id=target_id,
                        wall_ts=wall_ts,
                        mono_ns=mono_ns,
                        prefix_dir=src,
                        reason_prefix=f"Parent folder {ev_type}",
                    )
        except Exception as exc:
            logger.exception("Error handling directory event for owner %s: %s", self.owner_id, exc)

    def _handle_file_event(self, target_id: int, ev_type: str, src: str, dest: str) -> None:
        wall_ts, mono_ns = capture_timestamps()
        active_path = dest if (ev_type == "moved" and dest) else src
        if ev_type != "deleted":
            proc_name, proc_pid = find_process_touching_path(active_path)
        else:
            proc_name, proc_pid = None, None
        os_user = getpass.getuser()

        try:
            with db_transaction(self.db_path) as conn:
                time_res = record_time_check(
                    conn,
                    owner_id=self.owner_id,
                    session_id=self.session_id,
                    curr_wall_iso=wall_ts,
                    curr_mono_ns=mono_ns,
                )
                sha_before = None
                sha_after = None
                file_size = None
                proc_note = (
                    f"Process: {proc_name} (PID {proc_pid})"
                    if proc_name
                    else f"Process handle closed before snapshot; OS session user: {os_user}"
                )
                details = f"Watchdog detected {ev_type} ({proc_note})."

                prev_ver = get_latest_version(conn, self.owner_id, src)
                if prev_ver:
                    sha_before = prev_ver["sha256_hash"]

                if ev_type in ("created", "modified", "moved"):
                    sha_after, file_size, hash_err = compute_file_sha256(active_path)
                    if hash_err:
                        details = f"Watchdog detected {ev_type}, hashing note: {hash_err} ({proc_note})."
                        if "Permission denied" in hash_err:
                            conn.execute(
                                """
                                INSERT INTO monitoring_gaps (
                                    owner_id, session_id, gap_type, started_at,
                                    affected_path, details
                                ) VALUES (?, ?, 'permission_error', ?, ?, ?)
                                """,
                                (self.owner_id, self.session_id, wall_ts, active_path, hash_err),
                            )
                    elif sha_after is not None and file_size is not None:
                        ver_change = "renamed" if ev_type == "moved" else ev_type
                        ver, created_new = record_file_version(
                            conn,
                            owner_id=self.owner_id,
                            target_id=target_id,
                            file_path=active_path,
                            sha256_hash=sha_after,
                            file_size=file_size,
                            change_type=ver_change,
                            wall_timestamp=wall_ts,
                            mono_ns=mono_ns,
                        )
                        if created_new and prev_ver:
                            size_diff = file_size - int(prev_ver["file_size"])
                            details = (
                                f"Watchdog {ev_type}: SHA-256 updated to v{ver['version_num']} "
                                f"({size_diff:+d} B; {proc_note})."
                            )
                        elif created_new:
                            details = (
                                f"Watchdog {ev_type}: SHA-256 v{ver['version_num']} recorded "
                                f"({file_size} B; {proc_note})."
                            )

                cursor = conn.execute(
                    """
                    INSERT INTO file_events (
                        owner_id, target_id, session_id, event_type,
                        file_path, dest_path, sha256_before, sha256_after,
                        file_size, process_name, process_pid, honesty_label,
                        wall_timestamp, mono_ns, time_anomaly, time_anomaly_note, details
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Observed', ?, ?, ?, ?, ?)
                    """,
                    (
                        self.owner_id,
                        target_id,
                        self.session_id,
                        ev_type,
                        src,
                        dest or None,
                        sha_before,
                        sha_after,
                        file_size,
                        proc_name,
                        proc_pid,
                        wall_ts,
                        mono_ns,
                        1 if time_res["is_anomaly"] else 0,
                        time_res["explanation"] if time_res["is_anomaly"] else None,
                        details,
                    ),
                )
                event_id = cursor.lastrowid
                append_ledger_entry(
                    conn,
                    owner_id=self.owner_id,
                    record_type=f"file_event_{ev_type}",
                    record_ref_id=event_id,
                    payload={
                        "target_id": target_id,
                        "event_type": ev_type,
                        "file_path": src,
                        "dest_path": dest or None,
                        "sha256_before": sha_before,
                        "sha256_after": sha_after,
                        "honesty_label": "Observed",
                    },
                    wall_timestamp=wall_ts,
                    mono_ns=mono_ns,
                )

                if ev_type in ("created", "modified", "moved"):
                    run_copytrace_for_owner(conn, self.owner_id)
        except Exception as exc:
            logger.exception("Error handling watchdog event for owner %s: %s", self.owner_id, exc)


class _OwnerMonitorRuntime:
    """In-process runtime tracking Watchdog observer and heartbeat/USB worker per owner."""

    def __init__(
        self,
        db_path: Path,
        owner_id: int,
        session_id: int,
        observer: Any,
    ) -> None:
        self.db_path = db_path
        self.owner_id = owner_id
        self.session_id = session_id
        self.observer = observer
        self.stop_event = threading.Event()
        self.thread = threading.Thread(
            target=self._worker_loop,
            name=f"spillware-monitor-{owner_id}",
            daemon=True,
        )

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        try:
            self.observer.stop()
            self.observer.join(timeout=4.0)
        except Exception as exc:
            logger.warning("Observer stop warning for owner %s: %s", self.owner_id, exc)
        if self.thread.is_alive():
            self.thread.join(timeout=3.0)

    def _worker_loop(self) -> None:
        last_hb = 0.0
        while not self.stop_event.is_set():
            now_mono = time.monotonic()
            try:
                self._poll_usb_and_copytrace()
                if now_mono - last_hb >= Config.HEARTBEAT_INTERVAL_SEC:
                    self._heartbeat_and_time_check()
                    last_hb = now_mono
            except Exception as exc:
                logger.warning("Monitor worker error for owner %s: %s", self.owner_id, exc)
            self.stop_event.wait(Config.USB_POLL_INTERVAL_SEC)

    def _heartbeat_and_time_check(self) -> None:
        wall_ts, mono_ns = capture_timestamps()
        with db_transaction(self.db_path) as conn:
            conn.execute(
                """
                UPDATE monitoring_sessions
                SET last_heartbeat_at = ?, last_heartbeat_mono_ns = ?
                WHERE id = ? AND status = 'active'
                """,
                (wall_ts, mono_ns, self.session_id),
            )
            record_time_check(
                conn,
                owner_id=self.owner_id,
                session_id=self.session_id,
                curr_wall_iso=wall_ts,
                curr_mono_ns=mono_ns,
            )

    def _poll_usb_and_copytrace(self) -> None:
        drives, _notes = detect_connected_usb_drives()
        wall_ts, mono_ns = capture_timestamps()
        with db_transaction(self.db_path) as conn:
            active_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM usb_devices WHERE owner_id = ? AND is_connected = 1",
                    (self.owner_id,),
                ).fetchall()
            ]
            active_by_letter = {r["drive_letter"]: r for r in active_rows}
            seen_letters = {d["drive_letter"] for d in drives}

            for letter, row in active_by_letter.items():
                if letter not in seen_letters:
                    conn.execute(
                        """
                        UPDATE usb_devices
                        SET is_connected = 0, disconnected_at = ?, disconnected_mono_ns = ?
                        WHERE id = ?
                        """,
                        (wall_ts, mono_ns, row["id"]),
                    )
                    append_ledger_entry(
                        conn,
                        owner_id=self.owner_id,
                        record_type="usb_disconnected",
                        record_ref_id=row["id"],
                        payload={"drive_letter": letter, "device_name": row["device_name"]},
                        wall_timestamp=wall_ts,
                        mono_ns=mono_ns,
                    )

            for d in drives:
                if d["drive_letter"] not in active_by_letter:
                    cur = conn.execute(
                        """
                        INSERT INTO usb_devices (
                            owner_id, session_id, drive_letter, volume_label,
                            device_name, serial_number, detection_source,
                            connected_at, connected_mono_ns, total_bytes, free_bytes, is_connected
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                        """,
                        (
                            self.owner_id,
                            self.session_id,
                            d["drive_letter"],
                            d["volume_label"],
                            d["device_name"],
                            d["serial_number"],
                            d["detection_source"],
                            wall_ts,
                            mono_ns,
                            d["total_bytes"],
                            d["free_bytes"],
                        ),
                    )
                    usb_id = cur.lastrowid
                    usb_row = dict(
                        conn.execute("SELECT * FROM usb_devices WHERE id = ?", (usb_id,)).fetchone()
                    )
                    append_ledger_entry(
                        conn,
                        owner_id=self.owner_id,
                        record_type="usb_connected",
                        record_ref_id=usb_id,
                        payload={
                            "drive_letter": d["drive_letter"],
                            "device_name": d["device_name"],
                            "detection_source": d["detection_source"],
                        },
                        wall_timestamp=wall_ts,
                        mono_ns=mono_ns,
                    )
                    run_copytrace_for_owner(conn, self.owner_id, usb_device_row=usb_row)
                else:
                    run_copytrace_for_owner(conn, self.owner_id, usb_device_row=active_by_letter[d["drive_letter"]])


class MonitoringManager:
    """Thread-safe coordinator managing active Watchdog monitoring sessions across File Owners."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._runtimes: dict[int, _OwnerMonitorRuntime] = {}

    def is_owner_active(self, owner_id: int) -> bool:
        with self._lock:
            runtime = self._runtimes.get(owner_id)
            return runtime is not None and runtime.observer.is_alive()

    def _schedule_targets(self, observer: Any, handler: _SelectiveTargetHandler, valid_targets: list[dict[str, Any]]) -> tuple[int, list[str]]:
        scheduled_dirs: set[str] = set()
        schedule_errors: list[str] = []
        for tgt in valid_targets:
            p = Path(tgt["target_path"])
            watch_dir = str(p if tgt["target_type"] == "folder" else p.parent)
            norm_dir = _norm_case(watch_dir)
            recursive = tgt["target_type"] == "folder"
            key = f"{norm_dir}|{recursive}"
            if key in scheduled_dirs:
                continue
            try:
                observer.schedule(handler, watch_dir, recursive=recursive)
                scheduled_dirs.add(key)
            except OSError as exc:
                schedule_errors.append(f"{watch_dir}: {exc}")
        return len(scheduled_dirs), schedule_errors

    def reload_if_active(self, owner_id: int) -> bool:
        """Dynamically reload Watchdog watches when an owner adds/removes a target while monitoring is active."""
        with self._lock:
            runtime = self._runtimes.get(owner_id)
            if runtime is None or not runtime.observer.is_alive():
                return False
            with db_transaction(self.db_path) as conn:
                targets = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM monitored_targets WHERE owner_id = ? AND is_active = 1",
                        (owner_id,),
                    ).fetchall()
                ]
            valid_targets = [t for t in targets if Path(t["target_path"]).exists()]
            if not valid_targets:
                return False

            runtime.observer.unschedule_all()
            handler = _SelectiveTargetHandler(self.db_path, owner_id, runtime.session_id, valid_targets)
            self._schedule_targets(runtime.observer, handler, valid_targets)
            return True

    def start_monitoring(self, owner_id: int) -> tuple[bool, str]:
        with self._lock:
            existing = self._runtimes.get(owner_id)
            if existing is not None and existing.observer.is_alive():
                return False, "Monitoring is already active for your account."

            wall_ts, mono_ns = capture_timestamps()
            with db_transaction(self.db_path) as conn:
                targets = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM monitored_targets WHERE owner_id = ? AND is_active = 1",
                        (owner_id,),
                    ).fetchall()
                ]
                if not targets:
                    return False, "Add at least one monitored file or folder before starting monitoring."

                valid_targets: list[dict[str, Any]] = []
                for tgt in targets:
                    p = Path(tgt["target_path"])
                    if not p.exists():
                        conn.execute(
                            """
                            INSERT INTO monitoring_gaps (
                                owner_id, gap_type, started_at, affected_path, details
                            ) VALUES (?, 'path_missing', ?, ?, ?)
                            """,
                            (
                                owner_id,
                                wall_ts,
                                tgt["target_path"],
                                f"Monitored target not found on disk when starting monitoring: {tgt['target_path']}",
                            ),
                        )
                    else:
                        valid_targets.append(tgt)

                if not valid_targets:
                    return False, "None of your selected paths currently exist on disk. Verify file paths first."

                open_gaps = conn.execute(
                    "SELECT id, started_at FROM monitoring_gaps "
                    "WHERE owner_id = ? AND ended_at IS NULL AND gap_type = 'manual_stop'",
                    (owner_id,),
                ).fetchall()
                for g_row in open_gaps:
                    try:
                        dur = (datetime.fromisoformat(wall_ts) - datetime.fromisoformat(g_row["started_at"])).total_seconds()
                    except ValueError:
                        dur = None
                    conn.execute(
                        """
                        UPDATE monitoring_gaps
                        SET ended_at = ?, duration_seconds = ?, recovered_at = ?
                        WHERE id = ?
                        """,
                        (wall_ts, dur, wall_ts, g_row["id"]),
                    )

                cur = conn.execute(
                    """
                    INSERT INTO monitoring_sessions (
                        owner_id, status, started_at, started_mono_ns,
                        last_heartbeat_at, last_heartbeat_mono_ns
                    ) VALUES (?, 'active', ?, ?, ?, ?)
                    """,
                    (owner_id, wall_ts, mono_ns, wall_ts, mono_ns),
                )
                session_id = int(cur.lastrowid)

                record_time_check(
                    conn,
                    owner_id=owner_id,
                    session_id=session_id,
                    curr_wall_iso=wall_ts,
                    curr_mono_ns=mono_ns,
                )

                capture_target_snapshot(
                    conn,
                    owner_id=owner_id,
                    session_id=session_id,
                    targets=valid_targets,
                    wall_ts=wall_ts,
                    mono_ns=mono_ns,
                    reason_for_change="Detected during unmonitored gap",
                    db_path=self.db_path,
                )

                append_ledger_entry(
                    conn,
                    owner_id=owner_id,
                    record_type="monitoring_started",
                    record_ref_id=session_id,
                    payload={"session_id": session_id, "target_count": len(valid_targets)},
                    wall_timestamp=wall_ts,
                    mono_ns=mono_ns,
                )

            observer = Observer()
            handler = _SelectiveTargetHandler(self.db_path, owner_id, session_id, valid_targets)
            scheduled_count, schedule_errors = self._schedule_targets(observer, handler, valid_targets)

            if scheduled_count == 0:
                with db_transaction(self.db_path) as conn:
                    err_msg = "; ".join(schedule_errors) or "Failed to schedule filesystem observer."
                    conn.execute(
                        "UPDATE monitoring_sessions SET status = 'error', error_message = ?, stopped_at = ? WHERE id = ?",
                        (err_msg, wall_ts, session_id),
                    )
                    conn.execute(
                        """
                        INSERT INTO monitoring_gaps (
                            owner_id, session_id, gap_type, started_at, details
                        ) VALUES (?, ?, 'observer_error', ?, ?)
                        """,
                        (owner_id, session_id, wall_ts, err_msg),
                    )
                return False, f"Unable to start Watchdog observer: {err_msg}"

            observer.start()
            runtime = _OwnerMonitorRuntime(self.db_path, owner_id, session_id, observer)
            runtime.start()
            self._runtimes[owner_id] = runtime
            return True, f"Monitoring started for {len(valid_targets)} target(s)."

    def stop_monitoring(self, owner_id: int, reason: str = "Manual stop by File Owner") -> tuple[bool, str]:
        with self._lock:
            runtime = self._runtimes.pop(owner_id, None)
            if runtime is None:
                return False, "Monitoring is already stopped."

            runtime.stop()
            wall_ts, mono_ns = capture_timestamps()
            with db_transaction(self.db_path) as conn:
                conn.execute(
                    """
                    UPDATE monitoring_sessions
                    SET status = 'stopped', stopped_at = ?, stopped_mono_ns = ?, stop_reason = ?
                    WHERE id = ?
                    """,
                    (wall_ts, mono_ns, reason, runtime.session_id),
                )
                conn.execute(
                    """
                    INSERT INTO monitoring_gaps (
                        owner_id, session_id, gap_type, started_at, details
                    ) VALUES (?, ?, 'manual_stop', ?, ?)
                    """,
                    (owner_id, runtime.session_id, wall_ts, reason),
                )
                append_ledger_entry(
                    conn,
                    owner_id=owner_id,
                    record_type="monitoring_stopped",
                    record_ref_id=runtime.session_id,
                    payload={"session_id": runtime.session_id, "reason": reason},
                    wall_timestamp=wall_ts,
                    mono_ns=mono_ns,
                )
            return True, "Monitoring stopped. Monitoring gap tracking started."

    def shutdown_all(self) -> None:
        """Gracefully stop all running observers when the Flask process exits."""
        with self._lock:
            owner_ids = list(self._runtimes.keys())
        for oid in owner_ids:
            self.stop_monitoring(oid, reason="Server shutdown")


class CloudMonitorManager:
    """
    Cloud-mode monitoring state adapter.
    Does not run Watchdog inside cloud WSGI workers; derives live monitoring status
    from the persistent database updated by paired Windows Agents.
    """

    def __init__(self, db_target: Path | str) -> None:
        self.db_target = db_target

    def is_owner_active(self, owner_id: int) -> bool:
        from datetime import timezone

        now = datetime.now(timezone.utc)
        with db_transaction(self.db_target) as conn:
            sess = conn.execute(
                "SELECT last_heartbeat_at FROM monitoring_sessions "
                "WHERE owner_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1",
                (owner_id,),
            ).fetchone()
            if sess is not None and sess["last_heartbeat_at"]:
                try:
                    age = (now - datetime.fromisoformat(sess["last_heartbeat_at"])).total_seconds()
                    if age <= Config.AGENT_ONLINE_TIMEOUT_SEC:
                        return True
                except ValueError:
                    pass
            agent = conn.execute(
                "SELECT last_seen_at FROM agents "
                "WHERE owner_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1",
                (owner_id,),
            ).fetchone()
            if agent is not None and agent["last_seen_at"]:
                try:
                    age = (now - datetime.fromisoformat(agent["last_seen_at"])).total_seconds()
                    if age <= Config.AGENT_ONLINE_TIMEOUT_SEC:
                        return True
                except ValueError:
                    pass
        return False

    def reload_if_active(self, _owner_id: int) -> bool:
        return False

    def start_monitoring(self, _owner_id: int) -> tuple[bool, str]:
        return (
            False,
            "In Cloud Mode, live Watchdog monitoring runs on your Windows PC via the SPILLWARE Windows Agent. "
            "Pair and start spillware_agent.py on Windows to stream real-time events here.",
        )

    def stop_monitoring(self, owner_id: int, reason: str = "Stopped from Cloud Dashboard") -> tuple[bool, str]:
        wall_ts, mono_ns = capture_timestamps()
        with db_transaction(self.db_target) as conn:
            active = conn.execute(
                "SELECT id FROM monitoring_sessions WHERE owner_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1",
                (owner_id,),
            ).fetchone()
            if active is None:
                return False, "No active Windows Agent session found."
            conn.execute(
                "UPDATE monitoring_sessions SET status = 'stopped', stopped_at = ?, stopped_mono_ns = ?, stop_reason = ? "
                "WHERE id = ?",
                (wall_ts, mono_ns, reason, active["id"]),
            )
            append_ledger_entry(
                conn,
                owner_id=owner_id,
                record_type="monitoring_stopped",
                record_ref_id=active["id"],
                payload={"session_id": active["id"], "reason": reason},
                wall_timestamp=wall_ts,
                mono_ns=mono_ns,
            )
        return True, "Marked cloud monitoring session stopped. Your Windows Agent will pause on its next heartbeat."

    def shutdown_all(self) -> None:
        return None


def recover_stale_sessions(db_path: Path | str) -> int:
    """
    Module 9: On application startup, detect any sessions left in 'active' state
    and record an explicit monitoring gap.
    """
    wall_ts, mono_ns = capture_timestamps()
    recovered = 0
    with db_transaction(db_path) as conn:
        stale = conn.execute(
            "SELECT * FROM monitoring_sessions WHERE status = 'active'"
        ).fetchall()
        for row in stale:
            s = dict(row)
            try:
                dur = (
                    datetime.fromisoformat(wall_ts) - datetime.fromisoformat(s["last_heartbeat_at"])
                ).total_seconds()
            except ValueError:
                dur = None

            conn.execute(
                """
                UPDATE monitoring_sessions
                SET status = 'interrupted', stopped_at = ?, stopped_mono_ns = ?,
                    stop_reason = 'Unclean process termination detected at startup recovery'
                WHERE id = ?
                """,
                (s["last_heartbeat_at"], s["last_heartbeat_mono_ns"], s["id"]),
            )
            conn.execute(
                """
                INSERT INTO monitoring_gaps (
                    owner_id, session_id, gap_type, started_at, ended_at,
                    duration_seconds, details, recovered_at
                ) VALUES (?, ?, 'ungraceful_shutdown', ?, ?, ?, ?, ?)
                """,
                (
                    s["owner_id"],
                    s["id"],
                    s["last_heartbeat_at"],
                    wall_ts,
                    dur,
                    "Previous monitoring session ended without clean stop; gap recorded during startup recovery.",
                    wall_ts,
                ),
            )
            append_ledger_entry(
                conn,
                owner_id=s["owner_id"],
                record_type="monitoring_interruption_recovered",
                record_ref_id=s["id"],
                payload={
                    "session_id": s["id"],
                    "last_heartbeat_at": s["last_heartbeat_at"],
                    "recovered_at": wall_ts,
                },
                wall_timestamp=wall_ts,
                mono_ns=mono_ns,
            )
            recovered += 1
    return recovered
