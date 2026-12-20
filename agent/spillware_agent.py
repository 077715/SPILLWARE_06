"""
Standalone SPILLWARE Windows Monitoring Agent.

Runs locally on the File Owner's Windows PC using:
- watchdog: live file creation, modification, deletion, and rename events
- psutil / winreg / ctypes: local USB drive detection + CopyTrace SHA-256 correlation
- pywin32: Windows Event Log collection
- local SQLite spool: survives cloud sleep / cold starts / temporary disconnects
- HTTPS API sync: Bearer token + timestamp + nonce + HMAC-SHA256 payload digest
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import ntpath
import os
import secrets
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from agent.local_queue import AgentLocalStore
from agent.win_collector import collect_host_usb_drives, collect_pywin32_audit_events, get_host_identity
from spillware.services.copytrace import (
    _scan_removable_drive_for_matches,
    assess_honesty_and_confidence,
    find_process_touching_path,
)
from spillware.services.integrity import compute_file_sha256
from spillware.services.monitoring import _is_excluded_internal_path
from spillware.services.time_integrity import capture_timestamps, evaluate_time_pair

logger = logging.getLogger("spillware.agent")


def build_signed_headers(raw_token: str, body_bytes: bytes) -> dict[str, str]:
    """Build Bearer + Timestamp + Nonce + HMAC-SHA256 signed headers."""
    ts = str(int(time.time()))
    nonce = secrets.token_hex(16)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    body_sha = hashlib.sha256(body_bytes).hexdigest()
    msg = f"{ts}.{nonce}.{body_sha}".encode("utf-8")
    sig = hmac.new(token_hash.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return {
        "Authorization": f"Bearer {raw_token}",
        "Content-Type": "application/json",
        "X-Agent-Timestamp": ts,
        "X-Agent-Nonce": nonce,
        "X-Agent-Signature": sig,
    }


class SpillwareAgent:
    """Coordinates local Windows observation, CopyTrace correlation, spooling, and HTTPS sync."""

    def __init__(
        self,
        server_url: str,
        token: str,
        watch_paths: list[str] | None = None,
        store: AgentLocalStore | None = None,
        http_session: requests.Session | None = None,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.token = token.strip()
        self.store = store or AgentLocalStore()
        self.http = http_session or requests.Session()
        self.host_info = get_host_identity()
        self.watch_paths: list[str] = [os.path.normpath(p) for p in (watch_paths or []) if p.strip()]
        self.file_hashes: dict[str, tuple[str, int]] = {}
        self.known_usb: dict[str, dict[str, Any]] = {}
        self.recent_file_events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._observer: Observer | None = None
        self._prev_clock: tuple[str, int] | None = None

    def _post_json(self, endpoint: str, payload: dict[str, Any], timeout: int = 45) -> tuple[bool, dict[str, Any] | None]:
        body = json.dumps(payload).encode("utf-8")
        headers = build_signed_headers(self.token, body)
        url = f"{self.server_url}{endpoint}"
        try:
            resp = self.http.post(url, data=body, headers=headers, timeout=timeout)
            if resp.status_code in (200, 201):
                try:
                    return True, resp.json()
                except Exception:
                    return True, {}
            logger.warning("Agent HTTP %s on %s: %s", resp.status_code, endpoint, resp.text[:240])
            return False, None
        except requests.RequestException as exc:
            logger.warning("Network/cold-start pause reaching %s: %s", endpoint, exc)
            return False, None

    def flush_spool(self) -> int:
        sent = 0
        for row in self.store.list_pending(limit=25):
            payload = json.loads(row["payload_json"])
            ok, _ = self._post_json(row["endpoint"], payload)
            if ok:
                self.store.mark_sent(int(row["id"]))
                sent += 1
            else:
                self.store.bump_attempt(int(row["id"]))
                break
        return sent

    def _submit_or_spool(self, endpoint: str, payload: dict[str, Any]) -> bool:
        self.store.enqueue(endpoint, payload)
        self.flush_spool()
        return True

    def record_unclean_startup_gap_if_needed(self) -> None:
        was_clean = self.store.get_meta("clean_shutdown")
        last_seen = self.store.get_meta("last_alive_utc")
        wall_ts, _ = capture_timestamps()
        if was_clean == "0" and last_seen:
            try:
                dur = (datetime.fromisoformat(wall_ts) - datetime.fromisoformat(last_seen)).total_seconds()
            except ValueError:
                dur = None
            self.store.enqueue(
                "/api/agent/events",
                {
                    "gaps": [
                        {
                            "gap_type": "ungraceful_shutdown",
                            "started_at": last_seen,
                            "ended_at": wall_ts,
                            "duration_seconds": dur,
                            "details": "Windows Agent restarted after an unclean shutdown; events during downtime were not observable.",
                            "recovered_at": wall_ts,
                        }
                    ]
                },
            )
        self.store.set_meta("clean_shutdown", "0")
        self.store.set_meta("last_alive_utc", wall_ts)

    def _match_target_path(self, file_path: str) -> str:
        norm = os.path.normcase(os.path.normpath(file_path))
        for wp in self.watch_paths:
            wn = os.path.normcase(os.path.normpath(wp))
            if norm == wn or norm.startswith(wn + os.sep):
                return wp
        return self.watch_paths[0] if self.watch_paths else os.path.dirname(file_path)

    def scan_baselines_and_changes(self) -> list[dict[str, Any]]:
        """Walk watched targets and detect initial baselines + offline edits since last run."""
        wall_ts, mono_ns = capture_timestamps()
        events: list[dict[str, Any]] = []
        targets_meta: list[dict[str, str]] = []

        for raw_t in self.watch_paths:
            p = Path(raw_t)
            if not p.exists():
                continue
            ttype = "file" if p.is_file() else "folder"
            targets_meta.append({"target_path": str(p), "target_type": ttype, "label": p.name or str(p)})

            candidates = [p] if ttype == "file" else []
            if ttype == "folder":
                for root_dir, dirs, fnames in os.walk(p):
                    dirs[:] = [d for d in dirs if not _is_excluded_internal_path(os.path.join(root_dir, d))]
                    for fn in fnames:
                        cand = Path(root_dir) / fn
                        if not _is_excluded_internal_path(str(cand)):
                            candidates.append(cand)
                        if len(candidates) >= 4000:
                            break
                    if len(candidates) >= 4000:
                        break

            for fpath in candidates:
                sha, fsize, err = compute_file_sha256(fpath)
                if err or sha is None or fsize is None:
                    continue
                fstr = str(fpath)
                prev = self.file_hashes.get(fstr)
                if prev is None:
                    self.file_hashes[fstr] = (sha, fsize)
                    events.append({
                        "target_path": str(p),
                        "file_path": fstr,
                        "event_type": "baseline",
                        "change_type": "baseline",
                        "sha256_after": sha,
                        "file_size": fsize,
                        "honesty_label": "Observed",
                        "wall_timestamp": wall_ts,
                        "mono_ns": mono_ns,
                        "details": f"Agent initial baseline SHA-256 captured ({fsize} B).",
                    })
                elif prev[0] != sha:
                    self.file_hashes[fstr] = (sha, fsize)
                    ev_rec = {
                        "target_path": str(p),
                        "file_path": fstr,
                        "event_type": "modified",
                        "change_type": "modified",
                        "sha256_before": prev[0],
                        "sha256_after": sha,
                        "file_size": fsize,
                        "honesty_label": "Observed",
                        "wall_timestamp": wall_ts,
                        "mono_ns": mono_ns,
                        "details": f"Agent snapshot change detected ({fsize - prev[1]:+d} B).",
                    }
                    events.append(ev_rec)
                    self.recent_file_events.append(ev_rec)
                    self.recent_file_events = self.recent_file_events[-50:]

        if targets_meta or events:
            self._submit_or_spool("/api/agent/events", {"targets": targets_meta, "events": events[:250]})
        return events

    def handle_fs_event(self, ev_type: str, src_path: str, dest_path: str = "") -> None:
        if _is_excluded_internal_path(src_path):
            return
        target_path = self._match_target_path(src_path)
        wall_ts, mono_ns = capture_timestamps()
        time_anom = False
        time_note = None
        if self._prev_clock is not None:
            t_res = evaluate_time_pair(self._prev_clock[0], self._prev_clock[1], wall_ts, mono_ns)
            if t_res["is_anomaly"]:
                time_anom = True
                time_note = t_res["explanation"]
        self._prev_clock = (wall_ts, mono_ns)

        sha_before = self.file_hashes.get(src_path, (None, None))[0]
        sha_after = None
        fsize = None
        proc_name, proc_pid = find_process_touching_path(dest_path or src_path)

        check_path = dest_path or src_path
        if ev_type != "deleted" and Path(check_path).is_file():
            sha_after, fsize, _ = compute_file_sha256(check_path)
            if sha_after is not None and fsize is not None:
                self.file_hashes[check_path] = (sha_after, fsize)

        ev_rec = {
            "target_path": target_path,
            "file_path": src_path,
            "dest_path": dest_path or None,
            "event_type": ev_type,
            "change_type": "created" if ev_type == "created" else ("renamed" if ev_type == "moved" else "modified"),
            "sha256_before": sha_before,
            "sha256_after": sha_after,
            "file_size": fsize,
            "process_name": proc_name,
            "process_pid": proc_pid,
            "honesty_label": "Observed",
            "wall_timestamp": wall_ts,
            "mono_ns": mono_ns,
            "time_anomaly": time_anom,
            "time_anomaly_note": time_note,
            "details": f"Windows Watchdog {ev_type}" + (f" ({proc_name})" if proc_name else ""),
        }
        with self._lock:
            self.recent_file_events.append(ev_rec)
            self.recent_file_events = self.recent_file_events[-50:]
        self._submit_or_spool("/api/agent/events", {"events": [ev_rec]})

    def poll_usb_and_copytrace(self) -> None:
        drives, _notes = collect_host_usb_drives()
        wall_ts, mono_ns = capture_timestamps()
        usb_payload: list[dict[str, Any]] = []
        corr_payload: list[dict[str, Any]] = []

        seen_letters = {d["drive_letter"] for d in drives}
        for letter, prev_d in list(self.known_usb.items()):
            if letter not in seen_letters:
                usb_payload.append({"drive_letter": letter, "is_connected": False, "disconnected_at": wall_ts, "disconnected_mono_ns": mono_ns})
                self.known_usb.pop(letter, None)

        monitored_snapshot = [
            {"file_path": fp, "sha256_hash": h_sz[0], "target_id": None}
            for fp, h_sz in list(self.file_hashes.items())[:1500]
        ]

        for d in drives:
            letter = d["drive_letter"]
            if letter not in self.known_usb:
                self.known_usb[letter] = d
                usb_payload.append({**d, "is_connected": True, "connected_at": wall_ts, "connected_mono_ns": mono_ns})

            if monitored_snapshot:
                matches = _scan_removable_drive_for_matches(letter, monitored_snapshot)
                for m in matches:
                    src_fp = m["source"]["file_path"]
                    proc_name, proc_pid = find_process_touching_path(src_fp)
                    honesty, conf, expl, supp, lims = assess_honesty_and_confidence(
                        hash_match=m["hash_match"],
                        time_delta_sec=None,
                        process_name=proc_name,
                        usb_connected_at_copy=True,
                        filename_match=bool(m.get("filename_match", True)),
                    )
                    corr_payload.append({
                        "drive_letter": letter,
                        "source_target_path": self._match_target_path(src_fp),
                        "source_file_path": src_fp,
                        "source_sha256": m["source"]["sha256_hash"],
                        "dest_file_path": m["dest_path"],
                        "dest_sha256": m["dest_sha256"],
                        "hash_match": m["hash_match"],
                        "process_name": proc_name,
                        "process_pid": proc_pid,
                        "honesty_label": honesty,
                        "confidence_level": conf,
                        "confidence_explanation": expl,
                        "supporting_evidence": supp,
                        "limitations": lims,
                        "detected_at": wall_ts,
                        "mono_ns": mono_ns,
                    })

        if usb_payload or corr_payload:
            self._submit_or_spool("/api/agent/usb", {"usb_devices": usb_payload, "correlations": corr_payload})

    def send_heartbeat(self, monitoring_active: bool = True) -> None:
        wall_ts, mono_ns = capture_timestamps()
        self.store.set_meta("last_alive_utc", wall_ts)
        ok, resp = self._post_json(
            "/api/agent/heartbeat",
            {
                "hostname": self.host_info["hostname"],
                "os_version": self.host_info["os_version"],
                "monitoring_active": monitoring_active,
                "wall_timestamp": wall_ts,
                "mono_ns": mono_ns,
            },
        )
        if ok and resp and resp.get("targets"):
            changed = False
            for t in resp["targets"]:
                tp = os.path.normpath(str(t.get("target_path") or ""))
                if tp and os.path.exists(tp) and tp not in self.watch_paths:
                    self.watch_paths.append(tp)
                    changed = True
            if changed and self._observer is not None:
                self._restart_observer()

    def collect_and_send_audit(self) -> None:
        audit_res = collect_pywin32_audit_events(max_per_channel=20)
        if audit_res["events"] or audit_res["channel_statuses"]:
            self._submit_or_spool("/api/agent/audit", audit_res)

    def _restart_observer(self) -> None:
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=3.0)
        observer = Observer()
        agent_ref = self

        class _Handler(FileSystemEventHandler):
            def on_created(self, event: FileSystemEvent) -> None:
                if not event.is_directory:
                    agent_ref.handle_fs_event("created", str(event.src_path))

            def on_modified(self, event: FileSystemEvent) -> None:
                if not event.is_directory:
                    agent_ref.handle_fs_event("modified", str(event.src_path))

            def on_deleted(self, event: FileSystemEvent) -> None:
                if not event.is_directory:
                    agent_ref.handle_fs_event("deleted", str(event.src_path))

            def on_moved(self, event: FileSystemEvent) -> None:
                if not event.is_directory:
                    agent_ref.handle_fs_event("moved", str(event.src_path), str(getattr(event, "dest_path", "")))

        handler = _Handler()
        scheduled: set[str] = set()
        for wp in self.watch_paths:
            p = Path(wp)
            if not p.exists():
                continue
            watch_dir = str(p if p.is_dir() else p.parent)
            if watch_dir.lower() in scheduled:
                continue
            observer.schedule(handler, watch_dir, recursive=p.is_dir())
            scheduled.add(watch_dir.lower())
        observer.start()
        self._observer = observer

    def run_once(self) -> None:
        self.record_unclean_startup_gap_if_needed()
        self.send_heartbeat(monitoring_active=True)
        self.scan_baselines_and_changes()
        self.poll_usb_and_copytrace()
        self.collect_and_send_audit()
        self.flush_spool()
        self.store.set_meta("clean_shutdown", "1")

    def run_forever(self) -> None:
        self.record_unclean_startup_gap_if_needed()
        self.send_heartbeat(monitoring_active=True)
        self.scan_baselines_and_changes()
        self._restart_observer()
        self.collect_and_send_audit()

        last_hb = time.monotonic()
        last_audit = time.monotonic()
        try:
            while not self._stop_event.is_set():
                self.poll_usb_and_copytrace()
                self.flush_spool()
                now_m = time.monotonic()
                if now_m - last_hb >= 15.0:
                    self.send_heartbeat(monitoring_active=True)
                    last_hb = now_m
                if now_m - last_audit >= 120.0:
                    self.collect_and_send_audit()
                    last_audit = now_m
                self._stop_event.wait(3.0)
        finally:
            if self._observer is not None:
                self._observer.stop()
                self._observer.join(timeout=3.0)
            self.send_heartbeat(monitoring_active=False)
            self.store.set_meta("clean_shutdown", "1")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    parser = argparse.ArgumentParser(description="SPILLWARE Standalone Windows Monitoring Agent")
    parser.add_argument("--server", help="Cloud SPILLWARE base HTTPS URL (e.g. https://spillware-06.onrender.com)")
    parser.add_argument("--token", help="Bearer Agent Token generated in the File Owner Dashboard")
    parser.add_argument("--watch", action="append", default=[], help="Windows file or folder path to watch (repeatable)")
    parser.add_argument("--state-dir", help="Optional local spool/config directory")
    parser.add_argument("--once", action="store_true", help="Run a single baseline, USB, and audit sync cycle then exit")
    args = parser.parse_args()

    store = AgentLocalStore(args.state_dir)
    saved = store.load_config()
    server_url = (args.server or saved.get("server_url") or os.environ.get("SPILLWARE_CLOUD_URL") or "").strip()
    token = (args.token or saved.get("token") or os.environ.get("SPILLWARE_AGENT_TOKEN") or "").strip()
    watch_paths = list(dict.fromkeys([*(saved.get("watch_paths") or []), *args.watch]))

    if not server_url or not token:
        print("Error: --server and --token are required on first run (saved locally afterwards).")
        return 2

    store.save_config({"server_url": server_url, "token": token, "watch_paths": watch_paths})
    agent = SpillwareAgent(server_url=server_url, token=token, watch_paths=watch_paths, store=store)

    def _handle_sig(_signum: int, _frame: Any) -> None:
        agent._stop_event.set()

    signal.signal(signal.SIGINT, _handle_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_sig)

    if args.once:
        agent.run_once()
    else:
        agent.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
