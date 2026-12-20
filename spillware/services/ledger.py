"""Module 5: Tamper-Evident Evidence Ledger and Checkpoint Verification service."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from spillware.services.time_integrity import capture_timestamps

GENESIS_HASH = "0" * 64


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_chain_hash(
    seq_num: int,
    prev_chain_hash: str,
    payload_hash: str,
    wall_timestamp: str,
    mono_ns: int,
) -> str:
    """Compute the deterministic chain hash linking an evidence entry to its predecessor."""
    material = f"{seq_num}|{prev_chain_hash}|{payload_hash}|{wall_timestamp}|{mono_ns}"
    return _sha256_text(material)


def compute_checkpoint_hash(
    checkpoint_seq: int,
    last_ledger_seq: int,
    last_chain_hash: str,
    record_count: int,
    created_at: str,
) -> str:
    """Compute deterministic checkpoint digest."""
    material = f"{checkpoint_seq}|{last_ledger_seq}|{last_chain_hash}|{record_count}|{created_at}"
    return _sha256_text(material)


def append_ledger_entry(
    conn: sqlite3.Connection,
    owner_id: int | None,
    record_type: str,
    record_ref_id: int | None,
    payload: dict[str, Any],
    wall_timestamp: str | None = None,
    mono_ns: int | None = None,
) -> dict[str, Any]:
    """
    Append an evidence entry into the hash-chained evidence_ledger.
    Uses the caller's active connection/transaction; if called standalone, caller commits.
    """
    if wall_timestamp is None or mono_ns is None:
        wall_timestamp, mono_ns = capture_timestamps()

    if getattr(conn, "dialect", "sqlite") == "postgres":
        # Serialize chain sequence increments across Gunicorn workers / concurrent Agent posts
        conn.execute("SELECT pg_advisory_xact_lock(7391042)")

    last = conn.execute(
        "SELECT seq_num, chain_hash FROM evidence_ledger ORDER BY seq_num DESC LIMIT 1"
    ).fetchone()
    if last is None:
        seq_num = 1
        prev_chain_hash = GENESIS_HASH
    else:
        seq_num = int(last["seq_num"]) + 1
        prev_chain_hash = last["chain_hash"]

    payload_json = _canonical_json(payload)
    payload_hash = _sha256_text(payload_json)
    chain_hash = compute_chain_hash(
        seq_num=seq_num,
        prev_chain_hash=prev_chain_hash,
        payload_hash=payload_hash,
        wall_timestamp=wall_timestamp,
        mono_ns=mono_ns,
    )

    cursor = conn.execute(
        """
        INSERT INTO evidence_ledger (
            seq_num, owner_id, record_type, record_ref_id,
            payload_json, payload_hash, prev_chain_hash, chain_hash,
            wall_timestamp, mono_ns
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            seq_num,
            owner_id,
            record_type,
            record_ref_id,
            payload_json,
            payload_hash,
            prev_chain_hash,
            chain_hash,
            wall_timestamp,
            mono_ns,
        ),
    )
    row = conn.execute(
        "SELECT * FROM evidence_ledger WHERE id = ?",
        (cursor.lastrowid,),
    ).fetchone()
    return dict(row)


def create_checkpoint(
    conn: sqlite3.Connection,
    created_by_user_id: int | None,
    note: str = "",
) -> dict[str, Any]:
    """Create a verifiable checkpoint anchoring the current ledger head."""
    created_at, _ = capture_timestamps()
    head = conn.execute(
        "SELECT seq_num, chain_hash FROM evidence_ledger ORDER BY seq_num DESC LIMIT 1"
    ).fetchone()
    count_row = conn.execute("SELECT COUNT(*) AS cnt FROM evidence_ledger").fetchone()
    last_cp = conn.execute(
        "SELECT checkpoint_seq FROM ledger_checkpoints ORDER BY checkpoint_seq DESC LIMIT 1"
    ).fetchone()

    checkpoint_seq = 1 if last_cp is None else int(last_cp["checkpoint_seq"]) + 1
    last_ledger_seq = 0 if head is None else int(head["seq_num"])
    last_chain_hash = GENESIS_HASH if head is None else head["chain_hash"]
    record_count = int(count_row["cnt"])
    cp_hash = compute_checkpoint_hash(
        checkpoint_seq=checkpoint_seq,
        last_ledger_seq=last_ledger_seq,
        last_chain_hash=last_chain_hash,
        record_count=record_count,
        created_at=created_at,
    )

    cursor = conn.execute(
        """
        INSERT INTO ledger_checkpoints (
            checkpoint_seq, last_ledger_seq, last_chain_hash,
            record_count, checkpoint_hash, created_by_user_id, created_at, note
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            checkpoint_seq,
            last_ledger_seq,
            last_chain_hash,
            record_count,
            cp_hash,
            created_by_user_id,
            created_at,
            note.strip() or "Manual verification checkpoint",
        ),
    )
    row = conn.execute(
        "SELECT * FROM ledger_checkpoints WHERE id = ?",
        (cursor.lastrowid,),
    ).fetchone()
    return dict(row)


def verify_ledger(conn: sqlite3.Connection) -> dict[str, Any]:
    """
    Walk the entire evidence_ledger from seq 1 to head and verify every payload hash,
    chain link, sequence continuity, and stored checkpoint.
    """
    rows = conn.execute(
        "SELECT * FROM evidence_ledger ORDER BY seq_num ASC"
    ).fetchall()

    expected_prev = GENESIS_HASH
    expected_seq = 1
    issues: list[dict[str, Any]] = []
    verified_count = 0
    seq_to_chain: dict[int, str] = {}

    for row in rows:
        entry = dict(row)
        seq = int(entry["seq_num"])
        entry_issues: list[str] = []

        if seq != expected_seq:
            entry_issues.append(f"Sequence gap or mismatch: expected seq {expected_seq}, got {seq}.")

        if entry["prev_chain_hash"] != expected_prev:
            entry_issues.append(
                f"Previous chain hash mismatch at seq {seq}: "
                f"expected {expected_prev[:12]}..., got {entry['prev_chain_hash'][:12]}..."
            )

        recomputed_payload_hash = _sha256_text(entry["payload_json"])
        if recomputed_payload_hash != entry["payload_hash"]:
            entry_issues.append(f"Payload hash mismatch at seq {seq} (record payload altered).")

        recomputed_chain = compute_chain_hash(
            seq_num=seq,
            prev_chain_hash=entry["prev_chain_hash"],
            payload_hash=recomputed_payload_hash,
            wall_timestamp=entry["wall_timestamp"],
            mono_ns=int(entry["mono_ns"]),
        )
        if recomputed_chain != entry["chain_hash"]:
            entry_issues.append(f"Chain hash mismatch at seq {seq} (metadata or hash altered).")

        if entry_issues:
            issues.append({
                "seq_num": seq,
                "record_type": entry["record_type"],
                "reasons": entry_issues,
            })
        else:
            verified_count += 1

        seq_to_chain[seq] = entry["chain_hash"]
        expected_prev = entry["chain_hash"]
        expected_seq = seq + 1

    checkpoints = conn.execute(
        "SELECT * FROM ledger_checkpoints ORDER BY checkpoint_seq ASC"
    ).fetchall()
    checkpoint_results: list[dict[str, Any]] = []
    checkpoint_failures = 0

    for cp_row in checkpoints:
        cp = dict(cp_row)
        cp_issues: list[str] = []
        expected_cp_hash = compute_checkpoint_hash(
            checkpoint_seq=int(cp["checkpoint_seq"]),
            last_ledger_seq=int(cp["last_ledger_seq"]),
            last_chain_hash=cp["last_chain_hash"],
            record_count=int(cp["record_count"]),
            created_at=cp["created_at"],
        )
        if expected_cp_hash != cp["checkpoint_hash"]:
            cp_issues.append("Checkpoint digest itself was altered.")
        last_seq = int(cp["last_ledger_seq"])
        if last_seq > 0:
            actual_chain = seq_to_chain.get(last_seq)
            if actual_chain is None:
                cp_issues.append(f"Ledger record seq {last_seq} referenced by checkpoint is missing.")
            elif actual_chain != cp["last_chain_hash"]:
                cp_issues.append(
                    f"Checkpoint anchor mismatch at seq {last_seq}: ledger chain hash changed."
                )
        if cp_issues:
            checkpoint_failures += 1
        checkpoint_results.append({
            "checkpoint_seq": cp["checkpoint_seq"],
            "last_ledger_seq": last_seq,
            "created_at": cp["created_at"],
            "note": cp["note"],
            "valid": len(cp_issues) == 0,
            "issues": cp_issues,
        })

    total = len(rows)
    is_valid = (len(issues) == 0) and (checkpoint_failures == 0)
    return {
        "valid": is_valid,
        "total_records": total,
        "verified_records": verified_count,
        "tampered_or_broken_count": len(issues),
        "issues": issues,
        "checkpoint_count": len(checkpoint_results),
        "checkpoint_failures": checkpoint_failures,
        "checkpoints": checkpoint_results,
        "head_chain_hash": rows[-1]["chain_hash"] if rows else GENESIS_HASH,
        "nature_note": (
            "Tamper-evident hash chain: detects post-recording alterations or deletions in SQLite, "
            "but is not tamper-proof against an attacker with unrestricted local database & key control."
        ),
    }
