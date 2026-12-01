"""Module 2: File Integrity (SHA-256) and Version History service."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any

from spillware.config import Config


def compute_file_sha256(
    file_path: str | Path,
    max_bytes: int = Config.MAX_HASH_FILE_BYTES,
) -> tuple[str | None, int | None, str | None]:
    """
    Compute SHA-256 hex digest of a file using streaming 64 KB chunks.
    Returns (sha256_hex, file_size_bytes, error_message).
    """
    path = Path(file_path)
    try:
        if not path.exists():
            return None, None, "File does not exist."
        if not path.is_file():
            return None, None, "Target is not a regular file."
        size = path.stat().st_size
        if size > max_bytes:
            return None, size, f"File exceeds synchronous hashing limit ({max_bytes} bytes)."

        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest(), size, None
    except PermissionError as exc:
        return None, None, f"Permission denied reading file: {exc}"
    except OSError as exc:
        return None, None, f"OS error reading file: {exc}"


def get_latest_version(
    conn: sqlite3.Connection,
    owner_id: int,
    file_path: str,
) -> dict[str, Any] | None:
    """Fetch the most recent stored version record for an owner's file path."""
    row = conn.execute(
        "SELECT * FROM file_versions WHERE owner_id = ? AND file_path = ? "
        "ORDER BY version_num DESC LIMIT 1",
        (owner_id, file_path),
    ).fetchone()
    return dict(row) if row else None


def record_file_version(
    conn: sqlite3.Connection,
    owner_id: int,
    target_id: int,
    file_path: str,
    sha256_hash: str,
    file_size: int,
    change_type: str,
    wall_timestamp: str,
    mono_ns: int,
) -> tuple[dict[str, Any], bool]:
    """
    Persist a new version entry if the file has no version yet or its hash/size changed.
    Returns (version_dict, created_new_bool).
    """
    latest = get_latest_version(conn, owner_id, file_path)
    if latest is not None and latest["sha256_hash"] == sha256_hash and change_type in ("baseline", "modified"):
        return latest, False

    next_version = 1 if latest is None else int(latest["version_num"]) + 1
    prev_hash = None if latest is None else latest["sha256_hash"]

    cursor = conn.execute(
        """
        INSERT INTO file_versions (
            owner_id, target_id, file_path, version_num, sha256_hash,
            file_size, captured_at, mono_ns, change_type, previous_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            owner_id,
            target_id,
            file_path,
            next_version,
            sha256_hash,
            file_size,
            wall_timestamp,
            mono_ns,
            change_type,
            prev_hash,
        ),
    )
    row = conn.execute(
        "SELECT * FROM file_versions WHERE id = ?",
        (cursor.lastrowid,),
    ).fetchone()
    return dict(row), True


def get_file_version_history(
    conn: sqlite3.Connection,
    owner_id: int,
    target_id: int | None = None,
    file_path: str | None = None,
) -> list[dict[str, Any]]:
    """List stored file versions ordered newest first."""
    clauses = ["owner_id = ?"]
    params: list[Any] = [owner_id]
    if target_id is not None:
        clauses.append("target_id = ?")
        params.append(target_id)
    if file_path is not None:
        clauses.append("file_path = ?")
        params.append(file_path)
    where_sql = " AND ".join(clauses)
    rows = conn.execute(
        f"SELECT * FROM file_versions WHERE {where_sql} ORDER BY file_path ASC, version_num DESC",
        params,
    ).fetchall()
    return [dict(r) for r in rows]


def compare_version_pair(
    conn: sqlite3.Connection,
    owner_id: int,
    version_a_id: int,
    version_b_id: int,
) -> dict[str, Any] | None:
    """Compare two stored versions belonging to the same owner."""
    a = conn.execute(
        "SELECT * FROM file_versions WHERE id = ? AND owner_id = ?",
        (version_a_id, owner_id),
    ).fetchone()
    b = conn.execute(
        "SELECT * FROM file_versions WHERE id = ? AND owner_id = ?",
        (version_b_id, owner_id),
    ).fetchone()
    if a is None or b is None:
        return None
    a_dict, b_dict = dict(a), dict(b)
    return {
        "version_a": a_dict,
        "version_b": b_dict,
        "hash_identical": a_dict["sha256_hash"] == b_dict["sha256_hash"],
        "size_delta_bytes": b_dict["file_size"] - a_dict["file_size"],
    }
