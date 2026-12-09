"""Private, bounded history of build-bound isolated WaterWall runtime observations.

Only sanitized metadata is persisted. Submitted configs, credentials, raw process
output, filesystem paths and endpoint addresses are never stored here.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

MAX_RUNTIME_EVIDENCE_RECORDS = 500
MAX_RUNTIME_EVIDENCE_BYTES = 128 * 1024
RUNTIME_EVIDENCE_RETENTION_SECONDS = 90 * 24 * 60 * 60
MAX_LIST_LIMIT = 100

_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\\Z")
_VERSION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}\\Z")
_PLATFORM_VALUE_PATTERN = re.compile(r"[A-Za-z0-9_.+ -]{1,64}\\Z")
_NODE_TYPE_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9]{0,63}\\Z")
_STATUS_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}\\Z")
_ALLOWED_RESULT_STATUSES = frozenset({
    "startup_window_passed",
    "rejected",
    "inconclusive",
    "sandbox_unavailable",
})
_ALLOWED_NODE_EVIDENCE_STATUSES = frozenset({
    "observed_in_combined_graph_startup",
    "not_confirmed",
})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_evidence (
    evidence_id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    binary_sha256 TEXT NOT NULL,
    evidence_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS runtime_evidence_build_time
    ON runtime_evidence(binary_sha256, created_at DESC);
CREATE INDEX IF NOT EXISTS runtime_evidence_time
    ON runtime_evidence(created_at DESC);
"""


class RuntimeEvidenceStoreError(RuntimeError):
    """Raised when sanitized runtime-evidence history is invalid or unavailable."""


class RuntimeEvidenceInvalid(RuntimeEvidenceStoreError):
    """Raised when a runtime result cannot be safely normalized for persistence."""


class RuntimeEvidenceUnavailable(RuntimeEvidenceStoreError):
    """Raised when private runtime-evidence storage cannot be accessed."""


def _now_epoch(value: int | None) -> int:
    result = int(time.time()) if value is None else value
    if isinstance(result, bool) or not isinstance(result, int) or result < 0:
        raise RuntimeEvidenceInvalid("Invalid runtime-evidence clock value")
    return result


def _private_database_file(path_value: str | os.PathLike[str]) -> tuple[Path, int]:
    path = Path(path_value)
    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise RuntimeEvidenceUnavailable("Runtime-evidence database path must be absolute")
    try:
        if path.resolve(strict=False) != path:
            raise RuntimeEvidenceUnavailable("Runtime-evidence database path must not traverse symlinks")
        parent_info = path.parent.stat()
    except (OSError, RuntimeError):
        raise RuntimeEvidenceUnavailable("Runtime-evidence database directory is unavailable") from None
    if (
        not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != os.geteuid()
        or parent_info.st_mode & 0o077
    ):
        raise RuntimeEvidenceUnavailable("Runtime-evidence database directory must be private")

    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        descriptor = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        try:
            descriptor = os.open(path, flags)
        except OSError:
            raise RuntimeEvidenceUnavailable("Runtime-evidence database file is unavailable") from None
    except OSError:
        raise RuntimeEvidenceUnavailable("Runtime-evidence database file is unavailable") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or not info.st_mode & stat.S_IWUSR
        ):
            raise RuntimeEvidenceUnavailable("Runtime-evidence database file must be owner-only")
        if created:
            os.fchmod(descriptor, 0o600)
        return path, descriptor
    except Exception:
        os.close(descriptor)
        raise


@contextmanager
def _connection(path_value: str | os.PathLike[str]) -> Iterator[sqlite3.Connection]:
    path, descriptor = _private_database_file(path_value)
    connection: sqlite3.Connection | None = None
    try:
        connection = sqlite3.connect(path, timeout=5.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA trusted_schema = OFF")
        connection.execute("PRAGMA secure_delete = ON")
        connection.execute("PRAGMA journal_mode = DELETE")
        info = os.stat(path, follow_symlinks=False)
        descriptor_info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or (info.st_dev, info.st_ino) != (descriptor_info.st_dev, descriptor_info.st_ino)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise RuntimeEvidenceUnavailable("Runtime-evidence database changed while opening")
        connection.executescript(_SCHEMA)
        yield connection
    except sqlite3.Error:
        raise RuntimeEvidenceUnavailable("Persistent runtime-evidence history is unavailable") from None
    finally:
        if connection is not None:
            connection.close()
        os.close(descriptor)


@contextmanager
def _transaction(connection: sqlite3.Connection) -> Iterator[None]:
    try:
        connection.execute("BEGIN IMMEDIATE")
        yield
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def _required_string(value: object, pattern: re.Pattern[str], field: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise RuntimeEvidenceInvalid(f"Runtime evidence contains an invalid {field}")
    return value


def _normalize_fingerprint(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "algorithm", "binary_sha256", "waterwall_version", "platform"
    }:
        raise RuntimeEvidenceInvalid("Runtime evidence has an unsupported Core build fingerprint")
    if value.get("algorithm") != "sha256":
        raise RuntimeEvidenceInvalid("Runtime evidence must use a SHA-256 build fingerprint")
    digest = _required_string(value.get("binary_sha256"), _SHA256_PATTERN, "Core SHA-256")
    version = _required_string(value.get("waterwall_version"), _VERSION_PATTERN, "Core version")
    platform = value.get("platform")
    if not isinstance(platform, dict) or set(platform) != {"system", "machine", "python_platform"}:
        raise RuntimeEvidenceInvalid("Runtime evidence has an invalid platform tuple")
    normalized_platform = {
        field: _required_string(platform.get(field), _PLATFORM_VALUE_PATTERN, f"platform {field}")
        for field in ("system", "machine", "python_platform")
    }
    return {
        "algorithm": "sha256",
        "binary_sha256": digest,
        "waterwall_version": version,
        "platform": normalized_platform,
    }


def _normalize_endpoint(value: object, role: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        value = {}
    startup_status = value.get("startup_status", "not_run")
    if not isinstance(startup_status, str) or _STATUS_PATTERN.fullmatch(startup_status) is None:
        raise RuntimeEvidenceInvalid(f"Runtime evidence has an invalid {role} startup status")
    graph_observed = value.get("graph_startup_observed", False)
    truncated = value.get("node_types_truncated", False)
    if type(graph_observed) is not bool or type(truncated) is not bool:
        raise RuntimeEvidenceInvalid(f"Runtime evidence has invalid {role} boolean flags")
    raw_evidence = value.get("node_type_evidence", [])
    if not isinstance(raw_evidence, list) or len(raw_evidence) > 256:
        raise RuntimeEvidenceInvalid(f"Runtime evidence has an invalid {role} node-type list")

    normalized_nodes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_evidence:
        if not isinstance(item, dict) or set(item) != {
            "node_type", "status", "method", "independently_validated"
        }:
            raise RuntimeEvidenceInvalid(f"Runtime evidence contains an unsupported {role} node entry")
        node_type = _required_string(item.get("node_type"), _NODE_TYPE_PATTERN, f"{role} node type")
        status = item.get("status")
        if status not in _ALLOWED_NODE_EVIDENCE_STATUSES:
            raise RuntimeEvidenceInvalid(f"Runtime evidence has an unsupported {role} node status")
        if item.get("method") != "combined_graph_startup" or item.get("independently_validated") is not False:
            raise RuntimeEvidenceInvalid("Combined-graph observations cannot be recorded as independent node validation")
        if node_type in seen:
            continue
        seen.add(node_type)
        normalized_nodes.append({
            "node_type": node_type,
            "status": status,
            "method": "combined_graph_startup",
            "independently_validated": False,
        })

    if graph_observed and startup_status != "startup_window_passed":
        raise RuntimeEvidenceInvalid(f"Runtime evidence has inconsistent {role} startup flags")
    if any(item["status"] == "observed_in_combined_graph_startup" for item in normalized_nodes) and not graph_observed:
        raise RuntimeEvidenceInvalid(f"Runtime evidence marks {role} node types observed without a passed graph")

    return {
        "startup_status": startup_status,
        "graph_startup_observed": graph_observed,
        "node_types_truncated": truncated,
        "node_type_evidence": normalized_nodes,
    }


def _normalize_result(result: object) -> dict[str, Any]:
    if not isinstance(result, dict):
        raise RuntimeEvidenceInvalid("Runtime validation result must be an object")
    status = result.get("status")
    if status not in _ALLOWED_RESULT_STATUSES:
        raise RuntimeEvidenceInvalid("Runtime validation result status is not recordable")
    fingerprint = _normalize_fingerprint(result.get("core_build_fingerprint"))
    probe = result.get("capability_probe")
    endpoints = probe.get("endpoints") if isinstance(probe, dict) else None
    if endpoints is None:
        endpoints = {}
    if not isinstance(endpoints, dict):
        raise RuntimeEvidenceInvalid("Runtime validation endpoint evidence is malformed")
    return {
        "status": status,
        "core_build_fingerprint": fingerprint,
        "endpoints": {
            role: _normalize_endpoint(endpoints.get(role), role)
            for role in ("client", "server")
        },
    }


def _canonical_json(value: Any) -> str:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        if len(encoded.encode("utf-8")) > MAX_RUNTIME_EVIDENCE_BYTES:
            raise RuntimeEvidenceInvalid("Runtime evidence exceeds the storage size limit")
        return encoded
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError):
        raise RuntimeEvidenceInvalid("Runtime evidence contains unsupported JSON values") from None


def record_runtime_evidence(
    database_path: str | os.PathLike[str],
    result: object,
    *,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Persist only bounded, sanitized metadata from one fingerprinted runtime result."""
    normalized = _normalize_result(result)
    now = _now_epoch(now_epoch)
    evidence_id = uuid.uuid4().hex
    item = {
        "evidence_id": evidence_id,
        "created_at": now,
        **normalized,
    }
    encoded = _canonical_json(item)
    binary_sha256 = normalized["core_build_fingerprint"]["binary_sha256"]
    with _connection(database_path) as connection, _transaction(connection):
        connection.execute(
            "DELETE FROM runtime_evidence WHERE created_at < ?",
            (now - RUNTIME_EVIDENCE_RETENTION_SECONDS,),
        )
        connection.execute(
            """
            INSERT INTO runtime_evidence(evidence_id, created_at, binary_sha256, evidence_json)
            VALUES (?, ?, ?, ?)
            """,
            (evidence_id, now, binary_sha256, encoded),
        )
        connection.execute(
            """
            DELETE FROM runtime_evidence
            WHERE evidence_id IN (
                SELECT evidence_id FROM runtime_evidence
                ORDER BY created_at DESC, evidence_id DESC
                LIMIT -1 OFFSET ?
            )
            """,
            (MAX_RUNTIME_EVIDENCE_RECORDS,),
        )
    return item


def list_runtime_evidence(
    database_path: str | os.PathLike[str],
    *,
    limit: int = 20,
    binary_sha256: str | None = None,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Return sanitized newest-first records, optionally isolated to one exact Core build."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIST_LIMIT:
        raise RuntimeEvidenceInvalid(f"Runtime evidence limit must be between 1 and {MAX_LIST_LIMIT}")
    now = _now_epoch(now_epoch)
    if binary_sha256 is not None:
        binary_sha256 = _required_string(binary_sha256, _SHA256_PATTERN, "Core SHA-256 filter")

    with _connection(database_path) as connection, _transaction(connection):
        connection.execute(
            "DELETE FROM runtime_evidence WHERE created_at < ?",
            (now - RUNTIME_EVIDENCE_RETENTION_SECONDS,),
        )
        if binary_sha256 is None:
            total = connection.execute("SELECT COUNT(*) AS total FROM runtime_evidence").fetchone()
            rows = connection.execute(
                """
                SELECT evidence_json FROM runtime_evidence
                ORDER BY created_at DESC, evidence_id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        else:
            total = connection.execute(
                "SELECT COUNT(*) AS total FROM runtime_evidence WHERE binary_sha256 = ?",
                (binary_sha256,),
            ).fetchone()
            rows = connection.execute(
                """
                SELECT evidence_json FROM runtime_evidence
                WHERE binary_sha256 = ?
                ORDER BY created_at DESC, evidence_id DESC
                LIMIT ?
                """,
                (binary_sha256, limit),
            ).fetchall()

    return {
        "items": [json.loads(str(row["evidence_json"])) for row in rows],
        "total": int(total["total"]),
        "limit": limit,
        "retention_days": RUNTIME_EVIDENCE_RETENTION_SECONDS // (24 * 60 * 60),
        "record_limit": MAX_RUNTIME_EVIDENCE_RECORDS,
        "binary_sha256_filter": binary_sha256,
    }
