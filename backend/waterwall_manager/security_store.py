"""Persistent, privacy-preserving login throttling and administrator audit events."""

from __future__ import annotations

import os
import re
import sqlite3
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

LOGIN_WINDOW_SECONDS = 300
MAX_LOGIN_FAILURES = 5
AUDIT_RETENTION_SECONDS = 90 * 24 * 60 * 60
MAX_AUDIT_EVENTS = 5000

_CLIENT_REF_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_EVENT_TYPES = frozenset(
    {
        "login.failed",
        "login.succeeded",
        "login.rate_limited",
        "agent.invitation_issued",
        "agent.approved",
        "agent.revoked",
    }
)
_ALLOWED_OUTCOMES = frozenset({"success", "failure", "blocked"})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS login_failures (
    client_ref TEXT NOT NULL,
    failed_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS login_failures_client_time
    ON login_failures(client_ref, failed_at);
CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    actor TEXT,
    client_ref TEXT
);
CREATE INDEX IF NOT EXISTS audit_events_time
    ON audit_events(occurred_at DESC);
"""


class SecurityStoreError(RuntimeError):
    """Raised when private persistent security state cannot be accessed."""


def _now_epoch(value: int | None) -> int:
    result = int(time.time()) if value is None else value
    if isinstance(result, bool) or not isinstance(result, int) or result < 0:
        raise SecurityStoreError("Invalid security-store clock value")
    return result


def _validate_client_ref(value: str) -> str:
    if not isinstance(value, str) or not _CLIENT_REF_PATTERN.fullmatch(value):
        raise SecurityStoreError("Invalid client reference")
    return value


def _open_database_file(path_value: str | os.PathLike[str]) -> tuple[Path, int]:
    path = Path(path_value)
    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise SecurityStoreError("Security database path must be absolute")
    try:
        if path.resolve(strict=False) != path:
            raise SecurityStoreError("Security database path must not traverse symlinks")
        parent_info = path.parent.stat()
    except (OSError, RuntimeError):
        raise SecurityStoreError("Security database directory is unavailable") from None
    if (
        not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != os.geteuid()
        or parent_info.st_mode & 0o077
    ):
        raise SecurityStoreError("Security database directory must be private")

    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        descriptor = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        try:
            descriptor = os.open(path, flags)
        except OSError:
            raise SecurityStoreError("Security database file is unavailable") from None
    except OSError:
        raise SecurityStoreError("Security database file is unavailable") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or not info.st_mode & stat.S_IWUSR
        ):
            raise SecurityStoreError("Security database file must be owner-only")
        if created:
            os.fchmod(descriptor, 0o600)
        return path, descriptor
    except Exception:
        os.close(descriptor)
        raise


@contextmanager
def _connection(path_value: str | os.PathLike[str]) -> Iterator[sqlite3.Connection]:
    path, descriptor = _open_database_file(path_value)
    connection: sqlite3.Connection | None = None
    try:
        connection = sqlite3.connect(path, timeout=5.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA trusted_schema = OFF")
        connection.execute("PRAGMA secure_delete = ON")
        info = os.stat(path, follow_symlinks=False)
        descriptor_info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or (info.st_dev, info.st_ino) != (descriptor_info.st_dev, descriptor_info.st_ino)
        ):
            raise SecurityStoreError("Security database changed while opening")
        connection.executescript(_SCHEMA)
        yield connection
    except sqlite3.Error:
        raise SecurityStoreError("Persistent security storage is unavailable") from None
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


def _append_event(
    connection: sqlite3.Connection,
    *,
    event_type: str,
    outcome: str,
    actor: str | None,
    client_ref: str,
    now: int,
    deduplicate_seconds: int = 0,
) -> None:
    if event_type not in _ALLOWED_EVENT_TYPES or outcome not in _ALLOWED_OUTCOMES:
        raise SecurityStoreError("Unsupported audit event")
    if actor not in {None, "admin"}:
        raise SecurityStoreError("Unsupported audit actor")
    if deduplicate_seconds > 0:
        recent = connection.execute(
            """
            SELECT 1 FROM audit_events
            WHERE event_type = ? AND client_ref = ? AND occurred_at > ?
            LIMIT 1
            """,
            (event_type, client_ref, now - deduplicate_seconds),
        ).fetchone()
        if recent is not None:
            return

    connection.execute(
        """
        INSERT INTO audit_events(occurred_at, event_type, outcome, actor, client_ref)
        VALUES (?, ?, ?, ?, ?)
        """,
        (now, event_type, outcome, actor, client_ref),
    )
    connection.execute(
        "DELETE FROM audit_events WHERE occurred_at < ?",
        (now - AUDIT_RETENTION_SECONDS,),
    )
    connection.execute(
        """
        DELETE FROM audit_events
        WHERE event_id <= (
            SELECT COALESCE(MAX(event_id), 0) - ? FROM audit_events
        )
        """,
        (MAX_AUDIT_EVENTS,),
    )


def login_allowed(
    database_path: str | os.PathLike[str],
    client_ref: str,
    *,
    now_epoch: int | None = None,
) -> bool:
    """Return whether fewer than five failed attempts occurred in the last five minutes."""
    now = _now_epoch(now_epoch)
    client_ref = _validate_client_ref(client_ref)
    with _connection(database_path) as connection, _transaction(connection):
        connection.execute(
            "DELETE FROM login_failures WHERE failed_at <= ?",
            (now - LOGIN_WINDOW_SECONDS,),
        )
        row = connection.execute(
            "SELECT COUNT(*) AS failures FROM login_failures WHERE client_ref = ?",
            (client_ref,),
        ).fetchone()
        return int(row["failures"]) < MAX_LOGIN_FAILURES


def record_login_failure(
    database_path: str | os.PathLike[str],
    client_ref: str,
    *,
    now_epoch: int | None = None,
) -> int:
    """Persist one failed attempt and its audit event; return the current window count."""
    now = _now_epoch(now_epoch)
    client_ref = _validate_client_ref(client_ref)
    with _connection(database_path) as connection, _transaction(connection):
        connection.execute(
            "DELETE FROM login_failures WHERE failed_at <= ?",
            (now - LOGIN_WINDOW_SECONDS,),
        )
        connection.execute(
            "INSERT INTO login_failures(client_ref, failed_at) VALUES (?, ?)",
            (client_ref, now),
        )
        row = connection.execute(
            "SELECT COUNT(*) AS failures FROM login_failures WHERE client_ref = ?",
            (client_ref,),
        ).fetchone()
        _append_event(
            connection,
            event_type="login.failed",
            outcome="failure",
            actor=None,
            client_ref=client_ref,
            now=now,
        )
        return int(row["failures"])


def record_login_success(
    database_path: str | os.PathLike[str],
    client_ref: str,
    *,
    now_epoch: int | None = None,
) -> None:
    """Clear the client's failed-attempt window and record a successful admin login."""
    now = _now_epoch(now_epoch)
    client_ref = _validate_client_ref(client_ref)
    with _connection(database_path) as connection, _transaction(connection):
        connection.execute("DELETE FROM login_failures WHERE client_ref = ?", (client_ref,))
        _append_event(
            connection,
            event_type="login.succeeded",
            outcome="success",
            actor="admin",
            client_ref=client_ref,
            now=now,
        )


def record_login_rate_limited(
    database_path: str | os.PathLike[str],
    client_ref: str,
    *,
    now_epoch: int | None = None,
) -> None:
    """Record a rate-limit block at most once per minute for the same client."""
    now = _now_epoch(now_epoch)
    client_ref = _validate_client_ref(client_ref)
    with _connection(database_path) as connection, _transaction(connection):
        _append_event(
            connection,
            event_type="login.rate_limited",
            outcome="blocked",
            actor=None,
            client_ref=client_ref,
            now=now,
            deduplicate_seconds=60,
        )


def record_admin_event(
    database_path: str | os.PathLike[str],
    *,
    event_type: str,
    outcome: str,
    client_ref: str,
    now_epoch: int | None = None,
) -> None:
    """Record an allowlisted Manager administration event without caller-supplied details."""
    now = _now_epoch(now_epoch)
    client_ref = _validate_client_ref(client_ref)
    with _connection(database_path) as connection, _transaction(connection):
        _append_event(
            connection,
            event_type=event_type,
            outcome=outcome,
            actor="admin",
            client_ref=client_ref,
            now=now,
        )


def list_audit_events(
    database_path: str | os.PathLike[str],
    *,
    limit: int = 50,
) -> dict[str, Any]:
    """Return a bounded newest-first view of non-sensitive audit metadata."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise SecurityStoreError("Audit event limit must be between 1 and 100")
    with _connection(database_path) as connection:
        total_row = connection.execute("SELECT COUNT(*) AS total FROM audit_events").fetchone()
        rows = connection.execute(
            """
            SELECT event_id, occurred_at, event_type, outcome, actor, client_ref
            FROM audit_events
            ORDER BY event_id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return {
        "items": [
            {
                "event_id": int(row["event_id"]),
                "occurred_at": int(row["occurred_at"]),
                "event_type": str(row["event_type"]),
                "outcome": str(row["outcome"]),
                "actor": row["actor"],
                "client_ref": str(row["client_ref"]),
            }
            for row in rows
        ],
        "total": int(total_row["total"]),
        "retention_days": AUDIT_RETENTION_SECONDS // (24 * 60 * 60),
    }
