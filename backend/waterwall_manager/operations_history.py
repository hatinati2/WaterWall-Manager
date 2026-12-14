"""Private, bounded operational history and read-only alert state.

Only numeric host/Core counters and allowlisted systemd state are persisted.
This store never records configurations, credentials, addresses, process IDs,
command lines, paths, or raw diagnostic output.
"""
from __future__ import annotations

import math
import os
import sqlite3
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

MAX_OPERATION_SAMPLES = 8192
MAX_OPERATION_EVENTS = 2000
MAX_HISTORY_RESPONSE = 120
HISTORY_RETENTION_SECONDS = 7 * 24 * 60 * 60
EVENT_RETENTION_SECONDS = 90 * 24 * 60 * 60
HIGH_MEMORY_PERCENT = 90.0
MAX_COUNTER = 2**63 - 1

_ALLOWED_ACTIVE_STATES = frozenset({
    "active", "activating", "deactivating", "failed", "inactive",
    "reloading", "unknown",
})
_ALLOWED_SEVERITIES = frozenset({"info", "warning", "critical"})
_EVENT_TEXT = {
    "core_state_changed": "The Manager-owned Core service state changed.",
    "core_restart_observed": "A Core service restart was observed between monitoring samples.",
    "core_restart_counter_reset": "The Core restart counter decreased; no restart was inferred.",
    "core_cpu_counter_reset": "The Core CPU counter decreased; no CPU rate was inferred.",
    "host_uptime_reset": "Host-visible uptime decreased between monitoring samples.",
    "alert_raised": "A read-only monitoring alert became active.",
    "alert_cleared": "A read-only monitoring alert was cleared.",
}
_ALERT_TEXT = {
    "core_service_failed": "The Manager-owned Core service is in the failed state.",
    "core_service_not_active": "The Manager-owned Core service is not active.",
    "host_memory_high": "Host memory usage is at or above the 90% warning threshold.",
    "core_memory_high": "Manager-owned Core cgroup memory usage is at or above the 90% warning threshold.",
}
_SCHEMA = """
CREATE TABLE IF NOT EXISTS operations_samples (
    sample_id INTEGER PRIMARY KEY AUTOINCREMENT,
    sampled_at INTEGER NOT NULL,
    host_uptime_seconds REAL,
    host_memory_used_percent REAL,
    core_active_state TEXT,
    core_restart_count INTEGER,
    core_cpu_usage_usec INTEGER,
    core_cpu_quota_cores REAL,
    core_memory_usage_percent REAL,
    core_memory_current_bytes INTEGER
);
CREATE INDEX IF NOT EXISTS operations_samples_time
    ON operations_samples(sampled_at DESC, sample_id DESC);
CREATE TABLE IF NOT EXISTS operations_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at INTEGER NOT NULL,
    event_code TEXT NOT NULL,
    severity TEXT NOT NULL,
    numeric_value REAL
);
CREATE INDEX IF NOT EXISTS operations_events_time
    ON operations_events(occurred_at DESC, event_id DESC);
CREATE TABLE IF NOT EXISTS operations_alerts (
    alert_code TEXT PRIMARY KEY,
    severity TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    active INTEGER NOT NULL CHECK(active IN (0, 1)),
    numeric_value REAL
);
"""


class OperationsHistoryError(RuntimeError):
    """Raised when private operational history is invalid or unavailable."""


class OperationsHistoryInvalid(OperationsHistoryError):
    """Raised when an operational sample or query violates its contract."""


class OperationsHistoryUnavailable(OperationsHistoryError):
    """Raised when the private operational history database cannot be used."""


def _now_epoch(value: int | None) -> int:
    result = int(time.time()) if value is None else value
    if (
        isinstance(result, bool)
        or not isinstance(result, int)
        or not 0 < result <= MAX_COUNTER
    ):
        raise OperationsHistoryInvalid("Invalid operational history clock value")
    return result


def _private_database_file(path_value: str | os.PathLike[str]) -> tuple[Path, int]:
    path = Path(path_value)
    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise OperationsHistoryUnavailable("Operational history database path must be absolute")
    try:
        if path.resolve(strict=False) != path:
            raise OperationsHistoryUnavailable("Operational history path must not traverse symlinks")
        parent_info = path.parent.stat()
    except (OSError, RuntimeError):
        raise OperationsHistoryUnavailable("Operational history directory is unavailable") from None
    if (
        not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != os.geteuid()
        or parent_info.st_mode & 0o077
    ):
        raise OperationsHistoryUnavailable("Operational history directory must be private")

    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        descriptor = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        try:
            descriptor = os.open(path, flags)
        except OSError:
            raise OperationsHistoryUnavailable("Operational history database is unavailable") from None
    except OSError:
        raise OperationsHistoryUnavailable("Operational history database is unavailable") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or not info.st_mode & stat.S_IWUSR
        ):
            raise OperationsHistoryUnavailable("Operational history database must be owner-only")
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
            raise OperationsHistoryUnavailable("Operational history database changed while opening")
        connection.executescript(_SCHEMA)
        yield connection
    except sqlite3.Error:
        raise OperationsHistoryUnavailable("Persistent operational history is unavailable") from None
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


def _number(value: object, field: str, *, minimum: float, maximum: float) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OperationsHistoryInvalid(f"Operational sample contains an invalid {field}")
    try:
        parsed = float(value)
    except (OverflowError, TypeError, ValueError):
        raise OperationsHistoryInvalid(f"Operational sample contains an invalid {field}") from None
    if not math.isfinite(parsed) or not minimum <= parsed <= maximum:
        raise OperationsHistoryInvalid(f"Operational sample contains an invalid {field}")
    return parsed


def _counter(value: object, field: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_COUNTER:
        raise OperationsHistoryInvalid(f"Operational sample contains an invalid {field}")
    return value


def _normalize_sample(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"host", "service", "core"}:
        raise OperationsHistoryInvalid("Operational sample has an unsupported structure")
    host = value.get("host")
    service = value.get("service")
    core = value.get("core")
    if (
        not isinstance(host, dict) or set(host) != {"uptime_seconds", "memory_used_percent"}
        or not isinstance(service, dict) or set(service) != {"active_state", "restart_count"}
        or not isinstance(core, dict) or set(core) != {
            "cpu_usage_usec", "cpu_quota_cores", "memory_usage_percent", "memory_current_bytes"
        }
    ):
        raise OperationsHistoryInvalid("Operational sample fields are incomplete or unexpected")

    active_state = service.get("active_state")
    if active_state is not None and (
        not isinstance(active_state, str) or active_state not in _ALLOWED_ACTIVE_STATES
    ):
        raise OperationsHistoryInvalid("Operational sample contains an invalid Core service state")

    return {
        "host_uptime_seconds": _number(host.get("uptime_seconds"), "host uptime", minimum=0, maximum=10**12),
        "host_memory_used_percent": _number(host.get("memory_used_percent"), "host memory percentage", minimum=0, maximum=100),
        "core_active_state": active_state,
        "core_restart_count": _counter(service.get("restart_count"), "Core restart counter"),
        "core_cpu_usage_usec": _counter(core.get("cpu_usage_usec"), "Core CPU counter"),
        "core_cpu_quota_cores": _number(core.get("cpu_quota_cores"), "Core CPU quota", minimum=0.000001, maximum=4096),
        "core_memory_usage_percent": _number(core.get("memory_usage_percent"), "Core memory percentage", minimum=0, maximum=100),
        "core_memory_current_bytes": _counter(core.get("memory_current_bytes"), "Core memory counter"),
    }


def _append_event(
    connection: sqlite3.Connection,
    *,
    now: int,
    code: str,
    severity: str,
    numeric_value: float | None = None,
) -> None:
    if code not in _EVENT_TEXT or severity not in {"info", "warning", "critical"}:
        raise OperationsHistoryInvalid("Unsupported operational event")
    connection.execute(
        "INSERT INTO operations_events(occurred_at, event_code, severity, numeric_value) VALUES (?, ?, ?, ?)",
        (now, code, severity, numeric_value),
    )


def _sync_alerts(connection: sqlite3.Connection, now: int, sample: dict[str, Any]) -> None:
    current: dict[str, tuple[str, float | None]] = {}
    state = sample["core_active_state"]
    if state == "failed":
        current["core_service_failed"] = ("critical", None)
    elif state is not None and state not in {"active", "activating", "reloading", "unknown"}:
        current["core_service_not_active"] = ("warning", None)

    host_memory = sample["host_memory_used_percent"]
    if host_memory is not None and host_memory >= HIGH_MEMORY_PERCENT:
        current["host_memory_high"] = ("warning", host_memory)

    core_memory = sample["core_memory_usage_percent"]
    if core_memory is not None and core_memory >= HIGH_MEMORY_PERCENT:
        current["core_memory_high"] = ("warning", core_memory)

    rows = connection.execute(
        "SELECT alert_code, active FROM operations_alerts WHERE active = 1"
    ).fetchall()
    active_before = {str(row["alert_code"]) for row in rows}
    for code in active_before - set(current):
        connection.execute(
            "UPDATE operations_alerts SET active = 0, last_seen = ? WHERE alert_code = ?",
            (now, code),
        )
        _append_event(connection, now=now, code="alert_cleared", severity="info")

    for code, (severity, numeric_value) in current.items():
        existing = connection.execute(
            "SELECT active FROM operations_alerts WHERE alert_code = ?",
            (code,),
        ).fetchone()
        if existing is None:
            connection.execute(
                """
                INSERT INTO operations_alerts(alert_code, severity, first_seen, last_seen, active, numeric_value)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (code, severity, now, now, numeric_value),
            )
            _append_event(connection, now=now, code="alert_raised", severity=severity, numeric_value=numeric_value)
        else:
            was_active = int(existing["active"]) == 1
            connection.execute(
                """
                UPDATE operations_alerts
                SET severity = ?, last_seen = ?, active = 1, numeric_value = ?
                WHERE alert_code = ?
                """,
                (severity, now, numeric_value, code),
            )
            if not was_active:
                _append_event(connection, now=now, code="alert_raised", severity=severity, numeric_value=numeric_value)


def _stored_integer(
    value: object,
    *,
    minimum: int = 0,
    maximum: int = MAX_COUNTER,
) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise OperationsHistoryUnavailable("Persistent operational history contains invalid data")
    return value


def _stored_number(
    value: object,
    *,
    minimum: float,
    maximum: float,
) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OperationsHistoryUnavailable("Persistent operational history contains invalid data")
    try:
        parsed = float(value)
    except (OverflowError, TypeError, ValueError):
        raise OperationsHistoryUnavailable("Persistent operational history contains invalid data") from None
    if not math.isfinite(parsed) or not minimum <= parsed <= maximum:
        raise OperationsHistoryUnavailable("Persistent operational history contains invalid data")
    return parsed


def _alert_payload(row: sqlite3.Row) -> dict[str, Any]:
    code = row["alert_code"]
    severity = row["severity"]
    if not isinstance(code, str) or code not in _ALERT_TEXT:
        raise OperationsHistoryUnavailable("Persistent operational history contains invalid data")
    if not isinstance(severity, str) or severity not in _ALLOWED_SEVERITIES:
        raise OperationsHistoryUnavailable("Persistent operational history contains invalid data")
    active = _stored_integer(row["active"], minimum=0, maximum=1)
    return {
        "code": code,
        "severity": severity,
        "message": _ALERT_TEXT[code],
        "first_seen": _stored_integer(row["first_seen"], minimum=1),
        "last_seen": _stored_integer(row["last_seen"], minimum=1),
        "active": bool(active),
        "numeric_value": _stored_number(row["numeric_value"], minimum=0, maximum=MAX_COUNTER),
    }


def _event_payload(row: sqlite3.Row) -> dict[str, Any]:
    code = row["event_code"]
    severity = row["severity"]
    if not isinstance(code, str) or code not in _EVENT_TEXT:
        raise OperationsHistoryUnavailable("Persistent operational history contains invalid data")
    if not isinstance(severity, str) or severity not in _ALLOWED_SEVERITIES:
        raise OperationsHistoryUnavailable("Persistent operational history contains invalid data")
    return {
        "event_id": _stored_integer(row["event_id"], minimum=1),
        "occurred_at": _stored_integer(row["occurred_at"], minimum=1),
        "code": code,
        "severity": severity,
        "message": _EVENT_TEXT[code],
        "numeric_value": _stored_number(row["numeric_value"], minimum=0, maximum=MAX_COUNTER),
    }


def _sample_payload(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    chronological = list(reversed(rows))
    previous: sqlite3.Row | None = None
    derived: dict[int, tuple[float | None, float | None]] = {}
    for row in chronological:
        current_sampled_at = _stored_integer(row["sampled_at"], minimum=1)
        sample_id = _stored_integer(row["sample_id"], minimum=1)
        current_cpu = _stored_integer(row["core_cpu_usage_usec"]) if row["core_cpu_usage_usec"] is not None else None
        current_quota = _stored_number(
            row["core_cpu_quota_cores"],
            minimum=0.000001,
            maximum=4096,
        )
        cores_used: float | None = None
        quota_percent: float | None = None
        if previous is not None:
            elapsed = current_sampled_at - _stored_integer(previous["sampled_at"], minimum=1)
            previous_cpu = (
                _stored_integer(previous["core_cpu_usage_usec"])
                if previous["core_cpu_usage_usec"] is not None else None
            )
            if (
                elapsed > 0 and elapsed <= 300
                and current_cpu is not None and previous_cpu is not None
                and current_cpu >= previous_cpu
            ):
                cores_used = round((current_cpu - previous_cpu) / (elapsed * 1_000_000), 4)
                if current_quota is not None:
                    quota_percent = round(cores_used * 100.0 / current_quota, 1)
        derived[sample_id] = (cores_used, quota_percent)
        previous = row

    for row in rows:
        sample_id = _stored_integer(row["sample_id"], minimum=1)
        cores_used, quota_percent = derived[sample_id]
        active_state = row["core_active_state"]
        if active_state is not None and (
            not isinstance(active_state, str) or active_state not in _ALLOWED_ACTIVE_STATES
        ):
            raise OperationsHistoryUnavailable("Persistent operational history contains invalid data")
        items.append({
            "sampled_at": _stored_integer(row["sampled_at"], minimum=1),
            "host_uptime_seconds": _stored_number(row["host_uptime_seconds"], minimum=0, maximum=10**12),
            "host_memory_used_percent": _stored_number(row["host_memory_used_percent"], minimum=0, maximum=100),
            "core_active_state": active_state,
            "core_restart_count": (
                _stored_integer(row["core_restart_count"])
                if row["core_restart_count"] is not None else None
            ),
            "core_cpu_cores_used": cores_used,
            "core_cpu_quota_percent": quota_percent,
            "core_memory_usage_percent": _stored_number(row["core_memory_usage_percent"], minimum=0, maximum=100),
            "core_memory_current_bytes": (
                _stored_integer(row["core_memory_current_bytes"])
                if row["core_memory_current_bytes"] is not None else None
            ),
        })
    return items


def _report(connection: sqlite3.Connection, *, limit: int) -> dict[str, Any]:
    try:
        sample_rows = connection.execute(
            """
            SELECT * FROM operations_samples
            ORDER BY sampled_at DESC, sample_id DESC
            LIMIT ?
            """,
            (limit + 1,),
        ).fetchall()
        points = _sample_payload(list(sample_rows))
        visible_points = points[:limit]
        latest_time = visible_points[0]["sampled_at"] if visible_points else None
        previous_time = visible_points[1]["sampled_at"] if len(visible_points) > 1 else None
        events = connection.execute(
            """
            SELECT event_id, occurred_at, event_code, severity, numeric_value
            FROM operations_events
            ORDER BY occurred_at DESC, event_id DESC
            LIMIT 100
            """
        ).fetchall()
        alerts = connection.execute(
            """
            SELECT alert_code, severity, first_seen, last_seen, active, numeric_value
            FROM operations_alerts
            WHERE active = 1
            ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, alert_code
            """
        ).fetchall()
        total = connection.execute("SELECT COUNT(*) AS total FROM operations_samples").fetchone()
        return {
            "status": "available" if visible_points else "empty",
            "sample_count": _stored_integer(total["total"]),
            "sample_limit": limit,
            "retention_days": HISTORY_RETENTION_SECONDS // 86400,
            "items": visible_points,
            "events": [_event_payload(row) for row in events],
            "alerts": [_alert_payload(row) for row in alerts],
            "latest_sample_at": latest_time,
            "previous_sample_at": previous_time,
            "cpu_metric_note": (
                "CPU cores used is derived from consecutive Manager-owned Core cgroup CPU counters. "
                "One fully used CPU core is 1.0; it is not host CPU percentage. Quota percentage is shown only when a valid cgroup quota exists."
            ),
            "sampling_note": "History records only while the authenticated Monitoring & Logs page requests a sample. Gaps over five minutes are not interpolated.",
        }
    except OperationsHistoryUnavailable:
        raise
    except (KeyError, OverflowError, TypeError, ValueError):
        raise OperationsHistoryUnavailable("Persistent operational history contains invalid data") from None


def record_operations_sample(
    database_path: str | os.PathLike[str],
    sample: object,
    *,
    now_epoch: int | None = None,
    limit: int = 60,
) -> dict[str, Any]:
    """Record one sanitized Manager-visible operations sample and update local alert state."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_HISTORY_RESPONSE:
        raise OperationsHistoryInvalid(f"Operational history limit must be between 1 and {MAX_HISTORY_RESPONSE}")
    normalized = _normalize_sample(sample)
    now = _now_epoch(now_epoch)
    with _connection(database_path) as connection, _transaction(connection):
        # Validate existing persistent state before deriving or mutating from it.
        _report(connection, limit=limit)
        previous = connection.execute(
            "SELECT * FROM operations_samples ORDER BY sampled_at DESC, sample_id DESC LIMIT 1"
        ).fetchone()
        if previous is not None:
            if (
                normalized["core_active_state"] is not None
                and previous["core_active_state"] is not None
                and normalized["core_active_state"] != previous["core_active_state"]
            ):
                state = normalized["core_active_state"]
                severity = "critical" if state == "failed" else "warning" if state == "inactive" else "info"
                _append_event(connection, now=now, code="core_state_changed", severity=severity)
            old_restarts = previous["core_restart_count"]
            new_restarts = normalized["core_restart_count"]
            if old_restarts is not None and new_restarts is not None:
                if new_restarts > int(old_restarts):
                    _append_event(
                        connection, now=now, code="core_restart_observed",
                        severity="warning", numeric_value=float(new_restarts - int(old_restarts)),
                    )
                elif new_restarts < int(old_restarts):
                    _append_event(connection, now=now, code="core_restart_counter_reset", severity="info")
            old_cpu = previous["core_cpu_usage_usec"]
            new_cpu = normalized["core_cpu_usage_usec"]
            if old_cpu is not None and new_cpu is not None and new_cpu < int(old_cpu):
                _append_event(connection, now=now, code="core_cpu_counter_reset", severity="info")
            old_uptime = previous["host_uptime_seconds"]
            new_uptime = normalized["host_uptime_seconds"]
            if old_uptime is not None and new_uptime is not None and new_uptime < float(old_uptime):
                _append_event(connection, now=now, code="host_uptime_reset", severity="info")

        connection.execute(
            """
            INSERT INTO operations_samples(
                sampled_at, host_uptime_seconds, host_memory_used_percent,
                core_active_state, core_restart_count, core_cpu_usage_usec,
                core_cpu_quota_cores, core_memory_usage_percent, core_memory_current_bytes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                normalized["host_uptime_seconds"],
                normalized["host_memory_used_percent"],
                normalized["core_active_state"],
                normalized["core_restart_count"],
                normalized["core_cpu_usage_usec"],
                normalized["core_cpu_quota_cores"],
                normalized["core_memory_usage_percent"],
                normalized["core_memory_current_bytes"],
            ),
        )
        _sync_alerts(connection, now, normalized)
        connection.execute(
            "DELETE FROM operations_samples WHERE sampled_at < ?",
            (now - HISTORY_RETENTION_SECONDS,),
        )
        connection.execute(
            """
            DELETE FROM operations_samples
            WHERE sample_id IN (
                SELECT sample_id FROM operations_samples
                ORDER BY sampled_at DESC, sample_id DESC
                LIMIT -1 OFFSET ?
            )
            """,
            (MAX_OPERATION_SAMPLES,),
        )
        connection.execute(
            "DELETE FROM operations_events WHERE occurred_at < ?",
            (now - EVENT_RETENTION_SECONDS,),
        )
        connection.execute(
            """
            DELETE FROM operations_events
            WHERE event_id IN (
                SELECT event_id FROM operations_events
                ORDER BY occurred_at DESC, event_id DESC
                LIMIT -1 OFFSET ?
            )
            """,
            (MAX_OPERATION_EVENTS,),
        )
        return _report(connection, limit=limit)


def list_operations_history(
    database_path: str | os.PathLike[str],
    *,
    limit: int = 60,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Return bounded newest-first operation history and currently active alerts."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_HISTORY_RESPONSE:
        raise OperationsHistoryInvalid(f"Operational history limit must be between 1 and {MAX_HISTORY_RESPONSE}")
    now = _now_epoch(now_epoch)
    with _connection(database_path) as connection, _transaction(connection):
        connection.execute("DELETE FROM operations_samples WHERE sampled_at < ?", (now - HISTORY_RETENTION_SECONDS,))
        connection.execute("DELETE FROM operations_events WHERE occurred_at < ?", (now - EVENT_RETENTION_SECONDS,))
        return _report(connection, limit=limit)
