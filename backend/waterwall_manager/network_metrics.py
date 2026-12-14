"""Bounded host network counter snapshots and private rate history.

Only RX/TX byte counters from /proc/net/dev are read. No addresses, sockets,
PIDs, process identities, interface configuration, or service ownership are
collected. Rates describe only the network namespace visible to the Manager, not Core attribution.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

PROC_NET_DEV = Path("/proc/net/dev")
MAX_PROC_NET_DEV_BYTES = 64 * 1024
MAX_NETWORK_INTERFACES = 32
MAX_NETWORK_HISTORY_SAMPLES = 4096
MAX_NETWORK_HISTORY_RESPONSE = 120
DEFAULT_NETWORK_HISTORY_RESPONSE = 60
NETWORK_HISTORY_RETENTION_SECONDS = 24 * 60 * 60
NETWORK_RATE_MAX_INTERVAL_SECONDS = 300
MAX_COUNTER_VALUE = 2**64 - 1
MAX_SQLITE_INTEGER = 2**63 - 1
MAX_NETWORK_SNAPSHOT_BYTES = 16 * 1024

_INTERFACE_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS network_samples (
    sample_id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at_ns INTEGER NOT NULL,
    counters_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS network_samples_time
    ON network_samples(observed_at_ns DESC, sample_id DESC);
"""


class NetworkMetricsError(RuntimeError):
    """Raised when bounded network metrics history is invalid or unavailable."""


class NetworkMetricsInvalid(NetworkMetricsError):
    """Raised when a counter snapshot or history query is invalid."""


class NetworkMetricsUnavailable(NetworkMetricsError):
    """Raised when private network metrics history cannot be accessed."""


def _now_ns(value: int | None) -> int:
    result = time.time_ns() if value is None else value
    if (
        isinstance(result, bool)
        or not isinstance(result, int)
        or not 0 < result <= MAX_SQLITE_INTEGER
    ):
        raise NetworkMetricsInvalid("Invalid network metrics sample clock")
    return result


def _normalize_counters(counters: object) -> dict[str, dict[str, int]]:
    if not isinstance(counters, dict) or len(counters) > MAX_NETWORK_INTERFACES:
        raise NetworkMetricsInvalid("Invalid network interface counter set")

    normalized: dict[str, dict[str, int]] = {}
    for name, values in counters.items():
        if not isinstance(name, str) or _INTERFACE_NAME.fullmatch(name) is None:
            raise NetworkMetricsInvalid("Invalid network interface label")
        if not isinstance(values, dict) or set(values) != {"rx_bytes", "tx_bytes"}:
            raise NetworkMetricsInvalid("Invalid network interface counters")
        pair: dict[str, int] = {}
        for field in ("rx_bytes", "tx_bytes"):
            value = values.get(field)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= MAX_COUNTER_VALUE
            ):
                raise NetworkMetricsInvalid("Invalid network byte counter")
            pair[field] = value
        normalized[name] = pair
    return normalized


def parse_proc_net_dev(content: str) -> dict[str, Any]:
    """Parse only bounded interface names and RX/TX byte counters."""
    if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_PROC_NET_DEV_BYTES:
        raise NetworkMetricsInvalid("Network interface counter table is too large")

    lines = content.splitlines()
    if (
        len(lines) < 2
        or not lines[0].strip().startswith("Inter-")
        or not lines[1].strip().startswith("face")
    ):
        raise NetworkMetricsInvalid("Network interface counter table header is invalid")

    counters: dict[str, dict[str, int]] = {}
    malformed_rows = 0
    truncated = False

    for line in lines[2:]:
        if not line.strip():
            continue
        name_part, separator, raw_counters = line.rpartition(":")
        name = name_part.strip()
        if not separator or _INTERFACE_NAME.fullmatch(name) is None:
            malformed_rows += 1
            continue

        fields = raw_counters.split()
        if len(fields) < 16:
            malformed_rows += 1
            continue
        if not fields[0].isdigit() or not fields[8].isdigit():
            malformed_rows += 1
            continue
        try:
            rx_bytes = int(fields[0], 10)
            tx_bytes = int(fields[8], 10)
        except ValueError:
            malformed_rows += 1
            continue
        if not (0 <= rx_bytes <= MAX_COUNTER_VALUE and 0 <= tx_bytes <= MAX_COUNTER_VALUE):
            malformed_rows += 1
            continue
        if name in counters:
            malformed_rows += 1
            continue
        if len(counters) >= MAX_NETWORK_INTERFACES:
            truncated = True
            break
        counters[name] = {"rx_bytes": rx_bytes, "tx_bytes": tx_bytes}

    status = "partial" if malformed_rows or truncated else "complete"
    warnings: list[str] = []
    if malformed_rows:
        warnings.append("One or more interface rows were invalid and were omitted.")
    if truncated:
        warnings.append(f"Only the first {MAX_NETWORK_INTERFACES} interfaces were sampled.")
    return {
        "status": status,
        "available": True,
        "counters": counters,
        "interface_count": len(counters),
        "truncated": truncated,
        "warnings": warnings,
    }


def read_proc_net_dev(path: Path = PROC_NET_DEV) -> dict[str, Any]:
    """Read the fixed procfs network counter file with a strict size bound."""
    try:
        with path.open("rb") as stream:
            payload = stream.read(MAX_PROC_NET_DEV_BYTES + 1)
        if len(payload) > MAX_PROC_NET_DEV_BYTES:
            return {
                "status": "unavailable",
                "available": False,
                "counters": {},
                "interface_count": 0,
                "truncated": False,
                "warnings": ["The network interface counter table exceeded its read bound."],
            }
        content = payload.decode("ascii", errors="strict")
    except (OSError, UnicodeError, ValueError):
        return {
            "status": "unavailable",
            "available": False,
            "counters": {},
            "interface_count": 0,
            "truncated": False,
            "warnings": ["The local network interface counter table is unavailable."],
        }
    try:
        return parse_proc_net_dev(content)
    except NetworkMetricsInvalid:
        return {
            "status": "unavailable",
            "available": False,
            "counters": {},
            "interface_count": 0,
            "truncated": False,
            "warnings": ["The local network interface counter table could not be parsed."],
        }


def _private_database_file(path_value: str | os.PathLike[str]) -> tuple[Path, int]:
    path = Path(path_value)
    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise NetworkMetricsUnavailable("Network metrics database path must be absolute")
    try:
        if path.resolve(strict=False) != path:
            raise NetworkMetricsUnavailable("Network metrics database path must not traverse symlinks")
        parent_info = path.parent.stat()
    except (OSError, RuntimeError):
        raise NetworkMetricsUnavailable("Network metrics database directory is unavailable") from None
    if (
        not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != os.geteuid()
        or parent_info.st_mode & 0o077
    ):
        raise NetworkMetricsUnavailable("Network metrics database directory must be private")

    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        descriptor = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        try:
            descriptor = os.open(path, flags)
        except OSError:
            raise NetworkMetricsUnavailable("Network metrics database file is unavailable") from None
    except OSError:
        raise NetworkMetricsUnavailable("Network metrics database file is unavailable") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or not info.st_mode & stat.S_IWUSR
        ):
            raise NetworkMetricsUnavailable("Network metrics database file must be owner-only")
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
            raise NetworkMetricsUnavailable("Network metrics database changed while opening")
        connection.executescript(_SCHEMA)
        yield connection
    except sqlite3.Error:
        raise NetworkMetricsUnavailable("Persistent network metrics history is unavailable") from None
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


def _decode_snapshot(payload: object) -> dict[str, dict[str, int]]:
    if (
        not isinstance(payload, str)
        or not payload.isascii()
        or len(payload) > MAX_NETWORK_SNAPSHOT_BYTES
    ):
        raise NetworkMetricsUnavailable("Stored network metrics history is invalid")
    try:
        value = json.loads(payload)
    except (TypeError, ValueError, RecursionError):
        raise NetworkMetricsUnavailable("Stored network metrics history is invalid") from None
    try:
        return _normalize_counters(value)
    except NetworkMetricsInvalid:
        raise NetworkMetricsUnavailable("Stored network metrics history is invalid") from None


def _stored_timestamp_ns(value: object) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 < value <= MAX_SQLITE_INTEGER
    ):
        raise NetworkMetricsUnavailable("Stored network metrics history is invalid")
    return value


def _interface_rates(
    current: dict[str, dict[str, int]],
    previous: dict[str, dict[str, int]] | None,
    interval_seconds: float | None,
) -> list[dict[str, Any]]:
    reports: list[dict[str, Any]] = []
    for name, counters in current.items():
        rx_rate: float | None = None
        tx_rate: float | None = None
        rate_status = "warming_up"

        if previous is not None and interval_seconds is not None:
            if interval_seconds <= 0:
                rate_status = "clock_changed"
            elif interval_seconds > NETWORK_RATE_MAX_INTERVAL_SECONDS:
                rate_status = "stale"
            elif name not in previous:
                rate_status = "new_interface"
            else:
                old = previous[name]
                if (
                    counters["rx_bytes"] < old["rx_bytes"]
                    or counters["tx_bytes"] < old["tx_bytes"]
                ):
                    rate_status = "counter_reset"
                else:
                    rx_rate = round((counters["rx_bytes"] - old["rx_bytes"]) / interval_seconds, 2)
                    tx_rate = round((counters["tx_bytes"] - old["tx_bytes"]) / interval_seconds, 2)
                    rate_status = "ready"

        reports.append({
            "name": name,
            "rx_bytes": counters["rx_bytes"],
            "tx_bytes": counters["tx_bytes"],
            "rx_bytes_per_second": rx_rate,
            "tx_bytes_per_second": tx_rate,
            "rate_status": rate_status,
        })
    return reports


def collect_network_metrics(
    database_path: str | os.PathLike[str],
    *,
    proc_net_dev_path: Path = PROC_NET_DEV,
    now_epoch_ns: int | None = None,
    history_limit: int = DEFAULT_NETWORK_HISTORY_RESPONSE,
) -> dict[str, Any]:
    """Read and persist one bounded sample, returning rates and recent history."""
    if (
        isinstance(history_limit, bool)
        or not isinstance(history_limit, int)
        or not 1 <= history_limit <= MAX_NETWORK_HISTORY_RESPONSE
    ):
        raise NetworkMetricsInvalid("Network metrics history limit is invalid")

    now = _now_ns(now_epoch_ns)
    observed = read_proc_net_dev(proc_net_dev_path)
    if not observed["available"]:
        return {
            "status": "unavailable",
            "available": False,
            "host_configuration_changed": False,
            "history_persisted": False,
            "sampled_at": now / 1_000_000_000,
            "interfaces": [],
            "history": [],
            "history_count": 0,
            "history_limit": history_limit,
            "retention_seconds": NETWORK_HISTORY_RETENTION_SECONDS,
            "warnings": observed["warnings"],
        }

    current = _normalize_counters(observed["counters"])
    current_json = json.dumps(current, sort_keys=True, separators=(",", ":"))
    retention_cutoff_ns = now - NETWORK_HISTORY_RETENTION_SECONDS * 1_000_000_000

    with _connection(database_path) as connection, _transaction(connection):
        previous_row = connection.execute(
            """
            SELECT observed_at_ns, counters_json
            FROM network_samples
            ORDER BY sample_id DESC
            LIMIT 1
            """
        ).fetchone()
        previous: dict[str, dict[str, int]] | None = None
        interval_seconds: float | None = None
        previous_at_ns: int | None = None
        if previous_row is not None:
            previous_at_ns = _stored_timestamp_ns(previous_row["observed_at_ns"])
            interval_seconds = (now - previous_at_ns) / 1_000_000_000
            previous = _decode_snapshot(previous_row["counters_json"])

        connection.execute(
            "INSERT INTO network_samples(observed_at_ns, counters_json) VALUES (?, ?)",
            (now, current_json),
        )
        connection.execute(
            "DELETE FROM network_samples WHERE observed_at_ns < ?",
            (retention_cutoff_ns,),
        )
        connection.execute(
            """
            DELETE FROM network_samples
            WHERE sample_id NOT IN (
                SELECT sample_id FROM network_samples
                ORDER BY sample_id DESC
                LIMIT ?
            )
            """,
            (MAX_NETWORK_HISTORY_SAMPLES,),
        )

        rows = connection.execute(
            """
            SELECT observed_at_ns, counters_json
            FROM network_samples
            ORDER BY sample_id DESC
            LIMIT ?
            """,
            (history_limit,),
        ).fetchall()
        history_items: list[dict[str, Any]] = []
        for row in reversed(rows):
            counters = _decode_snapshot(row["counters_json"])
            history_items.append({
                "sampled_at": _stored_timestamp_ns(row["observed_at_ns"]) / 1_000_000_000,
                "interfaces": [
                    {"name": name, **values}
                    for name, values in sorted(counters.items())
                ],
            })
        total_row = connection.execute("SELECT COUNT(*) AS sample_count FROM network_samples").fetchone()
        history_count = int(total_row["sample_count"])

    warnings = list(observed["warnings"])
    warnings.extend([
        "Interface counters and rates describe the network namespace visible to the Manager process, not WaterWall Core alone.",
        "Traffic from other local processes sharing an interface is included; process and service attribution is not attempted.",
        "Rates use the previous persisted sample. When no prior sample is available, a counter resets or a sampling gap exceeds five minutes, rates remain unavailable until valid consecutive samples exist.",
        "Only RX/TX byte counters are stored; interface addresses, packet contents, socket peers, PIDs and process identities are not collected.",
    ])

    return {
        "status": observed["status"],
        "available": True,
        "host_configuration_changed": False,
        "history_persisted": True,
        "sampled_at": now / 1_000_000_000,
        "previous_sampled_at": (
            previous_at_ns / 1_000_000_000 if previous_at_ns is not None else None
        ),
        "sample_interval_seconds": (
            round(interval_seconds, 3) if interval_seconds is not None and interval_seconds > 0 else None
        ),
        "interfaces": _interface_rates(current, previous, interval_seconds),
        "history": history_items,
        "history_count": history_count,
        "history_limit": history_limit,
        "history_max_samples": MAX_NETWORK_HISTORY_SAMPLES,
        "retention_seconds": NETWORK_HISTORY_RETENTION_SECONDS,
        "truncated": observed["truncated"],
        "warnings": warnings,
    }
