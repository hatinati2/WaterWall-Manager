"""Read-only cgroup-v2 metrics for a discovered systemd service.

The service ControlGroup path comes from a fresh systemd metadata query. Paths
are constrained to the cgroup mount; only a small, fixed set of cgroup-v2
accounting files is read. No process enumeration or lifecycle operation occurs.
"""
from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath
from typing import Any

CGROUP_ROOT = Path("/sys/fs/cgroup")
MAX_CGROUP_PATH_COMPONENTS = 64
MAX_CGROUP_FILE_BYTES = 16 * 1024
INTEGER_LINE = re.compile(r"^([a-zA-Z_]+)\s+(\d+)$")


def _resolve_service_cgroup(
    control_group: str | None,
    cgroup_root: Path = CGROUP_ROOT,
) -> Path | None:
    """Resolve an absolute systemd ControlGroup path strictly inside cgroup v2."""
    if (
        not isinstance(control_group, str)
        or not control_group.startswith("/")
        or len(control_group) > 4096
        or "\x00" in control_group
    ):
        return None

    parsed = PurePosixPath(control_group)
    components = [part for part in parsed.parts if part not in {"/", ""}]
    if (
        not components
        or len(components) > MAX_CGROUP_PATH_COMPONENTS
        or any(part in {".", ".."} for part in components)
    ):
        return None

    try:
        resolved_root = cgroup_root.resolve(strict=True)
        candidate = cgroup_root.joinpath(*components)
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError):
        return None

    return resolved if resolved.is_dir() else None


def _read_cgroup_file(directory: Path, filename: str) -> str | None:
    """Read one fixed cgroup pseudo-file without following a final symlink."""
    if filename not in {
        "cpu.max",
        "cpu.stat",
        "memory.max",
        "memory.current",
        "memory.peak",
        "memory.events",
        "pids.max",
        "pids.current",
    }:
        return None
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptor: int | None = None
    try:
        descriptor = os.open(directory / filename, flags)
        payload = bytearray()
        while len(payload) <= MAX_CGROUP_FILE_BYTES:
            chunk = os.read(
                descriptor,
                min(4096, MAX_CGROUP_FILE_BYTES + 1 - len(payload)),
            )
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > MAX_CGROUP_FILE_BYTES:
            return None
        return bytes(payload).decode("ascii", errors="strict")
    except (OSError, UnicodeError, ValueError):
        return None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _parse_integer_fields(content: str | None) -> dict[str, int]:
    if content is None:
        return {}
    values: dict[str, int] = {}
    for line in content.splitlines():
        match = INTEGER_LINE.fullmatch(line.strip())
        if not match:
            continue
        key, raw_value = match.groups()
        values[key] = int(raw_value)
    return values


def _parse_limit(
    content: str | None,
    *,
    allow_zero: bool = False,
) -> tuple[bool, int | None]:
    if content is None:
        return False, None
    value = content.strip()
    if value == "max":
        return True, None
    if value.isdigit():
        parsed = int(value)
        if parsed > 0 or (allow_zero and parsed == 0):
            return True, parsed
    return False, None


def _parse_cpu_limit(content: str | None) -> tuple[bool, float | None, int | None]:
    if content is None:
        return False, None, None
    fields = content.split()
    if len(fields) != 2 or not fields[1].isdigit():
        return False, None, None
    period = int(fields[1])
    if period <= 0:
        return False, None, None
    if fields[0] == "max":
        return True, None, period
    if not fields[0].isdigit():
        return False, None, None
    quota = int(fields[0])
    if quota <= 0:
        return False, None, None
    return True, quota / period, period


def collect_service_cgroup_metrics(
    control_group: str | None,
    cgroup_root: Path = CGROUP_ROOT,
) -> dict[str, Any]:
    """Collect service-level cgroup resource counters from a discovered ControlGroup."""
    result: dict[str, Any] = {
        "status": "unavailable",
        "available": False,
        "read_only": True,
        "cgroup_version": None,
        "cpu": {
            "available": False,
            "quota_cores": None,
            "period_us": None,
            "usage_usec": None,
            "user_usec": None,
            "system_usec": None,
            "nr_periods": None,
            "nr_throttled": None,
            "throttled_usec": None,
        },
        "memory": {
            "available": False,
            "limit_bytes": None,
            "current_bytes": None,
            "peak_bytes": None,
            "usage_percent": None,
            "events": {},
        },
        "processes": {
            "available": False,
            "current": None,
            "limit": None,
            "limit_unlimited": None,
        },
        "limitations": [
            "These counters describe the discovered systemd service cgroup and its descendants, not an individual process.",
            "CPU usage is cumulative since the cgroup was created; a single snapshot is not a CPU utilization percentage.",
            "CPU, memory and task limits are the local values on this cgroup only; parent slice limits are not aggregated or treated as an effective service-wide quota.",
            "The cgroup path is taken from systemd metadata and must resolve inside the cgroup v2 mount.",
            "No PID, process command line, environment, or owner attribution is collected.",
        ],
    }

    directory = _resolve_service_cgroup(control_group, cgroup_root)
    if directory is None:
        result["reason"] = "The service cgroup path was unavailable or outside the readable cgroup v2 mount."
        return result

    cpu_limit_valid, quota_cores, period_us = _parse_cpu_limit(
        _read_cgroup_file(directory, "cpu.max")
    )
    cpu_stats = _parse_integer_fields(_read_cgroup_file(directory, "cpu.stat"))
    cpu_fields = {
        "usage_usec": "usage_usec",
        "user_usec": "user_usec",
        "system_usec": "system_usec",
        "nr_periods": "nr_periods",
        "nr_throttled": "nr_throttled",
        "throttled_usec": "throttled_usec",
    }
    cpu_values = {
        output: cpu_stats[key]
        for output, key in cpu_fields.items()
        if key in cpu_stats
    }
    cpu_available = cpu_limit_valid or "usage_usec" in cpu_stats
    cpu_complete = cpu_limit_valid and "usage_usec" in cpu_stats
    result["cpu"] = {
        "available": cpu_available,
        "quota_available": cpu_limit_valid,
        "quota_cores": round(quota_cores, 3) if quota_cores is not None else None,
        "period_us": period_us,
        **cpu_values,
    }

    memory_limit_valid, memory_limit = _parse_limit(
        _read_cgroup_file(directory, "memory.max")
    )
    memory_current_text = _read_cgroup_file(directory, "memory.current")
    memory_peak_text = _read_cgroup_file(directory, "memory.peak")
    memory_events = _parse_integer_fields(_read_cgroup_file(directory, "memory.events"))

    memory_current = (
        int(memory_current_text.strip())
        if memory_current_text is not None and memory_current_text.strip().isdigit()
        else None
    )
    memory_peak = (
        int(memory_peak_text.strip())
        if memory_peak_text is not None and memory_peak_text.strip().isdigit()
        else None
    )
    memory_available = memory_limit_valid and memory_current is not None
    memory_usage_percent = None
    if memory_limit is not None and memory_current is not None:
        memory_usage_percent = min(100.0, memory_current * 100.0 / memory_limit)
    result["memory"] = {
        "available": memory_available or memory_current is not None,
        "limit_available": memory_limit_valid,
        "limit_bytes": memory_limit,
        "current_bytes": memory_current,
        "peak_bytes": memory_peak,
        "usage_percent": round(memory_usage_percent, 1) if memory_usage_percent is not None else None,
        "events": memory_events,
    }

    pids_limit_valid, pids_limit = _parse_limit(
        _read_cgroup_file(directory, "pids.max"),
        allow_zero=True,
    )
    pids_current_text = _read_cgroup_file(directory, "pids.current")
    pids_current = (
        int(pids_current_text.strip())
        if pids_current_text is not None and pids_current_text.strip().isdigit()
        else None
    )
    processes_available = pids_current is not None
    result["processes"] = {
        "available": processes_available,
        "limit_available": pids_limit_valid,
        "current": pids_current,
        "limit": pids_limit,
        "limit_unlimited": pids_limit_valid and pids_limit is None,
    }

    any_available = cpu_available or result["memory"]["available"] or processes_available
    complete = cpu_complete and memory_available and processes_available and pids_limit_valid
    result["available"] = any_available
    result["status"] = "complete" if complete else "partial" if any_available else "unavailable"
    result["cgroup_version"] = "v2"
    return result
