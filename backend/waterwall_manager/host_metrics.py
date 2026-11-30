"""Read-only host and Manager-process resource snapshot.

No subprocesses are launched and no system settings are changed. Only bounded
Linux procfs and cgroup-v2 files are read; paths are fixed or derived from the
current process's own cgroup membership and are checked to remain under the
cgroup mount.
"""
from __future__ import annotations

import math
import os
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX development hosts
    resource = None  # type: ignore[assignment]

PROC_ROOT = Path("/proc")
CGROUP_ROOT = Path("/sys/fs/cgroup")
MAX_PROC_FILE_BYTES = 64 * 1024
MAX_CGROUP_PATH_COMPONENTS = 64
MEMINFO_LINE = re.compile(r"^([A-Za-z_()]+):\s+(\d+)(?:\s+(kB))?\s*$")


def _read_text(path: Path, limit: int = MAX_PROC_FILE_BYTES) -> str | None:
    try:
        with path.open("rb") as stream:
            payload = stream.read(limit + 1)
        if len(payload) > limit:
            return None
        return payload.decode("utf-8", errors="strict")
    except (OSError, UnicodeError, ValueError):
        return None


def _parse_meminfo(content: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in content.splitlines():
        match = MEMINFO_LINE.fullmatch(line.strip())
        if not match:
            continue
        key, raw_value, unit = match.groups()
        value = int(raw_value)
        values[key] = value * 1024 if unit == "kB" else value
    return values


def _parse_loadavg(content: str) -> list[float] | None:
    parts = content.split()
    if len(parts) < 3:
        return None
    try:
        values = [float(part) for part in parts[:3]]
    except ValueError:
        return None
    if any(not math.isfinite(value) or value < 0 for value in values):
        return None
    return values


def _parse_uptime(content: str) -> float | None:
    try:
        value = float(content.split()[0])
    except (ValueError, IndexError):
        return None
    return value if math.isfinite(value) and value >= 0 else None


def _parse_process_status(content: str) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for line in content.splitlines():
        key, separator, raw = line.partition(":")
        if not separator:
            continue
        if key in {"VmRSS", "VmSize"}:
            fields = raw.split()
            if len(fields) >= 2 and fields[0].isdigit() and fields[1] == "kB":
                values[f"{key.casefold()}_bytes"] = int(fields[0]) * 1024
        elif key == "Threads":
            try:
                values["threads"] = int(raw.strip())
            except ValueError:
                pass
    return values


def _find_own_cgroup_v2_dir(proc_root: Path, cgroup_root: Path) -> Path | None:
    """Resolve the current process's unified cgroup without permitting path escape."""
    content = _read_text(proc_root / "self" / "cgroup", limit=16 * 1024)
    if content is None:
        return None

    relative: str | None = None
    for line in content.splitlines():
        hierarchy, separator, path = line.partition("::")
        if separator and hierarchy == "0":
            relative = path
            break
    if relative is None or "\x00" in relative:
        return None

    parsed = PurePosixPath(relative)
    components = [part for part in parsed.parts if part not in {"/", ""}]
    if (
        len(components) > MAX_CGROUP_PATH_COMPONENTS
        or any(part in {".", ".."} for part in components)
    ):
        return None

    try:
        resolved_root = cgroup_root.resolve(strict=True)
        candidate = cgroup_root.joinpath(*components)
        resolved_candidate = candidate.resolve(strict=True)
        resolved_candidate.relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError):
        return None
    return resolved_candidate if resolved_candidate.is_dir() else None


def _parse_cpu_max(content: str) -> tuple[float | None, int | None]:
    fields = content.split()
    if len(fields) != 2 or not fields[1].isdigit():
        return None, None
    try:
        period = int(fields[1])
        if period <= 0:
            return None, None
        if fields[0] == "max":
            return None, period
        if not fields[0].isdigit():
            return None, None
        quota = int(fields[0])
        if quota <= 0:
            return None, None
        return quota / period, period
    except ValueError:
        return None, None


def _read_cgroup_metrics(proc_root: Path, cgroup_root: Path, host_cpu_count: int) -> dict[str, Any]:
    unavailable = {
        "available": False,
        "version": None,
        "cpu_quota_available": False,
        "cpu_quota_cores": None,
        "effective_cpu_cores": None,
        "cpu_period_us": None,
        "memory_metrics_available": False,
        "memory_limit_bytes": None,
        "memory_current_bytes": None,
        "memory_usage_percent": None,
    }
    directory = _find_own_cgroup_v2_dir(proc_root, cgroup_root)
    if directory is None:
        return unavailable

    cpu_text = _read_text(directory / "cpu.max", limit=128)
    cpu_quota, cpu_period = _parse_cpu_max(cpu_text) if cpu_text is not None else (None, None)
    if cpu_period is None:
        effective_cpu_cores = None
    elif cpu_quota is None:
        effective_cpu_cores = float(host_cpu_count)
    else:
        effective_cpu_cores = min(float(host_cpu_count), cpu_quota)

    memory_limit_text = _read_text(directory / "memory.max", limit=128)
    memory_current_text = _read_text(directory / "memory.current", limit=128)
    memory_limit: int | None = None
    memory_current: int | None = None

    memory_limit_valid = False
    if memory_limit_text is not None:
        raw = memory_limit_text.strip()
        if raw == "max":
            memory_limit_valid = True
        elif raw.isdigit():
            parsed_limit = int(raw)
            if parsed_limit > 0:
                memory_limit = parsed_limit
                memory_limit_valid = True

    memory_current_valid = False
    if memory_current_text is not None:
        raw = memory_current_text.strip()
        if raw.isdigit():
            memory_current = int(raw)
            memory_current_valid = True

    memory_metrics_available = memory_limit_valid and memory_current_valid
    memory_usage_percent = None
    if memory_limit is not None and memory_current is not None:
        memory_usage_percent = min(100.0, memory_current * 100.0 / memory_limit)

    cgroup_files_available = cpu_period is not None or memory_metrics_available
    return {
        "available": cgroup_files_available,
        "version": "v2",
        "cpu_quota_available": cpu_period is not None,
        "cpu_quota_cores": round(cpu_quota, 3) if cpu_quota is not None else None,
        "effective_cpu_cores": round(effective_cpu_cores, 3) if effective_cpu_cores is not None else None,
        "cpu_period_us": cpu_period,
        "memory_metrics_available": memory_metrics_available,
        "memory_limit_bytes": memory_limit,
        "memory_current_bytes": memory_current,
        "memory_usage_percent": round(memory_usage_percent, 1) if memory_usage_percent is not None else None,
    }


def _process_limits() -> dict[str, Any]:
    if resource is None:
        return {"open_file_limit": None, "open_file_limit_unlimited": None}
    try:
        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (AttributeError, OSError, ValueError):
        return {"open_file_limit": None, "open_file_limit_unlimited": None}

    unlimited = soft == resource.RLIM_INFINITY
    return {
        "open_file_limit": None if unlimited else int(soft),
        "open_file_limit_unlimited": unlimited,
    }


def collect_host_metrics(
    proc_root: Path = PROC_ROOT,
    cgroup_root: Path = CGROUP_ROOT,
) -> dict[str, Any]:
    """Collect a bounded snapshot of host and Manager-process resources."""
    if sys.platform != "linux":
        return {
            "status": "unavailable",
            "available": False,
            "read_only": True,
            "reason": "Host resource snapshots are supported on Linux only.",
        }

    host_cpu_count = os.cpu_count() or 1
    meminfo_text = _read_text(proc_root / "meminfo")
    loadavg_text = _read_text(proc_root / "loadavg", limit=1024)
    uptime_text = _read_text(proc_root / "uptime", limit=1024)
    process_status_text = _read_text(proc_root / "self" / "status")

    meminfo = _parse_meminfo(meminfo_text) if meminfo_text is not None else {}
    total_memory = meminfo.get("MemTotal")
    available_memory = meminfo.get("MemAvailable", meminfo.get("MemFree"))
    used_memory = (
        max(0, total_memory - available_memory)
        if total_memory is not None and available_memory is not None
        else None
    )
    memory_percent = (
        round(used_memory * 100.0 / total_memory, 1)
        if total_memory and used_memory is not None
        else None
    )

    loadavg = _parse_loadavg(loadavg_text) if loadavg_text is not None else None
    uptime_seconds = _parse_uptime(uptime_text) if uptime_text is not None else None
    process = _parse_process_status(process_status_text) if process_status_text is not None else {}

    try:
        fd_count = len(os.listdir(proc_root / "self" / "fd"))
    except OSError:
        fd_count = None

    cgroup = _read_cgroup_metrics(proc_root, cgroup_root, host_cpu_count)
    host_available = total_memory is not None and uptime_seconds is not None and loadavg is not None
    process_available = process_status_text is not None and fd_count is not None
    status = (
        "complete"
        if (
            host_available
            and cgroup["cpu_quota_available"]
            and cgroup["memory_metrics_available"]
            and process_available
        )
        else "partial"
        if host_available
        else "unavailable"
    )

    return {
        "status": status,
        "available": host_available,
        "read_only": True,
        "host": {
            "cpu_logical_count": host_cpu_count,
            "load_average_1m_5m_15m": loadavg,
            "uptime_seconds": round(uptime_seconds, 1) if uptime_seconds is not None else None,
            "memory_total_bytes": total_memory,
            "memory_available_bytes": available_memory,
            "memory_used_bytes": used_memory,
            "memory_used_percent": memory_percent,
        },
        "cgroup": cgroup,
        "manager_process": {
            "available": process_available,
            **process,
            "open_file_descriptors": fd_count,
            **_process_limits(),
        },
        "limitations": [
            "The host memory and load values are a point-in-time snapshot; no history or utilization trend is calculated.",
            "Cgroup limits describe the Manager service's own cgroup, not the WaterWall service's cgroup.",
            "CPU count and memory values may be constrained by the host/container environment visible to this process.",
            "No process command lines, environment variables, IP addresses, or other service identities are read.",
        ],
    }
