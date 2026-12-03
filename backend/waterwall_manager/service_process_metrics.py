"""Read-only, single-process metrics for a verified systemd MainPID.

Only the exact PID reported by systemd for an already identified WaterWall
service is inspected. The collector reads fixed procfs files, never enumerates
processes, and never reads cmdline, environ, executable links or file descriptors.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any

PROC_ROOT = Path("/proc")
MAX_PROCESS_PID = 2**31 - 1
MAX_PROC_FILE_BYTES = 64 * 1024
PROC_FILE_NAMES = frozenset({"stat", "status", "io"})
IO_COUNTER_NAMES = frozenset(
    {"rchar", "wchar", "read_bytes", "write_bytes", "syscr", "syscw"}
)
UNSIGNED_INTEGER = re.compile(r"^[0-9]{1,20}$")
STATUS_MEMORY_FIELD = re.compile(r"^VmHWM:\s+([0-9]{1,20})\s+kB$")


def _read_proc_file(
    pid: int,
    filename: str,
    proc_root: Path = PROC_ROOT,
) -> str | None:
    """Read one fixed procfs file using directory-relative no-follow opens."""
    if (
        isinstance(pid, bool)
        or not isinstance(pid, int)
        or pid <= 0
        or pid > MAX_PROCESS_PID
        or filename not in PROC_FILE_NAMES
    ):
        return None

    root_descriptor = -1
    process_descriptor = -1
    file_descriptor = -1
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        root_descriptor = os.open(proc_root, directory_flags)
        process_descriptor = os.open(
            str(pid),
            directory_flags,
            dir_fd=root_descriptor,
        )
        file_descriptor = os.open(
            filename,
            file_flags,
            dir_fd=process_descriptor,
        )
        if not stat.S_ISREG(os.fstat(file_descriptor).st_mode):
            return None

        payload = bytearray()
        while len(payload) <= MAX_PROC_FILE_BYTES:
            chunk = os.read(
                file_descriptor,
                min(4096, MAX_PROC_FILE_BYTES + 1 - len(payload)),
            )
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > MAX_PROC_FILE_BYTES:
            return None
        return bytes(payload).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    finally:
        if file_descriptor >= 0:
            os.close(file_descriptor)
        if process_descriptor >= 0:
            os.close(process_descriptor)
        if root_descriptor >= 0:
            os.close(root_descriptor)


def _parse_process_stat(content: str, expected_pid: int) -> dict[str, int] | None:
    """Parse only numeric counters from /proc/PID/stat; ignore comm and state."""
    opening = content.find("(")
    closing = content.rfind(")")
    if opening <= 0 or closing <= opening:
        return None

    raw_pid = content[:opening].strip()
    if not UNSIGNED_INTEGER.fullmatch(raw_pid):
        return None
    try:
        if int(raw_pid) != expected_pid:
            return None
    except ValueError:
        return None

    fields = content[closing + 1 :].split()
    if len(fields) < 22:
        return None
    try:
        values = {
            "user_ticks": int(fields[11]),
            "system_ticks": int(fields[12]),
            "threads": int(fields[17]),
            "start_ticks": int(fields[19]),
            "virtual_bytes": int(fields[20]),
            "resident_pages": int(fields[21]),
        }
    except ValueError:
        return None

    if (
        values["user_ticks"] < 0
        or values["system_ticks"] < 0
        or values["threads"] < 0
        or values["start_ticks"] < 0
        or values["virtual_bytes"] < 0
        or values["resident_pages"] < 0
        or any(value > 2**64 - 1 for value in values.values())
    ):
        return None
    return values


def _parse_peak_rss(content: str | None) -> int | None:
    if content is None:
        return None
    for line in content.splitlines():
        match = STATUS_MEMORY_FIELD.fullmatch(line.strip())
        if match:
            value = int(match.group(1))
            if value <= (2**64 - 1) // 1024:
                return value * 1024
    return None


def _parse_io_counters(content: str | None) -> dict[str, int]:
    if content is None:
        return {}
    values: dict[str, int] = {}
    for line in content.splitlines():
        key, separator, raw_value = line.partition(":")
        raw_value = raw_value.strip()
        if (
            separator
            and key in IO_COUNTER_NAMES
            and UNSIGNED_INTEGER.fullmatch(raw_value)
        ):
            value = int(raw_value)
            if value <= 2**64 - 1:
                values[key] = value
    return values


def _empty_result(reason: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "unavailable",
        "available": False,
        "read_only": True,
        "scope": "systemd MainPID only",
        "cpu": {
            "available": False,
            "user_seconds": None,
            "system_seconds": None,
            "total_seconds": None,
        },
        "memory": {
            "available": False,
            "rss_bytes": None,
            "peak_rss_bytes": None,
            "virtual_bytes": None,
        },
        "threads": {"available": False, "current": None},
        "io": {
            "available": False,
            "read_bytes": None,
            "write_bytes": None,
            "read_chars": None,
            "write_chars": None,
            "read_calls": None,
            "write_calls": None,
        },
        "limitations": [
            "Metrics cover only the exact systemd MainPID; child processes and other cgroup descendants are excluded.",
            "CPU times and I/O counters are cumulative since process start, not rates or utilization percentages.",
            "The collector reads only stat, status and io for that PID; it never reads command lines, environments, executable links or file descriptors.",
            "The PID, process name, UID and command are never returned.",
            "Missing or denied procfs access produces partial/unavailable data; no privilege escalation is attempted.",
            "The separate cgroup report covers aggregate service descendants and remains the source for service-wide resource limits.",
        ],
    }
    if reason:
        result["reason"] = reason
    return result


def collect_service_process_metrics(
    pid: int | None,
    *,
    proc_root: Path = PROC_ROOT,
    unavailable_reason: str | None = None,
) -> dict[str, Any]:
    """Collect bounded cumulative metrics for one systemd-provided MainPID."""
    if pid is None:
        return _empty_result(unavailable_reason or "The WaterWall service has no active main process.")
    if (
        isinstance(pid, bool)
        or not isinstance(pid, int)
        or pid <= 0
        or pid > MAX_PROCESS_PID
    ):
        return _empty_result("systemd did not provide a valid main-process identifier.")

    initial_stat_content = _read_proc_file(pid, "stat", proc_root)
    first_stat = (
        _parse_process_stat(initial_stat_content, pid)
        if initial_stat_content is not None
        else None
    )
    if first_stat is None:
        return _empty_result("The service main-process metadata is unavailable or access was denied.")

    status_content = _read_proc_file(pid, "status", proc_root)
    io_content = _read_proc_file(pid, "io", proc_root)
    final_stat_content = _read_proc_file(pid, "stat", proc_root)
    final_stat = (
        _parse_process_stat(final_stat_content, pid)
        if final_stat_content is not None
        else None
    )
    if final_stat is None or final_stat["start_ticks"] != first_stat["start_ticks"]:
        return _empty_result("The main process exited or changed while its metrics were being read.")

    result = _empty_result()
    try:
        clock_ticks = int(os.sysconf("SC_CLK_TCK"))
    except (OSError, ValueError, TypeError):
        clock_ticks = 0
    try:
        page_size = int(os.sysconf("SC_PAGE_SIZE"))
    except (OSError, ValueError, TypeError):
        page_size = 0

    if clock_ticks > 0:
        user_seconds = first_stat["user_ticks"] / clock_ticks
        system_seconds = first_stat["system_ticks"] / clock_ticks
        result["cpu"] = {
            "available": True,
            "user_seconds": round(user_seconds, 3),
            "system_seconds": round(system_seconds, 3),
            "total_seconds": round(user_seconds + system_seconds, 3),
        }

    if page_size > 0:
        rss_bytes = first_stat["resident_pages"] * page_size
        virtual_bytes = first_stat["virtual_bytes"]
        peak_rss_bytes = _parse_peak_rss(status_content)
        result["memory"] = {
            "available": True,
            "rss_bytes": rss_bytes,
            "peak_rss_bytes": peak_rss_bytes,
            "virtual_bytes": virtual_bytes,
        }

    result["threads"] = {
        "available": True,
        "current": first_stat["threads"],
    }

    io_values = _parse_io_counters(io_content)
    result["io"] = {
        "available": bool(io_values),
        "read_bytes": io_values.get("read_bytes"),
        "write_bytes": io_values.get("write_bytes"),
        "read_chars": io_values.get("rchar"),
        "write_chars": io_values.get("wchar"),
        "read_calls": io_values.get("syscr"),
        "write_calls": io_values.get("syscw"),
    }

    core_metrics_available = (
        result["cpu"]["available"]
        and result["memory"]["available"]
        and result["threads"]["available"]
    )
    result["available"] = bool(core_metrics_available)
    result["status"] = (
        "complete"
        if (
            core_metrics_available
            and result["memory"]["peak_rss_bytes"] is not None
            and len(io_values) == len(IO_COUNTER_NAMES)
        )
        else "partial"
        if core_metrics_available
        else "unavailable"
    )
    return result
