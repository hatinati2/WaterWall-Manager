"""Read-only discovery of WaterWall-related systemd services.

Only metadata queries are sent to systemctl. ExecStart is parsed as data and
never invoked; its raw text is omitted because it may contain credentials.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

SYSTEMCTL_CANDIDATES = (Path("/usr/bin/systemctl"), Path("/bin/systemctl"))
COMMAND_TIMEOUT_SECONDS = 4.0
MAX_COMMAND_OUTPUT = 512 * 1024
MAX_DISCOVERED_UNITS = 32
UNIT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@:-]*\.service$")
PROPERTY_NAMES = (
    "Id", "Names", "Description", "LoadState", "ActiveState", "SubState",
    "UnitFileState", "FragmentPath", "DropInPaths", "ExecStart",
    "WorkingDirectory", "User", "Group",
)


def _find_systemctl(candidates: Sequence[Path] = SYSTEMCTL_CANDIDATES) -> Path | None:
    """Return a trusted systemctl from a fixed list of system locations."""
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
            info = resolved.stat()
        except (OSError, RuntimeError):
            continue
        if not stat.S_ISREG(info.st_mode) or not os.access(resolved, os.X_OK):
            continue
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or info.st_uid != 0:
            continue
        return resolved
    return None


def _run_systemctl(systemctl: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Run a bounded system-manager query without a shell or inherited user arguments."""
    return subprocess.run(
        [str(systemctl), "--system", *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd="/",
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"},
        shell=False,
        check=False,
        timeout=COMMAND_TIMEOUT_SECONDS,
    )


def _parse_list_units(output: str) -> dict[str, dict[str, str]]:
    """Read unit name, state columns and description from list-units output."""
    found: dict[str, dict[str, str]] = {}
    for line in output[:MAX_COMMAND_OUTPUT].splitlines():
        fields = line.split(None, 4)
        if len(fields) < 4:
            continue
        unit = fields[0]
        if not UNIT_NAME_PATTERN.fullmatch(unit):
            continue
        description = fields[4] if len(fields) == 5 else ""
        if "waterwall" not in unit.casefold() and "waterwall" not in description.casefold():
            continue
        found[unit] = {
            "description": description[:240],
            "load_state": fields[1][:32],
            "active_state": fields[2][:32],
            "sub_state": fields[3][:32],
        }
    return found


def _parse_list_unit_files(output: str, found: dict[str, dict[str, str]]) -> None:
    for line in output[:MAX_COMMAND_OUTPUT].splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        unit = fields[0]
        if (
            UNIT_NAME_PATTERN.fullmatch(unit)
            and "waterwall" in unit.casefold()
            and unit not in found
        ):
            found[unit] = {
                "description": "",
                "load_state": "unknown",
                "active_state": "unknown",
                "sub_state": "unknown",
                "unit_file_state": fields[1][:32],
            }


def _parse_properties(output: str) -> dict[str, str]:
    properties: dict[str, str] = {}
    for line in output[:MAX_COMMAND_OUTPUT].splitlines():
        key, separator, value = line.partition("=")
        if separator and key in PROPERTY_NAMES:
            properties[key] = value.strip()
    return properties


def _decode_systemd_escapes(value: str) -> str:
    def replace_hex(match: re.Match[str]) -> str:
        return bytes([int(match.group(1), 16)]).decode("utf-8", errors="replace")

    return re.sub(r"\\x([0-9A-Fa-f]{2})", replace_hex, value)


def _absolute_path(value: str | None) -> str | None:
    if not value or value in {"-", "(null)"} or "\x00" in value:
        return None
    decoded = _decode_systemd_escapes(value.strip().strip('"'))
    if len(decoded) > 4096 or not Path(decoded).is_absolute():
        return None
    return decoded


def _extract_execstart_paths(exec_start: str) -> tuple[str | None, str | None]:
    """Extract only the executable and clear absolute config path from ExecStart."""
    path_match = re.search(
        r'(?:^|[;{]\s*)path=("([^"]+)"|([^ ;}]+))',
        exec_start,
    )
    binary_value = None
    if path_match:
        binary_value = path_match.group(2) or path_match.group(3)
    binary_path = _absolute_path(binary_value)

    argv_match = re.search(
        r"argv\[\]=(.*?)(?:\s*;\s*(?:ignore_errors|start_time|stop_time|pid|code|status)=|}\s*$)",
        exec_start,
    )
    argv = argv_match.group(1) if argv_match else ""
    config_match = re.search(
        r"""(?:^|\s)(?:--config(?::|=|\s+)|-c(?:=|\s+))(?:"([^"]+)"|'([^']+)'|([^\s;]+))""",
        argv,
    )
    config_value = (
        next((part for part in config_match.groups() if part), None)
        if config_match
        else None
    )
    return binary_path, _absolute_path(config_value)


def _service_summary(
    unit: str,
    discovered: Mapping[str, str],
    properties: Mapping[str, str],
) -> dict[str, Any]:
    binary_path, config_path = _extract_execstart_paths(properties.get("ExecStart", ""))
    dropins = properties.get("DropInPaths", "")
    drop_in_paths = [
        path
        for item in dropins.split(":")
        if (path := _absolute_path(item)) is not None
    ]
    return {
        "unit": properties.get("Id") or unit,
        "description": (
            properties.get("Description") or discovered.get("description") or ""
        )[:240],
        "load_state": properties.get("LoadState") or discovered.get("load_state", "unknown"),
        "active_state": (
            properties.get("ActiveState") or discovered.get("active_state", "unknown")
        ),
        "sub_state": properties.get("SubState") or discovered.get("sub_state", "unknown"),
        "unit_file_state": (
            properties.get("UnitFileState")
            or discovered.get("unit_file_state", "unknown")
        ),
        "fragment_path": _absolute_path(properties.get("FragmentPath")),
        "drop_in_paths": drop_in_paths,
        "user": (properties.get("User") or "")[:128] or None,
        "group": (properties.get("Group") or "")[:128] or None,
        "working_directory": _absolute_path(properties.get("WorkingDirectory")),
        "binary_path": binary_path,
        "config_path": config_path,
        "config_root": str(Path(config_path).parent) if config_path else None,
        "inspection_status": "read",
    }


def discover_waterwall_services() -> dict[str, Any]:
    """Discover matching systemd units with metadata-only systemctl calls."""
    systemctl = _find_systemctl()
    if systemctl is None:
        return {
            "status": "unavailable",
            "available": False,
            "reason": "A trusted systemctl executable was not found in /usr/bin or /bin.",
            "services": [],
            "limitations": [
                "Only system services whose unit name or description identifies WaterWall are discovered."
            ],
        }

    try:
        listed = _run_systemctl(
            systemctl,
            [
                "list-units", "--type=service", "--all", "--no-legend",
                "--no-pager", "--plain",
            ],
        )
        unit_files = _run_systemctl(
            systemctl,
            ["list-unit-files", "--type=service", "--no-legend", "--no-pager"],
        )
    except (OSError, subprocess.TimeoutExpired):
        return {
            "status": "unavailable",
            "available": False,
            "reason": "systemctl could not complete its read-only discovery query.",
            "services": [],
            "limitations": ["No WaterWall service was changed or executed."],
        }

    if listed.returncode != 0 and unit_files.returncode != 0:
        return {
            "status": "unavailable",
            "available": False,
            "reason": "The system service manager could not be queried by this account.",
            "services": [],
            "limitations": ["No privilege escalation or fallback command is attempted."],
        }

    candidates = _parse_list_units(listed.stdout if listed.returncode == 0 else "")
    if unit_files.returncode == 0:
        _parse_list_unit_files(unit_files.stdout, candidates)

    services: list[dict[str, Any]] = []
    failures = 0
    for unit in sorted(candidates)[:MAX_DISCOVERED_UNITS]:
        try:
            shown = _run_systemctl(
                systemctl,
                ["show", "--no-pager", f"--property={','.join(PROPERTY_NAMES)}", unit],
            )
        except (OSError, subprocess.TimeoutExpired):
            shown = None
        if shown is None or shown.returncode != 0:
            failures += 1
            services.append(
                {
                    "unit": unit,
                    "description": candidates[unit].get("description", ""),
                    "active_state": candidates[unit].get("active_state", "unknown"),
                    "sub_state": candidates[unit].get("sub_state", "unknown"),
                    "inspection_status": "unavailable",
                }
            )
            continue
        services.append(
            _service_summary(unit, candidates[unit], _parse_properties(shown.stdout))
        )

    if len(candidates) > MAX_DISCOVERED_UNITS:
        services.append(
            {
                "unit": None,
                "inspection_status": "truncated",
                "description": (
                    f"Only the first {MAX_DISCOVERED_UNITS} matching units were inspected."
                ),
            }
        )

    status = "not_found" if not candidates else "partial" if failures else "found"
    count = min(len(candidates), MAX_DISCOVERED_UNITS)
    return {
        "status": status,
        "available": True,
        "services": services,
        "message": (
            "No WaterWall-related systemd service was found."
            if not candidates
            else f"Discovered {count} matching systemd service unit(s)."
        ),
        "read_only": True,
        "limitations": [
            "Unit discovery matches WaterWall in a service name or description; "
            "a custom-named, undescribed service may not be detected.",
            "ExecStart is parsed as metadata only and is never executed. "
            "Raw arguments are omitted to avoid exposing credentials.",
            "The config path is reported only when a clear absolute --config or -c "
            "argument is present.",
            "This operation does not read or modify WaterWall configuration contents "
            "and does not change any service.",
        ],
    }
