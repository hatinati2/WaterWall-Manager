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

from waterwall_manager.core_lifecycle import CoreLifecycleError, get_core_status

SYSTEMCTL_CANDIDATES = (Path("/usr/bin/systemctl"), Path("/bin/systemctl"))
COMMAND_TIMEOUT_SECONDS = 4.0
MAX_COMMAND_OUTPUT = 512 * 1024
MAX_DIRECT_MATCHES = 32
MAX_CUSTOM_SCAN_UNITS = 64
MAX_DISCOVERED_UNITS = MAX_DIRECT_MATCHES + MAX_CUSTOM_SCAN_UNITS
MAX_CUSTOM_SCAN_OFFSET = 100_000
SYSTEMCTL_SHOW_BATCH_SIZE = 64
UNIT_NAME_PATTERN = re.compile(
    r"^[A-Za-z0-9_](?:[A-Za-z0-9_.@:-]|\\x[0-9A-Fa-f]{2})*\.service$"
)
PROPERTY_NAMES = (
    "Id", "Names", "Description", "LoadState", "ActiveState", "SubState",
    "UnitFileState", "FragmentPath", "DropInPaths", "ExecStart", "MainPID",
    "WorkingDirectory", "User", "Group", "ControlGroup",
    "NoNewPrivileges", "PrivateTmp", "PrivateDevices", "ProtectSystem",
    "ProtectHome", "ProtectKernelTunables", "ProtectKernelModules",
    "ProtectControlGroups", "RestrictSUIDSGID", "LockPersonality",
    "MemoryDenyWriteExecute", "PrivateNetwork", "RestrictAddressFamilies",
    "Requires", "Wants", "After", "Before", "PartOf", "Restart",
    "RestartUSec", "Result", "ExecMainStatus", "NRestarts",
)
SYSTEMD_DEPENDENCY_UNIT_PATTERN = re.compile(
    r"^[A-Za-z0-9_](?:[A-Za-z0-9_.@:-]|\\x[0-9A-Fa-f]{2}){0,254}\."
    r"(?:service|target|socket|mount|automount|swap|slice|scope|path|timer|device)$"
)
MAX_SYSTEMD_DEPENDENCIES = 64
SYSTEMD_RESTART_MODES = frozenset({
    "no", "on-success", "on-failure", "on-abnormal", "on-watchdog", "on-abort", "always",
})
SYSTEMD_RESULT_VALUES = frozenset({
    "success", "resources", "timeout", "exit-code", "signal", "core-dump",
    "watchdog", "start-limit-hit", "oom-kill", "protocol", "exec-condition",
    "exec-start-pre", "exec-start", "exec-start-post", "exec-stop",
    "exec-stop-post", "exec-reload", "auto-restart",
})
ACTIVE_STATE_PRIORITY = {
    "active": 0,
    "activating": 1,
    "reloading": 2,
    "inactive": 3,
    "failed": 4,
}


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
    """Read all service names and state columns from list-units output."""
    found: dict[str, dict[str, str]] = {}
    for line in output[:MAX_COMMAND_OUTPUT].splitlines():
        fields = line.split(None, 4)
        if len(fields) < 4:
            continue
        unit = fields[0]
        if not UNIT_NAME_PATTERN.fullmatch(unit):
            continue
        description = fields[4] if len(fields) == 5 else ""
        found[unit] = {
            "description": description[:240],
            "load_state": fields[1][:32],
            "active_state": fields[2][:32],
            "sub_state": fields[3][:32],
        }
    return found


def _parse_list_unit_files(output: str, found: dict[str, dict[str, str]]) -> None:
    """Add installed service files not already present in list-units output."""
    for line in output[:MAX_COMMAND_OUTPUT].splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        unit = fields[0]
        if UNIT_NAME_PATTERN.fullmatch(unit) and unit not in found:
            found[unit] = {
                "description": "",
                "load_state": "unknown",
                "active_state": "unknown",
                "sub_state": "unknown",
                "unit_file_state": fields[1][:32],
            }


def _parse_multi_properties(output: str) -> dict[str, dict[str, str]]:
    """Parse systemctl show output for multiple units, keyed by Id and valid Names."""
    result: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}

    def store_current() -> None:
        unit_id = current.get("Id")
        if not unit_id:
            return
        result[unit_id] = dict(current)
        for alias in current.get("Names", "").split():
            if UNIT_NAME_PATTERN.fullmatch(alias):
                result.setdefault(alias, current.copy())

    for line in output[:MAX_COMMAND_OUTPUT].splitlines():
        key, separator, value = line.partition("=")
        if not separator:
            continue
        if key == "Id":
            store_current()
            current = {}
        if key in PROPERTY_NAMES:
            current[key] = value.strip()
    store_current()
    return result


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


def _waterwall_match_reason(
    unit: str,
    discovered: Mapping[str, str],
    properties: Mapping[str, str],
) -> str | None:
    """Identify WaterWall using unit metadata without exposing raw command arguments."""
    if "waterwall" in unit.casefold():
        return "unit_name"
    description = properties.get("Description") or discovered.get("description", "")
    if "waterwall" in description.casefold():
        return "description"

    exec_start = properties.get("ExecStart", "")
    binary_path, config_path = _extract_execstart_paths(exec_start)
    if binary_path and "waterwall" in binary_path.casefold():
        return "executable_path"
    if config_path and "waterwall" in config_path.casefold():
        return "config_path"
    if "waterwall" in exec_start.casefold():
        return "execstart_metadata"
    return None


def resolve_waterwall_service_main_pid(
    unit: str,
) -> tuple[int | None, str | None, bool]:
    """Resolve only a verified WaterWall service's systemd MainPID.

    The PID is returned to the local API handler only; callers must never
    serialize it to a browser response.
    """
    if not isinstance(unit, str) or not UNIT_NAME_PATTERN.fullmatch(unit):
        return None, "A valid systemd service unit is required.", False

    systemctl = _find_systemctl()
    if systemctl is None:
        return None, "A trusted systemctl executable is unavailable.", False

    property_names = ("Id", "Description", "ExecStart", "MainPID")
    try:
        shown = _run_systemctl(
            systemctl,
            [
                "show",
                "--no-pager",
                f"--property={','.join(property_names)}",
                unit,
            ],
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, "systemd service metadata is unavailable.", False
    if shown.returncode != 0:
        return None, "systemd service metadata is unavailable.", False

    properties = _parse_multi_properties(shown.stdout).get(unit)
    if properties is None or properties.get("Id") != unit:
        return None, "The requested service could not be verified.", False
    match_reason = _waterwall_match_reason(
        unit,
        {"description": properties.get("Description", "")},
        properties,
    )
    if match_reason is None:
        return None, "The requested service is not identifiable as WaterWall.", False

    raw_pid = (properties.get("MainPID") or "").strip()
    if not re.fullmatch(r"[0-9]{1,10}", raw_pid):
        return None, "systemd did not expose a valid main-process identifier.", True
    pid = int(raw_pid)
    if pid == 0:
        return None, "The WaterWall service has no active main process.", True
    if pid > 2**31 - 1:
        return None, "systemd exposed an out-of-range main-process identifier.", True
    return pid, None, True


def _systemd_boolean(value: str | None) -> bool | None:
    if value is None:
        return None
    normalised = value.strip().casefold()
    if normalised in {"yes", "true", "1"}:
        return True
    if normalised in {"no", "false", "0"}:
        return False
    return None


def _systemd_hardening_summary(properties: Mapping[str, str]) -> dict[str, Any]:
    """Project a small, explicit allowlist of systemd isolation properties."""
    boolean_properties = {
        "no_new_privileges": "NoNewPrivileges",
        "private_tmp": "PrivateTmp",
        "private_devices": "PrivateDevices",
        "protect_kernel_tunables": "ProtectKernelTunables",
        "protect_kernel_modules": "ProtectKernelModules",
        "protect_control_groups": "ProtectControlGroups",
        "restrict_suid_sgid": "RestrictSUIDSGID",
        "lock_personality": "LockPersonality",
        "memory_deny_write_execute": "MemoryDenyWriteExecute",
        "private_network": "PrivateNetwork",
    }
    checks = {
        name: _systemd_boolean(properties.get(property_name))
        for name, property_name in boolean_properties.items()
    }
    checked_count = sum(value is not None for value in checks.values())
    enabled_count = sum(value is True for value in checks.values())
    disabled_count = sum(value is False for value in checks.values())

    protect_system_value = properties.get("ProtectSystem", "").strip().casefold()
    protect_home_value = properties.get("ProtectHome", "").strip().casefold()
    protect_system = (
        protect_system_value
        if protect_system_value in {"no", "yes", "full", "strict"}
        else None
    )
    protect_home = (
        protect_home_value
        if protect_home_value in {"no", "yes", "read-only", "tmpfs"}
        else None
    )

    raw_families = properties.get("RestrictAddressFamilies")
    if raw_families is None:
        address_families = None
    elif raw_families.strip() in {"", "~"}:
        address_families = []
    else:
        family_tokens = raw_families.split()
        address_families = (
            sorted(set(family_tokens))
            if family_tokens
            and all(re.fullmatch(r"AF_[A-Z0-9_]{1,32}", item) for item in family_tokens)
            else None
        )

    available = checked_count > 0 or protect_system is not None or protect_home is not None or address_families is not None
    return {
        "available": available,
        "checks": checks,
        "checked_count": checked_count,
        "enabled_count": enabled_count,
        "disabled_count": disabled_count,
        "protect_system": protect_system,
        "protect_home": protect_home,
        "restrict_address_families": address_families,
    }


def _systemd_dependency_references(value: str | None) -> tuple[list[str] | None, bool]:
    """Return bounded, syntactically valid unit references without trusting raw metadata."""
    if value is None:
        return None, False
    if len(value) > 8192:
        return [], False

    tokens = value.split()
    complete = len(tokens) <= MAX_SYSTEMD_DEPENDENCIES
    references: set[str] = set()
    for token in tokens[:MAX_SYSTEMD_DEPENDENCIES]:
        if SYSTEMD_DEPENDENCY_UNIT_PATTERN.fullmatch(token):
            references.add(token)
        else:
            complete = False
    return sorted(references, key=str.casefold), complete


def _systemd_service_diagnostics(properties: Mapping[str, str]) -> dict[str, Any]:
    """Project service dependencies and last-exit metadata from a strict allowlist."""
    dependency_properties = {
        "requires": "Requires",
        "wants": "Wants",
        "after": "After",
        "before": "Before",
        "part_of": "PartOf",
    }
    dependencies: dict[str, Any] = {}
    dependency_complete = True
    for field, property_name in dependency_properties.items():
        references, complete = _systemd_dependency_references(properties.get(property_name))
        dependencies[field] = references
        dependency_complete = dependency_complete and complete
    dependencies["complete"] = dependency_complete

    raw_restart = (properties.get("Restart") or "").strip().casefold()
    restart_mode = raw_restart if raw_restart in SYSTEMD_RESTART_MODES else None
    raw_delay = (properties.get("RestartUSec") or "").strip()
    delay_pattern = re.compile(
        r"(?:[0-9]+(?:\.[0-9]+)?(?:us|ms|s|min|h|d)"
        r"(?:\s+[0-9]+(?:\.[0-9]+)?(?:us|ms|s|min|h|d))*)|infinity"
    )
    restart_delay = (
        raw_delay
        if len(raw_delay) <= 64 and delay_pattern.fullmatch(raw_delay)
        else None
    )

    raw_result = (properties.get("Result") or "").strip().casefold()
    last_result = raw_result if raw_result in SYSTEMD_RESULT_VALUES else None
    raw_status = (properties.get("ExecMainStatus") or "").strip()
    exit_status: int | None = None
    if re.fullmatch(r"-?[0-9]{1,10}", raw_status):
        parsed_status = int(raw_status)
        if -(2**31) <= parsed_status <= (2**31 - 1):
            exit_status = parsed_status

    raw_restart_count = (properties.get("NRestarts") or "").strip()
    restart_count: int | None = None
    if re.fullmatch(r"[0-9]{1,19}", raw_restart_count):
        parsed_restart_count = int(raw_restart_count)
        if parsed_restart_count <= 2**63 - 1:
            restart_count = parsed_restart_count

    return {
        "dependencies": dependencies,
        "restart_policy": {"mode": restart_mode, "delay": restart_delay},
        "last_exit": {"result": last_result, "status": exit_status},
        "restart_count": restart_count,
    }


def _systemd_template_metadata(unit: str, fragment_path: str | None) -> dict[str, Any] | None:
    """Describe a systemd template or instance without invoking systemd-escape."""
    if not unit.endswith(".service"):
        return None
    stem = unit[:-len(".service")]
    template_prefix, separator, instance_name = stem.partition("@")
    if not separator:
        return None
    template_unit = f"{template_prefix}@.service"
    return {
        "kind": "instance" if instance_name else "template",
        "template_unit": template_unit,
        "instance_name": instance_name or None,
        "fragment_is_template": (
            Path(fragment_path).name == template_unit if fragment_path else False
        ),
    }


def _service_summary(
    unit: str,
    discovered: Mapping[str, str],
    properties: Mapping[str, str],
    match_reason: str,
) -> dict[str, Any]:
    binary_path, config_path = _extract_execstart_paths(properties.get("ExecStart", ""))
    fragment_path = _absolute_path(properties.get("FragmentPath"))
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
        "fragment_path": fragment_path,
        "template": _systemd_template_metadata(
            properties.get("Id") or unit,
            fragment_path,
        ),
        "drop_in_paths": drop_in_paths,
        "user": (properties.get("User") or "")[:128] or None,
        "group": (properties.get("Group") or "")[:128] or None,
        "hardening": _systemd_hardening_summary(properties),
        **_systemd_service_diagnostics(properties),
        "working_directory": _absolute_path(properties.get("WorkingDirectory")),
        "control_group": _absolute_path(properties.get("ControlGroup")),
        "binary_path": binary_path,
        "config_path": config_path,
        "config_root": str(Path(config_path).parent) if config_path else None,
        "match_reason": match_reason,
        "inspection_status": "read",
    }


def discover_manager_core_service() -> dict[str, Any]:
    """Inspect only the Core instance proven to be owned by this Manager.

    The root helper verifies the private ownership marker and exact unit file
    before this function asks systemd for metadata. No unit listing or host-wide
    WaterWall discovery is performed by this public Manager-scoped path.
    """
    try:
        owned = get_core_status()
    except CoreLifecycleError:
        return {
            "status": "unavailable",
            "available": False,
            "read_only": True,
            "scope": "manager_owned_only",
            "reason": "The Manager-owned Core ownership record could not be verified.",
            "services": [],
            "total": 0,
            "limitations": ["Unmanaged WaterWall services and configs are intentionally not discovered."],
        }

    if owned.get("installed") is not True or owned.get("ownership") != "manager_owned":
        return {
            "status": "available",
            "available": True,
            "read_only": True,
            "scope": "manager_owned_only",
            "reason": "No WaterWall Core installation is registered as owned by this Manager.",
            "services": [],
            "total": 0,
            "limitations": ["Unmanaged WaterWall binaries, services and configs are intentionally out of scope."],
        }

    service_state = owned.get("service")
    unit = service_state.get("unit") if isinstance(service_state, dict) else None
    if unit != "waterwall-manager-core.service":
        return {
            "status": "unavailable",
            "available": False,
            "read_only": True,
            "scope": "manager_owned_only",
            "reason": "The Manager Core ownership record named an unexpected service unit.",
            "services": [],
            "total": 0,
            "limitations": ["Only the fixed waterwall-manager-core.service unit is eligible."],
        }

    systemctl = _find_systemctl()
    if systemctl is None:
        return {
            "status": "unavailable",
            "available": False,
            "read_only": True,
            "scope": "manager_owned_only",
            "reason": "A trusted systemctl executable was not found in /usr/bin or /bin.",
            "services": [],
            "total": 0,
            "limitations": ["No privilege escalation or fallback command is attempted."],
        }

    try:
        result = _run_systemctl(
            systemctl,
            [
                "show", "--no-pager",
                "--property=" + ",".join(PROPERTY_NAMES),
                unit,
            ],
        )
    except (OSError, subprocess.TimeoutExpired):
        return {
            "status": "unavailable",
            "available": False,
            "read_only": True,
            "scope": "manager_owned_only",
            "reason": "systemctl could not read the dedicated Manager Core unit.",
            "services": [],
            "total": 0,
            "limitations": ["Only the single Manager-owned unit is queried."],
        }

    properties_by_unit = _parse_multi_properties(result.stdout) if result.returncode == 0 else {}
    properties = properties_by_unit.get(unit)
    expected_binary = "/opt/waterwall-manager-core/current/Waterwall"
    expected_config = "/etc/waterwall-manager-core/core.json"
    if (
        properties is None
        or properties.get("Id") != unit
        or properties.get("FragmentPath") != "/etc/systemd/system/" + unit
        or _extract_execstart_paths(properties.get("ExecStart", "")) != (expected_binary, expected_config)
    ):
        return {
            "status": "unavailable",
            "available": False,
            "read_only": True,
            "scope": "manager_owned_only",
            "reason": "The dedicated Core unit metadata did not match the Manager-owned service contract.",
            "services": [],
            "total": 0,
            "limitations": ["Unexpected or replaced units are not adopted."],
        }

    summary = _service_summary(
        unit,
        {"description": "WaterWall Core managed by WaterWall Manager"},
        properties,
        "manager_ownership_marker",
    )
    return {
        "status": "found",
        "available": True,
        "read_only": True,
        "scope": "manager_owned_only",
        "services": [summary],
        "total": 1,
        "offset": 0,
        "returned": 1,
        "next_offset": None,
        "truncated": False,
        "limitations": ["Unmanaged WaterWall binaries, services, ports and configs are intentionally not discovered or adopted."],
    }


def discover_waterwall_services(custom_offset: int = 0) -> dict[str, Any]:
    """Discover WaterWall services, paging through custom-named units in bounded batches."""
    if (
        isinstance(custom_offset, bool)
        or not isinstance(custom_offset, int)
        or custom_offset < 0
        or custom_offset > MAX_CUSTOM_SCAN_OFFSET
    ):
        raise ValueError("custom service scan offset is outside the supported range.")
    systemctl = _find_systemctl()
    if systemctl is None:
        return {
            "status": "unavailable",
            "available": False,
            "read_only": True,
            "reason": "A trusted systemctl executable was not found in /usr/bin or /bin.",
            "services": [],
            "limitations": [
                "Only system services can be discovered; user-level service managers are not queried."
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
            "read_only": True,
            "reason": "systemctl could not complete its read-only discovery query.",
            "services": [],
            "limitations": ["No privilege escalation or fallback command is attempted."],
        }

    if listed.returncode != 0 and unit_files.returncode != 0:
        return {
            "status": "unavailable",
            "available": False,
            "read_only": True,
            "reason": "The system service manager could not be queried by this account.",
            "services": [],
            "limitations": ["No privilege escalation or fallback command is attempted."],
        }

    all_units = _parse_list_units(listed.stdout if listed.returncode == 0 else "")
    if unit_files.returncode == 0:
        _parse_list_unit_files(unit_files.stdout, all_units)

    direct_units = [
        unit
        for unit, metadata in all_units.items()
        if "waterwall" in unit.casefold()
        or "waterwall" in metadata.get("description", "").casefold()
    ]
    direct_units.sort(key=str.casefold)

    other_units = [unit for unit in all_units if unit not in set(direct_units)]
    # Keep page boundaries stable if an unrelated service changes active state
    # while the administrator is scanning subsequent pages.
    other_units.sort(key=str.casefold)
    direct_page = direct_units[:MAX_DIRECT_MATCHES]
    direct_truncated = len(direct_units) > MAX_DIRECT_MATCHES

    custom_start = min(custom_offset, len(other_units))
    custom_units = other_units[custom_start : custom_start + MAX_CUSTOM_SCAN_UNITS]
    custom_end = custom_start + len(custom_units)
    scan_truncated = custom_end < len(other_units)
    inspection_units = direct_page + custom_units

    properties_by_unit: dict[str, dict[str, str]] = {}
    failed_units: set[str] = set()
    for start in range(0, len(inspection_units), SYSTEMCTL_SHOW_BATCH_SIZE):
        batch = inspection_units[start : start + SYSTEMCTL_SHOW_BATCH_SIZE]
        try:
            shown = _run_systemctl(
                systemctl,
                [
                    "show",
                    "--no-pager",
                    f"--property={','.join(PROPERTY_NAMES)}",
                    *batch,
                ],
            )
        except (OSError, subprocess.TimeoutExpired):
            failed_units.update(batch)
            continue
        if shown.returncode != 0:
            failed_units.update(batch)
            continue
        parsed = _parse_multi_properties(shown.stdout)
        properties_by_unit.update(parsed)
        for unit in batch:
            if unit not in properties_by_unit:
                failed_units.add(unit)

    services: list[dict[str, Any]] = []
    for unit in inspection_units:
        if unit in failed_units:
            continue
        properties = properties_by_unit.get(unit)
        if properties is None:
            continue
        match_reason = _waterwall_match_reason(unit, all_units[unit], properties)
        if match_reason is None:
            continue
        services.append(
            _service_summary(unit, all_units[unit], properties, match_reason)
        )

    total_matches = len(services)
    result_truncated = total_matches > MAX_DISCOVERED_UNITS
    services = services[:MAX_DISCOVERED_UNITS]
    had_failures = bool(failed_units)
    truncated = scan_truncated or direct_truncated or result_truncated or had_failures
    status = (
        "partial"
        if truncated
        else "found"
        if services
        else "not_found"
    )
    scan_complete = not truncated
    if had_failures:
        custom_next_offset: int | None = custom_start
    elif scan_truncated:
        custom_next_offset = custom_end
    else:
        custom_next_offset = None

    if services:
        message = f"Discovered {total_matches} matching WaterWall service unit(s) in this scan page."
    elif had_failures:
        message = "Some service metadata queries were unavailable; retry this scan page before continuing."
    elif scan_truncated:
        message = "No WaterWall match was found in this page; additional custom-named services remain to scan."
    else:
        message = "No WaterWall-related systemd service was found in the inspected units."

    if direct_truncated:
        message += f" Only the first {MAX_DIRECT_MATCHES} direct name/description matches were inspected."
    if result_truncated:
        message += f" Only the first {MAX_DISCOVERED_UNITS} matches from this page are shown."
    if scan_truncated:
        message += " Continue with the next page to inspect more custom-named services."
    if had_failures:
        message += " Repeating the current page retries unavailable metadata queries."

    return {
        "status": status,
        "available": True,
        "read_only": True,
        "services": services,
        "message": message,
        "scan": {
            "candidate_units": len(all_units),
            "direct_units_available": len(direct_units),
            "direct_units_scanned": len(direct_page),
            "direct_units_truncated": direct_truncated,
            "custom_units_available": len(other_units),
            "custom_units_offset": custom_start,
            "custom_units_scanned": len(custom_units),
            "custom_units_scanned_total": custom_end,
            "custom_units_next_offset": custom_next_offset,
            "custom_units_has_more": scan_truncated,
            "custom_units_retry_required": had_failures,
            "failed_units": len(failed_units),
            "max_custom_units": MAX_CUSTOM_SCAN_UNITS,
            "complete": scan_complete,
        },
        "limitations": [
            "Unit-name and description matches are inspected first, up to 32 direct matches per request.",
            "At most 64 additional custom-named system service units are inspected per request; the API returns a continuation offset for the next page.",
            "ExecStart is parsed as metadata only and is never executed; raw command arguments are never returned.",
            "Templated service names are reported as systemd template/instance metadata; escaped instance names remain in their systemd-escaped form.",
            "A renamed binary and config path with no WaterWall marker cannot be identified automatically.",
            "WaterWall config contents are not read and no service is changed.",
        ],
    }
