"""Create a secret-free, bounded diagnostic ZIP for the local administrator."""
from __future__ import annotations

import io
import json
import math
import re
import zipfile
from typing import Any

MAX_BUNDLE_BYTES = 512 * 1024
MAX_HISTORY_ITEMS = 30
MAX_EVENT_ITEMS = 30
VERSION_PATTERN = re.compile(r"^v?[0-9]{1,3}(?:\.[0-9]{1,3}){1,2}(?:[-+][A-Za-z0-9.-]{1,16})?$")
DURATION_PATTERN = re.compile(
    r"(?:[0-9]+(?:\.[0-9]+)?(?:us|ms|s|min|h|d)"
    r"(?:\s+[0-9]+(?:\.[0-9]+)?(?:us|ms|s|min|h|d))*)|infinity"
)


class DiagnosticBundleError(RuntimeError):
    """Raised when a safe diagnostic archive cannot be produced."""


def _number(value: object, *, maximum: float = 2**63 - 1) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        parsed = float(value)
    except (OverflowError, TypeError, ValueError):
        return None
    if not math.isfinite(parsed) or abs(parsed) > maximum:
        return None
    if isinstance(value, int):
        return value
    return round(parsed, 4)


def _text(value: object, allowed: set[str], *, maximum: int = 64) -> str | None:
    if not isinstance(value, str) or value not in allowed or len(value) > maximum:
        return None
    return value


def _safe_version(value: object) -> str | None:
    if isinstance(value, str) and len(value) <= 32 and VERSION_PATTERN.fullmatch(value):
        return value
    return None


def _safe_duration(value: object) -> str | None:
    if isinstance(value, str) and len(value) <= 64 and DURATION_PATTERN.fullmatch(value):
        return value
    return None


def _project_host(report: object) -> dict[str, Any]:
    source = report.get("host") if isinstance(report, dict) else None
    if not isinstance(source, dict):
        return {"available": False}
    load = source.get("load_average_1m_5m_15m")
    load_values = (
        [_number(item, maximum=1_000_000) for item in load]
        if isinstance(load, list) and len(load) == 3 else None
    )
    return {
        "available": bool(report.get("available")),
        "cpu_logical_count": _number(source.get("cpu_logical_count"), maximum=4096),
        "load_average_1m_5m_15m": load_values,
        "uptime_seconds": _number(source.get("uptime_seconds"), maximum=10**12),
        "memory_total_bytes": _number(source.get("memory_total_bytes")),
        "memory_available_bytes": _number(source.get("memory_available_bytes")),
        "memory_used_bytes": _number(source.get("memory_used_bytes")),
        "memory_used_percent": _number(source.get("memory_used_percent"), maximum=100),
    }


def _project_manager_process(report: object) -> dict[str, Any]:
    source = report.get("manager_process") if isinstance(report, dict) else None
    if not isinstance(source, dict):
        return {"available": False}
    return {
        "available": bool(source.get("available")),
        "rss_bytes": _number(source.get("vmrss_bytes")),
        "virtual_bytes": _number(source.get("vmsize_bytes")),
        "threads": _number(source.get("threads"), maximum=2**31 - 1),
        "open_file_descriptors": _number(source.get("open_file_descriptors"), maximum=2**31 - 1),
    }


def _project_service(service: object) -> dict[str, Any]:
    if not isinstance(service, dict):
        return {"available": False}
    restart_policy = service.get("restart_policy")
    last_exit = service.get("last_exit")
    hardening = service.get("hardening")
    restart_policy = restart_policy if isinstance(restart_policy, dict) else {}
    last_exit = last_exit if isinstance(last_exit, dict) else {}
    hardening = hardening if isinstance(hardening, dict) else {}
    return {
        "available": True,
        "active_state": _text(
            service.get("active_state"),
            {"active", "activating", "deactivating", "failed", "inactive", "reloading", "unknown"},
        ),
        "sub_state": _text(
            service.get("sub_state"),
            {"dead", "failed", "exited", "running", "start", "stop", "auto-restart", "condition", "unknown"},
        ),
        "unit_file_state": _text(
            service.get("unit_file_state"),
            {"enabled", "enabled-runtime", "disabled", "static", "indirect", "masked", "generated", "transient", "linked", "linked-runtime", "alias", "unknown"},
        ),
        "restart_count": _number(service.get("restart_count"), maximum=2**63 - 1),
        "restart_policy": {
            "mode": _text(
                restart_policy.get("mode"),
                {"no", "on-success", "on-failure", "on-abnormal", "on-watchdog", "on-abort", "always"},
            ),
            "delay": _safe_duration(restart_policy.get("delay")),
        },
        "last_exit": {
            "result": _text(
                last_exit.get("result"),
                {"success", "resources", "timeout", "exit-code", "signal", "core-dump", "watchdog", "start-limit-hit", "oom-kill", "protocol", "exec-condition", "exec-start-pre", "exec-start", "exec-start-post", "exec-stop", "exec-stop-post", "exec-reload", "auto-restart"},
            ),
            "status": _number(last_exit.get("status"), maximum=2**31 - 1),
        },
        "hardening": {
            "available": bool(hardening.get("available")),
            "checked_count": _number(hardening.get("checked_count"), maximum=128),
            "enabled_count": _number(hardening.get("enabled_count"), maximum=128),
            "disabled_count": _number(hardening.get("disabled_count"), maximum=128),
            "protect_system": _text(hardening.get("protect_system"), {"no", "yes", "full", "strict"}, maximum=16),
            "protect_home": _text(hardening.get("protect_home"), {"no", "yes", "read-only", "tmpfs"}, maximum=16),
        },
    }


def _project_cgroup(report: object) -> dict[str, Any]:
    if not isinstance(report, dict):
        return {"available": False}
    cpu = report.get("cpu") if isinstance(report.get("cpu"), dict) else {}
    memory = report.get("memory") if isinstance(report.get("memory"), dict) else {}
    processes = report.get("processes") if isinstance(report.get("processes"), dict) else {}
    return {
        "available": bool(report.get("available")),
        "cpu": {
            "usage_usec": _number(cpu.get("usage_usec")),
            "quota_cores": _number(cpu.get("quota_cores"), maximum=4096),
            "period_usec": _number(cpu.get("period_usec")),
            "quota_available": bool(cpu.get("quota_available")),
        },
        "memory": {
            "current_bytes": _number(memory.get("current_bytes")),
            "peak_bytes": _number(memory.get("peak_bytes")),
            "limit_bytes": _number(memory.get("limit_bytes")),
            "usage_percent": _number(memory.get("usage_percent"), maximum=100),
            "available": bool(memory.get("available")),
        },
        "processes": {
            "current": _number(processes.get("current"), maximum=2**31 - 1),
            "limit": _number(processes.get("limit"), maximum=2**31 - 1),
        },
    }


def _project_process_metrics(report: object) -> dict[str, Any]:
    if not isinstance(report, dict):
        return {"available": False}
    cpu = report.get("cpu") if isinstance(report.get("cpu"), dict) else {}
    memory = report.get("memory") if isinstance(report.get("memory"), dict) else {}
    threads = report.get("threads") if isinstance(report.get("threads"), dict) else {}
    io = report.get("io") if isinstance(report.get("io"), dict) else {}
    return {
        "available": bool(report.get("available")),
        "cpu_total_seconds": _number(cpu.get("total_seconds")),
        "rss_bytes": _number(memory.get("rss_bytes")),
        "peak_rss_bytes": _number(memory.get("peak_rss_bytes")),
        "virtual_bytes": _number(memory.get("virtual_bytes")),
        "threads": _number(threads.get("current"), maximum=2**31 - 1),
        "read_bytes": _number(io.get("read_bytes")),
        "write_bytes": _number(io.get("write_bytes")),
    }


def _project_core_status(report: object) -> dict[str, Any]:
    if not isinstance(report, dict):
        return {"installed": False, "ownership": "unknown"}
    capability = report.get("capability_report")
    capability = capability if isinstance(capability, dict) else {}
    service = report.get("service")
    service = service if isinstance(service, dict) else {}
    return {
        "installed": report.get("installed") is True,
        "ownership": _text(report.get("ownership"), {"manager_owned", "not_installed", "unknown"}),
        "version": _safe_version(report.get("version")),
        "architecture": _text(report.get("architecture"), {"amd64", "arm64", "x86_64", "aarch64"}),
        "capability_status": _text(capability.get("status"), {"unavailable", "unknown", "not_evaluated", "unsupported", "supported"}),
        "active_tunnel_count": _number(service.get("active_tunnel_count"), maximum=32),
        "config_ready": service.get("config_ready") is True,
        "restart_required": service.get("restart_required") is True,
    }


def _project_operations(report: object) -> dict[str, Any]:
    if (
        not isinstance(report, dict)
        or not {"sample_count", "retention_days", "items"}.issubset(report)
    ):
        return {"available": False}
    items = report.get("items") if isinstance(report.get("items"), list) else []
    latest = items[0] if items and isinstance(items[0], dict) else {}
    alerts = report.get("alerts") if isinstance(report.get("alerts"), list) else []
    events = report.get("events") if isinstance(report.get("events"), list) else []
    safe_alerts = []
    for alert in alerts[:20]:
        if not isinstance(alert, dict):
            continue
        code = _text(alert.get("code"), {
            "core_service_failed", "core_service_not_active", "host_memory_high", "core_memory_high",
        })
        if code is None:
            continue
        safe_alerts.append({
            "code": code,
            "severity": _text(alert.get("severity"), {"info", "warning", "critical"}),
            "first_seen": _number(alert.get("first_seen")),
            "last_seen": _number(alert.get("last_seen")),
            "numeric_value": _number(alert.get("numeric_value"), maximum=100),
        })
    safe_events = []
    for event in events[:MAX_EVENT_ITEMS]:
        if not isinstance(event, dict):
            continue
        code = _text(event.get("code"), {
            "core_state_changed", "core_restart_observed", "core_restart_counter_reset",
            "core_cpu_counter_reset", "host_uptime_reset", "alert_raised", "alert_cleared",
        })
        if code is None:
            continue
        safe_events.append({
            "occurred_at": _number(event.get("occurred_at")),
            "code": code,
            "severity": _text(event.get("severity"), {"info", "warning", "critical"}),
            "numeric_value": _number(event.get("numeric_value"), maximum=2**63 - 1),
        })
    return {
        "available": True,
        "sample_count": _number(report.get("sample_count"), maximum=8192),
        "retention_days": _number(report.get("retention_days"), maximum=7),
        "latest_sample": {
            "sampled_at": _number(latest.get("sampled_at")),
            "host_uptime_seconds": _number(latest.get("host_uptime_seconds")),
            "host_memory_used_percent": _number(latest.get("host_memory_used_percent"), maximum=100),
            "core_active_state": _text(
                latest.get("core_active_state"),
                {"active", "activating", "deactivating", "failed", "inactive", "reloading", "unknown"},
            ),
            "core_restart_count": _number(latest.get("core_restart_count")),
            "core_cpu_cores_used": _number(latest.get("core_cpu_cores_used"), maximum=4096),
            "core_cpu_quota_percent": _number(latest.get("core_cpu_quota_percent"), maximum=100000),
            "core_memory_usage_percent": _number(latest.get("core_memory_usage_percent"), maximum=100),
        },
        "active_alerts": safe_alerts,
        "recent_events": safe_events,
    }


def _project_tunnel_history(report: object) -> dict[str, Any]:
    if not isinstance(report, dict):
        return {"available": False, "generation_count": 0, "generations": []}
    history = report.get("history") if isinstance(report.get("history"), list) else []
    generations = []
    for item in history[:9]:
        if not isinstance(item, dict):
            continue
        mode = _text(item.get("mode"), {"single", "multi", "empty"})
        if mode is None:
            continue
        diff = item.get("diff_from_previous")
        diff_payload = None
        if isinstance(diff, dict):
            diff_payload = {
                "added_count": _number(diff.get("added_count"), maximum=32),
                "removed_count": _number(diff.get("removed_count"), maximum=32),
                "changed_count": _number(diff.get("changed_count"), maximum=32),
            }
        generations.append({
            "mode": mode,
            "current": item.get("current") is True,
            "created_at": _number(item.get("created_at")),
            "tunnel_count": _number(item.get("tunnel_count"), maximum=32),
            "node_count": _number(item.get("node_count"), maximum=8192),
            "diff_from_previous": diff_payload,
        })
    return {
        "available": True,
        "generation_count": len(generations),
        "generations": generations,
    }


def _project_audit(report: object) -> dict[str, Any]:
    if (
        not isinstance(report, dict)
        or not {"total", "retention_days", "items"}.issubset(report)
    ):
        return {"available": False, "total": 0, "counts": []}
    items = report.get("items") if isinstance(report.get("items"), list) else []
    counters: dict[tuple[str, str], int] = {}
    latest_at: int | None = None
    allowed_types = {
        "login.succeeded", "login.failed", "login.rate_limited",
    }
    for item in items[:100]:
        if not isinstance(item, dict):
            continue
        event_type = item.get("event_type")
        outcome = item.get("outcome")
        occurred_at = item.get("occurred_at")
        if (
            not isinstance(event_type, str)
            or event_type not in allowed_types
            or not isinstance(outcome, str)
            or outcome not in {"success", "failure", "blocked"}
        ):
            continue
        counters[(event_type, outcome)] = counters.get((event_type, outcome), 0) + 1
        safe_occurred_at = _number(occurred_at, maximum=2**63 - 1)
        if isinstance(safe_occurred_at, int):
            latest_at = max(latest_at or safe_occurred_at, safe_occurred_at)
    return {
        "available": True,
        "total": _number(report.get("total"), maximum=2**63 - 1),
        "retention_days": _number(report.get("retention_days"), maximum=3650),
        "latest_event_at": latest_at,
        "counts": [
            {"event_type": key[0], "outcome": key[1], "count": value}
            for key, value in sorted(counters.items())
        ],
    }


def build_diagnostics_bundle(
    *,
    app_version: str,
    generated_at: str,
    host_metrics: object,
    manager_service: object,
    core_cgroup_metrics: object,
    core_process_metrics: object,
    core_status: object,
    tunnel_report: object,
    operations_report: object,
    audit_report: object,
) -> bytes:
    """Build a bounded ZIP containing explicit allowlisted fields only."""
    document = {
        "schema_version": 1,
        "generated_at": generated_at[:40],
        "manager": {"version": app_version[:32]},
        "host": _project_host(host_metrics),
        "manager_process": _project_manager_process(host_metrics),
        "manager_owned_core": {
            "identity": _project_core_status(core_status),
            "service": _project_service(manager_service),
            "cgroup": _project_cgroup(core_cgroup_metrics),
            "main_process": _project_process_metrics(core_process_metrics),
        },
        "configuration_history": _project_tunnel_history(tunnel_report),
        "operations_history": _project_operations(operations_report),
        "administrator_audit_summary": _project_audit(audit_report),
        "limitations": [
            "The bundle contains sanitized Manager-visible snapshots, not a full system inventory.",
            "Only the exact Manager-owned WaterWall Core service is eligible for Core-specific fields.",
            "No configuration JSON, credentials, private keys, raw logs, IP addresses, socket peers, process IDs, command lines, environment variables, or private filesystem paths are included.",
            "Historical CPU and restart indicators are derived from samples collected only while Monitoring & Logs is open; gaps are not interpolated.",
            "Network reachability, application health, tunnel traffic, throughput and production readiness are not proven by this bundle.",
        ],
    }
    try:
        payload = json.dumps(
            document,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise DiagnosticBundleError("A sanitized diagnostic report could not be encoded") from None
    if len(payload) > MAX_BUNDLE_BYTES:
        raise DiagnosticBundleError("The diagnostic report exceeds its size limit")

    readme = (
        "WaterWall Manager sanitized diagnostic bundle\n"
        "==============================================\n\n"
        "This archive contains numeric operational summaries and allowlisted status metadata.\n"
        "It deliberately excludes configuration files, secrets, credentials, private keys, raw logs,\n"
        "IP addresses, socket peers, process IDs, command lines, environment variables and private paths.\n\n"
        "Metrics are point-in-time or sample-derived. They do not prove working tunnel traffic,\n"
        "application-level health, throughput, failover or production readiness.\n"
    )

    buffer = io.BytesIO()
    try:
        with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            archive.writestr("diagnostic.json", payload)
            archive.writestr("README.txt", readme)
    except (OSError, ValueError, zipfile.BadZipFile):
        raise DiagnosticBundleError("The diagnostic archive could not be assembled") from None
    result = buffer.getvalue()
    if len(result) > MAX_BUNDLE_BYTES:
        raise DiagnosticBundleError("The diagnostic archive exceeds its size limit")
    return result
