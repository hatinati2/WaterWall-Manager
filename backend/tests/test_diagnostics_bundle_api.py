from __future__ import annotations

import json
import zipfile
from io import BytesIO

from fastapi.testclient import TestClient

from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app)


def _authenticated(monkeypatch) -> None:
    monkeypatch.setattr(manager_main.admin_auth, "auth_ready", lambda: True)
    monkeypatch.setattr(manager_main.admin_auth, "validate_session", lambda _value: True)


def test_diagnostics_endpoint_returns_secret_free_zip_for_verified_owned_core(monkeypatch, tmp_path) -> None:
    _authenticated(monkeypatch)
    tmp_path.chmod(0o700)
    monkeypatch.setattr(manager_main, "_manager_state_directory", lambda: tmp_path)
    monkeypatch.setattr(
        manager_main,
        "collect_host_metrics",
        lambda: {
            "available": True,
            "host": {
                "cpu_logical_count": 8,
                "load_average_1m_5m_15m": [0.1, 0.2, 0.3],
                "uptime_seconds": 1000,
                "memory_total_bytes": 10000,
                "memory_available_bytes": 4000,
                "memory_used_bytes": 6000,
                "memory_used_percent": 60,
            },
            "manager_process": {
                "available": True,
                "vmrss_bytes": 1024,
                "vmsize_bytes": 4096,
                "threads": 4,
                "open_file_descriptors": 20,
            },
        },
    )
    owned_service = {
        "unit": "waterwall-manager-core.service",
        "inspection_status": "read",
        "active_state": "active",
        "sub_state": "running",
        "unit_file_state": "enabled",
        "restart_count": 2,
        "restart_policy": {"mode": "on-failure", "delay": "250ms"},
        "last_exit": {"result": "success", "status": 0},
        "binary_path": "/private/bin/Waterwall",
        "config_path": "/private/config/nodes.json",
        "control_group": "/system.slice/waterwall-manager-core.service",
        "description": "Never export this arbitrary description",
        "hardening": {
            "available": True,
            "checked_count": 8,
            "enabled_count": 6,
            "disabled_count": 2,
            "protect_system": "strict",
            "protect_home": "read-only",
        },
    }
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {"services": [owned_service]},
    )
    cgroup_calls: list[str] = []
    monkeypatch.setattr(
        manager_main,
        "collect_service_cgroup_metrics",
        lambda value: cgroup_calls.append(value) or {
            "available": True,
            "cpu": {"usage_usec": 1234, "quota_cores": 2.0, "period_usec": 100000, "quota_available": True},
            "memory": {"current_bytes": 1024, "peak_bytes": 2048, "limit_bytes": 4096, "usage_percent": 25, "available": True},
            "processes": {"current": 3, "limit": 20},
        },
    )
    monkeypatch.setattr(
        manager_main,
        "resolve_waterwall_service_main_pid",
        lambda unit: (1234, None, unit == "waterwall-manager-core.service"),
    )
    monkeypatch.setattr(
        manager_main,
        "collect_service_process_metrics",
        lambda pid, **kwargs: {
            "available": True,
            "cpu": {"total_seconds": 12},
            "memory": {"rss_bytes": 2048, "peak_rss_bytes": 4096, "virtual_bytes": 8192},
            "threads": {"current": 4},
            "io": {"read_bytes": 100, "write_bytes": 200},
            "pid": pid,
            "command": "private command",
        },
    )
    monkeypatch.setattr(
        manager_main,
        "get_core_status",
        lambda: {
            "installed": True,
            "ownership": "manager_owned",
            "architecture": "amd64",
            "version": "v1.6.3",
            "install_path": "/private/core/current",
            "capability_report": {"status": "supported"},
            "service": {"config_ready": True, "active_tunnel_count": 2, "restart_required": False},
        },
    )
    monkeypatch.setattr(
        manager_main,
        "list_core_tunnels",
        lambda: {
            "mode": "multi",
            "items": [],
            "total": 0,
            "history": [{
                "mode": "multi",
                "current": True,
                "created_at": 1800000000,
                "tunnel_count": 2,
                "node_count": 8,
                "diff_from_previous": {"added_count": 1, "removed_count": 0, "changed_count": 0},
            }],
        },
    )
    monkeypatch.setattr(
        manager_main,
        "list_operations_history",
        lambda *_args, **_kwargs: {
            "sample_count": 5,
            "retention_days": 7,
            "items": [{
                "sampled_at": 1800000015,
                "host_uptime_seconds": 1000,
                "host_memory_used_percent": 60,
                "core_active_state": "active",
                "core_restart_count": 2,
                "core_cpu_cores_used": 0.5,
                "core_cpu_quota_percent": 25,
                "core_memory_usage_percent": 20,
            }],
            "alerts": [],
            "events": [],
        },
    )
    monkeypatch.setattr(
        manager_main,
        "list_audit_events",
        lambda *_args, **_kwargs: {
            "total": 2,
            "retention_days": 90,
            "items": [{
                "event_type": "login.failed",
                "outcome": "failure",
                "occurred_at": 1800000015,
                "client_ref": "do-not-export-address-ref",
            }],
        },
    )

    response = client.get("/api/diagnostics/bundle")

    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/zip"
    assert cgroup_calls == ["/system.slice/waterwall-manager-core.service"]
    with zipfile.ZipFile(BytesIO(response.content)) as archive:
        assert set(archive.namelist()) == {"diagnostic.json", "README.txt"}
        raw = archive.read("diagnostic.json")
        document = json.loads(raw)
    for forbidden in (
        "/private/", "Never export", "do-not-export-address-ref",
        "private command", '"pid"', "install_path",
    ):
        assert forbidden.encode() not in raw
    assert document["manager_owned_core"]["identity"]["version"] == "v1.6.3"
    assert document["manager_owned_core"]["service"]["restart_count"] == 2


def test_diagnostics_endpoint_does_not_inspect_unowned_service_or_process(monkeypatch, tmp_path) -> None:
    _authenticated(monkeypatch)
    tmp_path.chmod(0o700)
    monkeypatch.setattr(manager_main, "_manager_state_directory", lambda: tmp_path)
    monkeypatch.setattr(manager_main, "collect_host_metrics", lambda: {"available": False})
    monkeypatch.setattr(manager_main, "discover_manager_core_service", lambda: {"services": []})
    monkeypatch.setattr(
        manager_main,
        "collect_service_cgroup_metrics",
        lambda *_: (_ for _ in ()).throw(AssertionError("No unowned cgroup may be read")),
    )
    monkeypatch.setattr(
        manager_main,
        "resolve_waterwall_service_main_pid",
        lambda *_: (_ for _ in ()).throw(AssertionError("No unowned PID may be queried")),
    )
    monkeypatch.setattr(manager_main, "get_core_status", lambda: {"installed": False, "ownership": "not_installed"})
    monkeypatch.setattr(manager_main, "list_core_tunnels", lambda: {"mode": "empty", "items": [], "total": 0})
    monkeypatch.setattr(manager_main, "list_operations_history", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(manager_main, "list_audit_events", lambda *_args, **_kwargs: {})

    response = client.get("/api/diagnostics/bundle")

    assert response.status_code == 200, response.text
    with zipfile.ZipFile(BytesIO(response.content)) as archive:
        document = json.loads(archive.read("diagnostic.json"))
    assert document["manager_owned_core"]["service"]["available"] is False
    assert document["manager_owned_core"]["identity"]["installed"] is False



def test_diagnostics_endpoint_degrades_safely_when_dependencies_fail_and_foreign_service_is_seen(
    monkeypatch,
    tmp_path,
) -> None:
    _authenticated(monkeypatch)
    tmp_path.chmod(0o700)
    monkeypatch.setattr(manager_main, "_manager_state_directory", lambda: tmp_path)
    monkeypatch.setattr(manager_main, "collect_host_metrics", lambda: {"available": False})
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {
            "services": [{
                "unit": "waterwall-foreign.service",
                "inspection_status": "read",
                "control_group": "/system.slice/waterwall-foreign.service",
                "description": "foreign-service-secret",
            }],
        },
    )
    monkeypatch.setattr(
        manager_main,
        "collect_service_cgroup_metrics",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("A foreign service cgroup must never be inspected")
        ),
    )
    monkeypatch.setattr(
        manager_main,
        "resolve_waterwall_service_main_pid",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("A foreign service PID must never be queried")
        ),
    )

    def unavailable_core_status():
        raise manager_main.CoreLifecycleError("private core status details")

    def unavailable_tunnels():
        raise manager_main.CoreLifecycleError("private tunnel history details")

    def unavailable_operations(*_args, **_kwargs):
        raise manager_main.OperationsHistoryError("private operations database details")

    def unavailable_audit(*_args, **_kwargs):
        raise manager_main.SecurityStoreError("private audit database details")

    monkeypatch.setattr(manager_main, "get_core_status", unavailable_core_status)
    monkeypatch.setattr(manager_main, "list_core_tunnels", unavailable_tunnels)
    monkeypatch.setattr(manager_main, "list_operations_history", unavailable_operations)
    monkeypatch.setattr(manager_main, "list_audit_events", unavailable_audit)

    response = client.get("/api/diagnostics/bundle")

    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(BytesIO(response.content)) as archive:
        document = json.loads(archive.read("diagnostic.json"))
        readme = archive.read("README.txt")
    assert document["manager_owned_core"]["identity"]["ownership"] == "unknown"
    assert document["manager_owned_core"]["service"]["available"] is False
    assert document["configuration_history"]["generation_count"] == 0
    assert document["operations_history"]["available"] is False
    assert document["administrator_audit_summary"]["available"] is False
    exported = json.dumps(document) + readme.decode("utf-8")
    for secret in (
        "foreign-service-secret",
        "/system.slice/waterwall-foreign.service",
        "private core status details",
        "private tunnel history details",
        "private operations database details",
        "private audit database details",
    ):
        assert secret not in exported
