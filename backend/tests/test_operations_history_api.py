from __future__ import annotations

import sqlite3

from fastapi.testclient import TestClient

from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app)


def _authenticated_api(monkeypatch, database_path) -> None:
    monkeypatch.setattr(manager_main.admin_auth, "auth_ready", lambda: True)
    monkeypatch.setattr(manager_main.admin_auth, "validate_session", lambda _value: True)
    monkeypatch.setattr(manager_main.admin_auth, "csrf_valid", lambda _cookie, _header: True)
    monkeypatch.setattr(manager_main, "_operations_history_database_path", lambda: database_path)


def test_operations_sample_uses_only_exact_manager_owned_core_and_returns_alerts(tmp_path, monkeypatch) -> None:
    tmp_path.chmod(0o700)
    database = tmp_path / "operations.sqlite3"
    _authenticated_api(monkeypatch, database)
    monkeypatch.setattr(
        manager_main,
        "collect_host_metrics",
        lambda: {"host": {"uptime_seconds": 1000, "memory_used_percent": 45}},
    )
    discovered = {
        "services": [
            {
                "unit": "waterwall-manager-core.service",
                "inspection_status": "read",
                "active_state": "active",
                "restart_count": 4,
                "control_group": "/system.slice/waterwall-manager-core.service",
            },
            {
                "unit": "another-waterwall.service",
                "inspection_status": "read",
                "active_state": "failed",
                "restart_count": 99,
                "control_group": "/system.slice/another-waterwall.service",
            },
        ]
    }
    monkeypatch.setattr(manager_main, "discover_manager_core_service", lambda: discovered)
    observed: list[str | None] = []

    def fake_cgroup(control_group):
        observed.append(control_group)
        return {
            "cpu": {"usage_usec": 2_000_000, "quota_cores": 2.0},
            "memory": {"usage_percent": 30.0, "current_bytes": 2048},
        }

    monkeypatch.setattr(manager_main, "collect_service_cgroup_metrics", fake_cgroup)
    response = client.post("/api/runtime/operations/sample")
    assert response.status_code == 200
    assert response.json()["sample_count"] == 1
    assert observed == ["/system.slice/waterwall-manager-core.service"]
    assert response.json()["items"][0]["core_cpu_cores_used"] is None


def test_operations_sample_does_not_inspect_unverified_or_unmanaged_services(tmp_path, monkeypatch) -> None:
    tmp_path.chmod(0o700)
    database = tmp_path / "operations.sqlite3"
    _authenticated_api(monkeypatch, database)
    monkeypatch.setattr(
        manager_main,
        "collect_host_metrics",
        lambda: {"host": {"uptime_seconds": 1000, "memory_used_percent": 20}},
    )
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {
            "services": [
                {
                    "unit": "waterwall-manager-core.service",
                    "inspection_status": "unavailable",
                    "active_state": "failed",
                    "restart_count": 50,
                    "control_group": "/etc/should-not-be-read",
                },
                {
                    "unit": "manual-waterwall.service",
                    "inspection_status": "read",
                    "active_state": "active",
                    "restart_count": 3,
                    "control_group": "/system.slice/manual-waterwall.service",
                },
            ]
        },
    )
    monkeypatch.setattr(
        manager_main,
        "collect_service_cgroup_metrics",
        lambda *_: (_ for _ in ()).throw(AssertionError("Unverified service cgroup must not be inspected")),
    )

    response = client.post("/api/runtime/operations/sample")
    assert response.status_code == 200
    assert response.json()["items"][0]["core_active_state"] is None
    assert response.json()["alerts"] == []


def test_operations_history_api_lists_persisted_samples(tmp_path, monkeypatch) -> None:
    tmp_path.chmod(0o700)
    database = tmp_path / "operations.sqlite3"
    _authenticated_api(monkeypatch, database)
    monkeypatch.setattr(
        manager_main,
        "collect_host_metrics",
        lambda: {"host": {"uptime_seconds": 10, "memory_used_percent": 15}},
    )
    monkeypatch.setattr(manager_main, "discover_manager_core_service", lambda: {"services": []})

    sampled = client.post("/api/runtime/operations/sample", params={"history_limit": 5})
    listed = client.get("/api/runtime/operations/history", params={"limit": 5})
    assert sampled.status_code == 200
    assert listed.status_code == 200
    assert listed.json()["sample_count"] == 1
    assert listed.json()["items"][0]["host_memory_used_percent"] == 15



def test_operations_sample_api_rejects_oversized_numeric_value_safely(tmp_path, monkeypatch) -> None:
    tmp_path.chmod(0o700)
    database = tmp_path / "operations.sqlite3"
    _authenticated_api(monkeypatch, database)
    monkeypatch.setattr(
        manager_main,
        "collect_host_metrics",
        lambda: {"host": {"uptime_seconds": 1000, "memory_used_percent": 10**10000}},
    )
    monkeypatch.setattr(manager_main, "discover_manager_core_service", lambda: {"services": []})

    response = client.post("/api/runtime/operations/sample")

    assert response.status_code == 400
    assert response.json()["detail"] == "Operational history sample is invalid."
    assert not database.exists()



def test_operations_history_api_returns_sanitized_unavailable_for_corrupt_database(
    tmp_path,
    monkeypatch,
) -> None:
    tmp_path.chmod(0o700)
    database = tmp_path / "operations.sqlite3"
    _authenticated_api(monkeypatch, database)
    monkeypatch.setattr(
        manager_main,
        "collect_host_metrics",
        lambda: {"host": {"uptime_seconds": 10, "memory_used_percent": 15}},
    )
    monkeypatch.setattr(manager_main, "discover_manager_core_service", lambda: {"services": []})

    sampled = client.post("/api/runtime/operations/sample")
    assert sampled.status_code == 200
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE operations_samples SET host_memory_used_percent = ?",
            ("private-api-history-sentinel",),
        )

    response = client.get("/api/runtime/operations/history")

    assert response.status_code == 503
    assert response.json()["detail"] == "Private operational history is unavailable."
    assert "private-api-history-sentinel" not in response.text
