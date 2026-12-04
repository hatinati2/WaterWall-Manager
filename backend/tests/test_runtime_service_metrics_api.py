from __future__ import annotations

from fastapi.testclient import TestClient

from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app)


def test_service_metrics_api_uses_freshly_discovered_control_group(monkeypatch) -> None:
    service = {
        "unit": "waterwall-manager-core.service",
        "inspection_status": "read",
        "control_group": "/system.slice/waterwall-manager-core.service",
    }
    received: list[str | None] = []
    expected = {
        "status": "complete",
        "available": True,
        "read_only": True,
        "cgroup_version": "v2",
        "cpu": {"usage_usec": 1200},
        "memory": {"current_bytes": 2048},
        "processes": {"current": 3},
    }

    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {"services": [service]},
    )

    def fake_metrics(control_group: str | None) -> dict:
        received.append(control_group)
        return expected

    monkeypatch.setattr(manager_main, "collect_service_cgroup_metrics", fake_metrics)

    response = client.get(
        "/api/runtime/services/metrics",
        params={
            "unit": "waterwall-manager-core.service",
            "control_group": "/../../etc",
        },
    )

    assert response.status_code == 200
    assert response.json() == expected
    assert received == ["/system.slice/waterwall-manager-core.service"]


def test_service_metrics_api_rejects_path_like_unit_before_discovery(monkeypatch) -> None:
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: (_ for _ in ()).throw(AssertionError("discovery must not run")),
    )

    response = client.get(
        "/api/runtime/services/metrics",
        params={"unit": "../../etc/shadow"},
    )

    assert response.status_code == 400


def test_service_metrics_api_refuses_undiscovered_services(monkeypatch) -> None:
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {
            "services": [
                {
                    "unit": "waterwall-manager-core.service",
                    "inspection_status": "unavailable",
                    "control_group": "/system.slice/waterwall-manager-core.service",
                }
            ]
        },
    )
    monkeypatch.setattr(
        manager_main,
        "collect_service_cgroup_metrics",
        lambda *_: (_ for _ in ()).throw(AssertionError("cgroup must not be read")),
    )

    response = client.get(
        "/api/runtime/services/metrics",
        params={"unit": "waterwall-manager-core.service"},
    )

    assert response.status_code == 404


def test_service_metrics_api_returns_unavailable_if_discovered_unit_has_no_cgroup(
    monkeypatch,
) -> None:
    service = {
        "unit": "waterwall-manager-core.service",
        "inspection_status": "read",
        "control_group": None,
    }
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {"services": [service]},
    )
    monkeypatch.setattr(
        manager_main,
        "collect_service_cgroup_metrics",
        lambda control_group: {
            "status": "unavailable",
            "available": False,
            "read_only": True,
            "reason": "missing cgroup",
        }
        if control_group is None
        else {},
    )

    response = client.get(
        "/api/runtime/services/metrics",
        params={"unit": "waterwall-manager-core.service"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "unavailable"


def test_service_metrics_api_does_not_accept_control_group_from_browser(monkeypatch) -> None:
    service = {
        "unit": "waterwall-manager-core.service",
        "inspection_status": "read",
        "control_group": "/system.slice/waterwall-manager-core.service",
    }
    received: list[str | None] = []
    monkeypatch.setattr(manager_main, "discover_manager_core_service", lambda: {"services": [service]})
    monkeypatch.setattr(
        manager_main,
        "collect_service_cgroup_metrics",
        lambda control_group: received.append(control_group) or {"status": "unavailable"},
    )

    response = client.get(
        "/api/runtime/services/metrics",
        params={"unit": "waterwall-manager-core.service", "control_group": "/"},
    )

    assert response.status_code == 200
    assert received == ["/system.slice/waterwall-manager-core.service"]
