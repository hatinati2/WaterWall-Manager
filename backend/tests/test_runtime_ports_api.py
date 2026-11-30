from __future__ import annotations

from fastapi.testclient import TestClient

from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app)


def test_port_observation_api_uses_only_discovered_service_metadata(monkeypatch) -> None:
    service = {
        "unit": "waterwall.service",
        "inspection_status": "read",
        "config_path": "/etc/waterwall/core.json",
        "working_directory": "/opt/waterwall",
    }
    config_report = {"unit": "waterwall.service", "available": True, "files": []}
    expected = {
        "unit": "waterwall.service",
        "status": "no_listener_ports",
        "available": True,
        "read_only": True,
        "owner_attribution": "not_attempted",
        "listeners": [],
    }
    received: list[dict] = []

    monkeypatch.setattr(
        manager_main,
        "discover_waterwall_services",
        lambda: {"services": [service]},
    )

    def fake_inspector(selected: dict) -> dict:
        received.append(selected)
        return config_report

    monkeypatch.setattr(manager_main, "inspect_service_config", fake_inspector)
    monkeypatch.setattr(manager_main, "observe_listener_ports", lambda report: expected)

    response = client.get(
        "/api/runtime/services/ports",
        params={"unit": "waterwall.service", "config_path": "/etc/shadow", "port": "22"},
    )

    assert response.status_code == 200
    assert response.json() == expected
    assert received == [service]


def test_port_observation_api_rejects_path_like_unit_before_discovery(monkeypatch) -> None:
    monkeypatch.setattr(
        manager_main,
        "discover_waterwall_services",
        lambda: (_ for _ in ()).throw(AssertionError("discovery must not run")),
    )

    response = client.get(
        "/api/runtime/services/ports",
        params={"unit": "../../etc/shadow"},
    )

    assert response.status_code == 400


def test_port_observation_api_rejects_undiscovered_services(monkeypatch) -> None:
    monkeypatch.setattr(
        manager_main,
        "discover_waterwall_services",
        lambda: {
            "services": [
                {
                    "unit": "waterwall.service",
                    "inspection_status": "unavailable",
                    "config_path": "/etc/shadow",
                }
            ]
        },
    )
    monkeypatch.setattr(
        manager_main,
        "inspect_service_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("config must not be read")),
    )
    monkeypatch.setattr(
        manager_main,
        "observe_listener_ports",
        lambda *_: (_ for _ in ()).throw(AssertionError("observer must not run")),
    )

    response = client.get(
        "/api/runtime/services/ports",
        params={"unit": "waterwall.service"},
    )

    assert response.status_code == 404


def test_port_observation_api_rejects_undiscovered_services(monkeypatch) -> None:
    monkeypatch.setattr(
        manager_main,
        "discover_waterwall_services",
        lambda: {
            "services": [
                {
                    "unit": "waterwall.service",
                    "inspection_status": "unavailable",
                    "config_path": "/etc/shadow",
                }
            ]
        },
    )
    monkeypatch.setattr(
        manager_main,
        "inspect_service_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("config must not be read")),
    )
    monkeypatch.setattr(
        manager_main,
        "observe_listener_ports",
        lambda *_: (_ for _ in ()).throw(AssertionError("observer must not run")),
    )

    response = client.get(
        "/api/runtime/services/ports",
        params={"unit": "waterwall.service"},
    )

    assert response.status_code == 404
