from __future__ import annotations

from fastapi.testclient import TestClient

from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app)


def test_config_inspection_api_uses_only_freshly_discovered_service_metadata(
    monkeypatch,
) -> None:
    discovered_service = {
        "unit": "waterwall.service",
        "inspection_status": "read",
        "config_path": "/etc/waterwall/core.json",
        "working_directory": "/opt/waterwall",
    }
    received: list[dict] = []
    expected = {
        "unit": "waterwall.service",
        "status": "inspected",
        "read_only": True,
        "secrets_redacted": True,
    }

    monkeypatch.setattr(
        manager_main,
        "discover_waterwall_services",
        lambda: {"status": "found", "services": [discovered_service]},
    )

    def fake_inspector(service: dict) -> dict:
        received.append(service)
        return expected

    monkeypatch.setattr(manager_main, "inspect_service_config", fake_inspector)

    response = client.get(
        "/api/runtime/services/config",
        params={"unit": "waterwall.service", "config_path": "/etc/shadow"},
    )

    assert response.status_code == 200
    assert response.json() == expected
    assert received == [discovered_service]


def test_config_inspection_api_rejects_path_like_unit_before_discovery(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        manager_main,
        "discover_waterwall_services",
        lambda: (_ for _ in ()).throw(AssertionError("discovery must not run")),
    )

    response = client.get(
        "/api/runtime/services/config",
        params={"unit": "../../etc/shadow"},
    )

    assert response.status_code == 400


def test_config_inspection_api_does_not_inspect_unknown_or_unreadable_units(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        manager_main,
        "discover_waterwall_services",
        lambda: {
            "status": "found",
            "services": [
                {
                    "unit": "waterwall.service",
                    "inspection_status": "unavailable",
                    "config_path": "/etc/shadow",
                }
            ],
        },
    )
    monkeypatch.setattr(
        manager_main,
        "inspect_service_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("inspector must not run")),
    )

    response = client.get(
        "/api/runtime/services/config",
        params={"unit": "waterwall.service"},
    )

    assert response.status_code == 404
