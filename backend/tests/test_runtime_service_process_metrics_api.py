from __future__ import annotations

from fastapi.testclient import TestClient

from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app)


def test_process_metrics_api_uses_only_server_resolved_main_pid(monkeypatch) -> None:
    resolved: list[str] = []
    collected: list[tuple[int | None, str | None]] = []
    expected = {
        "status": "complete",
        "available": True,
        "read_only": True,
        "scope": "systemd MainPID only",
        "cpu": {"total_seconds": 1.5},
        "memory": {"rss_bytes": 4096},
        "threads": {"current": 3},
        "io": {"read_bytes": 100, "write_bytes": 50},
    }

    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {"services": [{"unit": "waterwall-manager-core.service", "inspection_status": "read"}]},
    )
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {"services": [{"unit": "waterwall-manager-core.service", "inspection_status": "read"}]},
    )
    monkeypatch.setattr(
        manager_main,
        "resolve_waterwall_service_main_pid",
        lambda unit: resolved.append(unit) or (4321, None, True),
    )

    def fake_collect(pid: int | None, *, unavailable_reason: str | None = None) -> dict:
        collected.append((pid, unavailable_reason))
        return expected

    monkeypatch.setattr(
        manager_main,
        "collect_service_process_metrics",
        fake_collect,
    )

    response = client.get(
        "/api/runtime/services/process-metrics",
        params={"unit": "waterwall-manager-core.service", "pid": "9999"},
    )

    assert response.status_code == 200
    assert response.json() == expected
    assert resolved == ["waterwall-manager-core.service"]
    assert collected == [(4321, None)]
    assert "pid" not in response.json()
    assert "4321" not in response.text


def test_process_metrics_api_rejects_invalid_unit_before_systemd(monkeypatch) -> None:
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {"services": [{"unit": "waterwall-manager-core.service", "inspection_status": "read"}]},
    )
    monkeypatch.setattr(
        manager_main,
        "resolve_waterwall_service_main_pid",
        lambda *_: (_ for _ in ()).throw(AssertionError("systemd must not run")),
    )

    response = client.get(
        "/api/runtime/services/process-metrics",
        params={"unit": "../../etc/shadow"},
    )

    assert response.status_code == 400


def test_process_metrics_api_refuses_unverified_non_waterwall_services(monkeypatch) -> None:
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {"services": [{"unit": "waterwall-manager-core.service", "inspection_status": "read"}]},
    )
    monkeypatch.setattr(
        manager_main,
        "resolve_waterwall_service_main_pid",
        lambda _unit: (None, "not WaterWall", False),
    )
    monkeypatch.setattr(
        manager_main,
        "collect_service_process_metrics",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("procfs must not be read for unverified units")
        ),
    )

    response = client.get(
        "/api/runtime/services/process-metrics",
        params={"unit": "sshd.service"},
    )

    assert response.status_code == 404
    assert "pid" not in response.text


def test_process_metrics_api_returns_unavailable_for_verified_service_without_main_pid(
    monkeypatch,
) -> None:
    collected: list[tuple[int | None, str | None]] = []
    expected = {
        "status": "unavailable",
        "available": False,
        "read_only": True,
        "reason": "The WaterWall service has no active main process.",
    }
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: {"services": [{"unit": "waterwall-manager-core.service", "inspection_status": "read"}]},
    )
    monkeypatch.setattr(
        manager_main,
        "resolve_waterwall_service_main_pid",
        lambda _unit: (
            None,
            "The WaterWall service has no active main process.",
            True,
        ),
    )

    def fake_collect(pid: int | None, *, unavailable_reason: str | None = None) -> dict:
        collected.append((pid, unavailable_reason))
        return expected

    monkeypatch.setattr(
        manager_main,
        "collect_service_process_metrics",
        fake_collect,
    )

    response = client.get(
        "/api/runtime/services/process-metrics",
        params={"unit": "waterwall-manager-core.service"},
    )

    assert response.status_code == 200
    assert response.json() == expected
    assert collected == [(None, "The WaterWall service has no active main process.")]
