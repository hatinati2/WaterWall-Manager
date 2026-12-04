from fastapi.testclient import TestClient

from waterwall_manager import main
from waterwall_manager.core_lifecycle import CoreLifecycleError

client = TestClient(main.app)


def test_manager_core_status_returns_only_the_owned_runtime(monkeypatch) -> None:
    expected = {
        "installed": False,
        "ownership": "not_installed",
        "architecture": "amd64",
        "version": None,
        "install_path": None,
        "service": {
            "unit": "waterwall-manager-core.service",
            "load_state": "not-found",
            "active_state": "inactive",
            "sub_state": "dead",
            "enabled": False,
            "config_ready": False,
            "restart_required": False,
            "main_pid_available": False,
        },
    }
    monkeypatch.setattr(main, "get_core_status", lambda: expected)

    response = client.get("/api/core/status")

    assert response.status_code == 200
    assert response.json() == expected


def test_manager_core_install_accepts_latest_or_exact_release_only(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(main, "install_core", lambda version: calls.append(version) or {"installed": True})

    latest = client.post("/api/core/install", json={"version": "latest"})
    pinned = client.post("/api/core/install", json={"version": "v1.6.2"})
    invalid = client.post("/api/core/install", json={"version": "../Waterwall"})
    extra = client.post("/api/core/install", json={"version": "latest", "url": "https://example.invalid"})

    assert latest.status_code == 200
    assert pinned.status_code == 200
    assert invalid.status_code == 422
    assert extra.status_code == 422
    assert calls == ["latest", "v1.6.2"]


def test_manager_core_service_actions_are_allowlisted(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(main, "run_core_service_action", lambda action: calls.append(action) or {"service": action})

    started = client.post("/api/core/service/start")
    stopped = client.post("/api/core/service/stop")
    rejected = client.post("/api/core/service/exec")

    assert started.status_code == 200
    assert stopped.status_code == 200
    assert rejected.status_code == 422
    assert calls == ["start", "stop"]


def test_manager_core_errors_keep_the_helper_status_code(monkeypatch) -> None:
    def unavailable():
        raise CoreLifecycleError("Manager-owned Core config is not ready.", 409, "manager_config_required")

    monkeypatch.setattr(main, "get_core_status", unavailable)
    response = client.get("/api/core/status")

    assert response.status_code == 409
    assert response.json()["detail"] == "Manager-owned Core config is not ready."


def test_manager_core_logs_have_a_bounded_query(monkeypatch) -> None:
    monkeypatch.setattr(main, "get_core_logs", lambda lines: {"available": True, "lines": ["safe log"]})

    response = client.get("/api/core/logs?lines=100")
    invalid = client.get("/api/core/logs?lines=201")

    assert response.status_code == 200
    assert response.json()["lines"] == ["safe log"]
    assert invalid.status_code == 422
