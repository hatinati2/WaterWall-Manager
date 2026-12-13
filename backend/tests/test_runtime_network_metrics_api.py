from __future__ import annotations

from fastapi.testclient import TestClient

from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app)


def test_network_metrics_sample_api_uses_only_manager_private_history_path(monkeypatch) -> None:
    expected_path = "/private/manager-state/network-metrics.sqlite3"
    received: list[tuple[str, int]] = []
    expected = {
        "status": "complete",
        "available": True,
        "history_persisted": True,
        "interfaces": [],
        "history": [],
        "history_count": 1,
    }

    monkeypatch.setattr(
        manager_main,
        "_network_metrics_database_path",
        lambda: expected_path,
    )

    def fake_collect(path: str, *, history_limit: int) -> dict:
        received.append((path, history_limit))
        return expected

    monkeypatch.setattr(manager_main, "collect_network_metrics", fake_collect)

    response = client.post(
        "/api/runtime/network-metrics/sample",
        params={"history_limit": 12},
    )

    assert response.status_code == 200
    assert response.json() == expected
    assert received == [(expected_path, 12)]


def test_network_metrics_sample_api_rejects_out_of_range_history_limit(monkeypatch) -> None:
    monkeypatch.setattr(
        manager_main,
        "collect_network_metrics",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("collector must not run for an invalid limit")
        ),
    )

    response = client.post(
        "/api/runtime/network-metrics/sample",
        params={"history_limit": 121},
    )

    assert response.status_code == 422


def test_network_metrics_sample_api_reports_private_history_unavailable(monkeypatch) -> None:
    monkeypatch.setattr(
        manager_main,
        "_network_metrics_database_path",
        lambda: "/private/manager-state/network-metrics.sqlite3",
    )
    monkeypatch.setattr(
        manager_main,
        "collect_network_metrics",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            manager_main.NetworkMetricsUnavailable("private history missing")
        ),
    )

    response = client.post("/api/runtime/network-metrics/sample")

    assert response.status_code == 503
    assert response.json()["detail"] == "Private network metrics history is unavailable."


def test_network_metrics_sample_api_returns_bad_request_for_invalid_sample(monkeypatch) -> None:
    monkeypatch.setattr(
        manager_main,
        "_network_metrics_database_path",
        lambda: "/private/manager-state/network-metrics.sqlite3",
    )
    monkeypatch.setattr(
        manager_main,
        "collect_network_metrics",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            manager_main.NetworkMetricsInvalid("invalid sample")
        ),
    )

    response = client.post("/api/runtime/network-metrics/sample")

    assert response.status_code == 400
    assert response.json()["detail"] == "Network metrics sample request is invalid."
