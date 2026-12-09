from __future__ import annotations

from fastapi.testclient import TestClient

from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app)


def _fingerprinted_result() -> dict:
    return {
        "status": "startup_window_passed",
        "available": True,
        "core_build_fingerprint": {
            "algorithm": "sha256",
            "binary_sha256": "d" * 64,
            "waterwall_version": "1.46.96",
            "platform": {
                "system": "Linux",
                "machine": "x86_64",
                "python_platform": "linux",
            },
        },
        "capability_probe": {
            "status": "graph_startup_observed",
            "endpoints": {
                "client": {
                    "startup_status": "startup_window_passed",
                    "graph_startup_observed": True,
                    "node_types_truncated": False,
                    "node_type_evidence": [{
                        "node_type": "TcpListener",
                        "status": "observed_in_combined_graph_startup",
                        "method": "combined_graph_startup",
                        "independently_validated": False,
                    }],
                },
                "server": {
                    "startup_status": "startup_window_passed",
                    "graph_startup_observed": True,
                    "node_types_truncated": False,
                    "node_type_evidence": [{
                        "node_type": "TcpConnector",
                        "status": "observed_in_combined_graph_startup",
                        "method": "combined_graph_startup",
                        "independently_validated": False,
                    }],
                },
            },
        },
    }


def _authenticated_api(monkeypatch, database_path) -> None:
    monkeypatch.setattr(manager_main.admin_auth, "auth_ready", lambda: True)
    monkeypatch.setattr(manager_main.admin_auth, "validate_session", lambda _value: True)
    monkeypatch.setattr(manager_main.admin_auth, "csrf_valid", lambda _cookie, _header: True)
    monkeypatch.setattr(manager_main, "_runtime_evidence_database_path", lambda: database_path)


def test_runtime_validation_api_records_sanitized_history_and_lists_by_core_build(tmp_path, monkeypatch) -> None:
    tmp_path.chmod(0o700)
    database = tmp_path / "runtime-evidence.sqlite3"
    _authenticated_api(monkeypatch, database)
    monkeypatch.setattr(manager_main, "validate_runtime_pair", lambda _body: _fingerprinted_result())

    response = client.post(
        "/api/runtime/validate-pair",
        json={
            "client_config": {"name": "client", "nodes": [{"type": "TcpListener"}]},
            "server_config": {"name": "server", "nodes": [{"type": "TcpConnector"}]},
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["evidence_history"]["stored"] is True
    assert payload["evidence_history"]["evidence_id"]

    listed = client.get("/api/runtime/evidence", params={"limit": 10, "binary_sha256": "d" * 64})
    assert listed.status_code == 200
    history = listed.json()
    assert history["total"] == 1
    assert history["items"][0]["core_build_fingerprint"]["binary_sha256"] == "d" * 64
    assert history["items"][0]["endpoints"]["client"]["node_type_evidence"][0]["independently_validated"] is False
    assert "settings" not in history["items"][0]
    assert "client_config" not in history["items"][0]


def test_runtime_validation_api_does_not_store_results_without_stable_fingerprint(monkeypatch, tmp_path) -> None:
    tmp_path.chmod(0o700)
    database = tmp_path / "runtime-evidence.sqlite3"
    _authenticated_api(monkeypatch, database)
    monkeypatch.setattr(
        manager_main,
        "validate_runtime_pair",
        lambda _body: {"status": "runtime_fingerprint_unavailable", "available": False, "reason": "No stable build identity."},
    )
    response = client.post(
        "/api/runtime/validate-pair",
        json={"client_config": {"nodes": []}, "server_config": {"nodes": []}},
    )
    assert response.status_code == 200
    assert response.json()["evidence_history"]["stored"] is False
    listed = client.get("/api/runtime/evidence")
    assert listed.status_code == 200
    assert listed.json()["total"] == 0


def test_runtime_validation_keeps_result_when_state_directory_is_unavailable(monkeypatch) -> None:
    monkeypatch.setattr(manager_main.admin_auth, "auth_ready", lambda: True)
    monkeypatch.setattr(manager_main.admin_auth, "validate_session", lambda _value: True)
    monkeypatch.setattr(manager_main.admin_auth, "csrf_valid", lambda _cookie, _header: True)
    monkeypatch.setattr(
        manager_main,
        "_runtime_evidence_database_path",
        lambda: (_ for _ in ()).throw(manager_main.HTTPException(status_code=503, detail="state unavailable")),
    )
    monkeypatch.setattr(manager_main, "validate_runtime_pair", lambda _body: _fingerprinted_result())

    response = client.post(
        "/api/runtime/validate-pair",
        json={"client_config": {"nodes": []}, "server_config": {"nodes": []}},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "startup_window_passed"
    assert response.json()["evidence_history"]["stored"] is False
    assert "could not be saved" in response.json()["evidence_history"]["message"]


def test_runtime_evidence_api_rejects_invalid_build_filter(monkeypatch, tmp_path) -> None:
    tmp_path.chmod(0o700)
    _authenticated_api(monkeypatch, tmp_path / "runtime-evidence.sqlite3")
    response = client.get("/api/runtime/evidence", params={"binary_sha256": "not-a-sha"})
    assert response.status_code == 422
