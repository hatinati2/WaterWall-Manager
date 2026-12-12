from __future__ import annotations

from fastapi.testclient import TestClient

from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app)


def _authenticated_api(monkeypatch, database_path) -> None:
    monkeypatch.setattr(manager_main.admin_auth, "auth_ready", lambda: True)
    monkeypatch.setattr(manager_main.admin_auth, "validate_session", lambda _value: True)
    monkeypatch.setattr(manager_main.admin_auth, "csrf_valid", lambda _cookie, _header: True)
    monkeypatch.setattr(manager_main, "_runtime_evidence_database_path", lambda: database_path)


def test_legacy_runtime_validation_route_is_disabled_and_does_not_create_evidence(tmp_path, monkeypatch) -> None:
    tmp_path.chmod(0o700)
    database = tmp_path / "runtime-evidence.sqlite3"
    _authenticated_api(monkeypatch, database)

    response = client.post(
        "/api/runtime/validate-pair",
        json={"client_config": {"nodes": []}, "server_config": {"nodes": []}},
    )

    assert response.status_code == 410
    assert "disabled by the project owner's policy" in response.json()["detail"]
    assert not database.exists()


def test_runtime_evidence_history_remains_read_only_and_lists_existing_store(tmp_path, monkeypatch) -> None:
    tmp_path.chmod(0o700)
    database = tmp_path / "runtime-evidence.sqlite3"
    _authenticated_api(monkeypatch, database)

    listed = client.get("/api/runtime/evidence", params={"limit": 10})
    assert listed.status_code == 200
    assert listed.json()["total"] == 0


def test_runtime_evidence_api_rejects_invalid_build_filter(monkeypatch, tmp_path) -> None:
    tmp_path.chmod(0o700)
    _authenticated_api(monkeypatch, tmp_path / "runtime-evidence.sqlite3")
    response = client.get("/api/runtime/evidence", params={"binary_sha256": "not-a-sha"})
    assert response.status_code == 422
