from __future__ import annotations

import re

from fastapi.testclient import TestClient

import waterwall_manager.main as main_module
from waterwall_manager.main import app

client = TestClient(app)


def _design(secret: str) -> dict:
    return {
        "format": "WWM-ADVANCED-GRAPH",
        "version": 1,
        "endpoints": {
            "client": {"id": "local-client", "label": "Local Client"},
            "server": {"id": "remote-server", "label": "Remote Server"},
        },
        "client_config": {
            "name": "client-draft",
            "author": "waterwall-manager",
            "config-version": 1,
            "nodes": [{
                "name": "client-entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 1080},
                "next": "client-exit",
            }, {
                "name": "client-exit",
                "type": "EncryptionClient",
                "settings": {"password": secret},
            }],
        },
        "server_config": {
            "name": "server-draft",
            "author": "waterwall-manager",
            "config-version": 1,
            "nodes": [{
                "name": "server-entry",
                "type": "TcpListener",
                "settings": {"address": "0.0.0.0", "port": 9443},
                "next": "server-exit",
            }, {
                "name": "server-exit",
                "type": "EncryptionServer",
                "settings": {"password": secret},
            }],
        },
        "pairs": [{"client_node": "client-exit", "server_node": "server-exit"}],
    }


def _configure_state(monkeypatch, tmp_path):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))


def test_tunnel_draft_api_saves_lists_and_loads_multiple_designs(monkeypatch, tmp_path):
    _configure_state(monkeypatch, tmp_path)

    first = client.post("/api/tunnels", json={
        "name": "Telegram tunnel",
        "local_role": "server",
        "design": _design("secret-one"),
    })
    second = client.post("/api/tunnels", json={
        "name": "Web tunnel",
        "local_role": "client",
        "design": _design("secret-two"),
    })

    assert first.status_code == 201
    assert second.status_code == 201
    first_id = first.json()["tunnel"]["tunnel_id"]
    second_id = second.json()["tunnel"]["tunnel_id"]
    assert first_id != second_id
    assert first.json()["tunnel"]["status"] == "draft"

    listing = client.get("/api/tunnels")
    assert listing.status_code == 200
    assert listing.json()["total"] == 2
    assert {item["name"] for item in listing.json()["items"]} == {"Web tunnel", "Telegram tunnel"}
    assert all(re.fullmatch(r"[0-9a-f]{64}", item["design_sha256"]) for item in listing.json()["items"])
    assert "secret-one" not in listing.text
    assert "secret-two" not in listing.text
    assert all("design" not in item for item in listing.json()["items"])

    loaded = client.get(f"/api/tunnels/{first_id}")
    assert loaded.status_code == 200
    assert loaded.json()["design"] == _design("secret-one")
    assert loaded.json()["local_role"] == "server"


def test_tunnel_draft_api_updates_and_deletes_only_selected_draft(monkeypatch, tmp_path):
    _configure_state(monkeypatch, tmp_path)
    first = client.post("/api/tunnels", json={
        "name": "Original",
        "local_role": "client",
        "design": _design("first-secret"),
    }).json()["tunnel"]
    second = client.post("/api/tunnels", json={
        "name": "Keep me",
        "local_role": "server",
        "design": _design("second-secret"),
    }).json()["tunnel"]

    update = client.put(f"/api/tunnels/{first['tunnel_id']}", json={
        "name": "Renamed",
        "local_role": "server",
        "design": _design("updated-secret"),
    })
    assert update.status_code == 200
    assert update.json()["tunnel"]["name"] == "Renamed"
    assert update.json()["tunnel"]["local_role"] == "server"
    assert update.json()["tunnel"]["design"] == _design("updated-secret")

    deleted = client.delete(f"/api/tunnels/{first['tunnel_id']}")
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert client.get(f"/api/tunnels/{first['tunnel_id']}").status_code == 404
    assert client.get(f"/api/tunnels/{second['tunnel_id']}").json()["name"] == "Keep me"
    assert client.get("/api/tunnels").json()["total"] == 1


def test_tunnel_draft_api_rejects_bad_body_role_and_invalid_design(monkeypatch, tmp_path):
    _configure_state(monkeypatch, tmp_path)
    assert client.post("/api/tunnels", json={
        "name": "Bad extra",
        "local_role": "client",
        "design": _design("secret"),
        "command": "not-allowed",
    }).status_code == 422

    assert client.post("/api/tunnels", json={
        "name": "Bad role",
        "local_role": "both",
        "design": _design("secret"),
    }).status_code == 422

    invalid = _design("secret")
    invalid["client_config"]["nodes"][1]["name"] = "client-entry"
    assert client.post("/api/tunnels", json={
        "name": "Bad graph",
        "local_role": "client",
        "design": invalid,
    }).status_code == 422


def test_tunnel_draft_api_unknown_and_malformed_ids_have_distinct_status(monkeypatch, tmp_path):
    _configure_state(monkeypatch, tmp_path)
    assert client.get("/api/tunnels/not-a-uuid").status_code == 400
    assert client.get("/api/tunnels/00000000-0000-4000-8000-000000000001").status_code == 404
    assert client.put("/api/tunnels/not-a-uuid", json={
        "name": "x", "local_role": "client", "design": _design("secret")
    }).status_code == 400
    assert client.delete("/api/tunnels/00000000-0000-4000-8000-000000000001").status_code == 404


def test_saved_draft_api_never_registers_or_starts_core(monkeypatch, tmp_path):
    _configure_state(monkeypatch, tmp_path)

    def unexpected(*_args, **_kwargs):
        raise AssertionError("saved draft endpoints must not call Core lifecycle operations")

    monkeypatch.setattr(main_module, "register_core_config", unexpected)
    monkeypatch.setattr(main_module, "run_core_service_action", unexpected)
    response = client.post("/api/tunnels", json={
        "name": "Not deployed",
        "local_role": "client",
        "design": _design("private-secret"),
    })
    assert response.status_code == 201
    assert response.json()["tunnel"]["status"] == "draft"
