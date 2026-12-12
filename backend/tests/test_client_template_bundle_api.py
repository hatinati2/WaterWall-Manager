from __future__ import annotations


import pytest
from fastapi.testclient import TestClient

import waterwall_manager.main as main_module
from waterwall_manager.client_template_bundle import parse_client_template_bundle
from waterwall_manager.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def allow_legacy_api_tests_without_login():
    """Exercise local API routes without sharing monkeypatch undo state."""
    state = app.state._state
    had_previous_value = "_test_auth_bypass" in state
    previous_value = state.get("_test_auth_bypass")
    state["_test_auth_bypass"] = True
    try:
        yield
    finally:
        if had_previous_value:
            state["_test_auth_bypass"] = previous_value
        else:
            state.pop("_test_auth_bypass", None)


def _design(secret: str = "shared-tunnel-secret") -> dict:
    return {
        "format": "WWM-ADVANCED-GRAPH",
        "version": 1,
        "endpoints": {
            "client": {"id": "local-client", "label": "Local Client"},
            "server": {"id": "remote-server", "label": "Remote Server"},
        },
        "client_config": {
            "name": "client-template",
            "author": "waterwall-manager",
            "config-version": 1,
            "nodes": [
                {
                    "name": "client-entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "client-crypto",
                },
                {
                    "name": "client-crypto",
                    "type": "EncryptionClient",
                    "settings": {"password": secret},
                    "next": "client-connector",
                },
                {
                    "name": "client-connector",
                    "type": "TcpConnector",
                    "settings": {"address": "server.example.net", "port": 24787},
                },
            ],
        },
        "server_config": {
            "name": "server-template",
            "author": "waterwall-manager",
            "config-version": 1,
            "nodes": [
                {
                    "name": "server-entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 24787},
                    "next": "server-crypto",
                },
                {
                    "name": "server-crypto",
                    "type": "EncryptionServer",
                    "settings": {"password": secret},
                    "next": "private-final-service",
                },
                {
                    "name": "private-final-service",
                    "type": "TcpConnector",
                    "settings": {
                        "address": "192.0.2.77",
                        "port": 7589,
                        "marker": "server-private-destination-sentinel",
                    },
                },
            ],
        },
        "pairs": [{"client_node": "client-crypto", "server_node": "server-crypto"}],
    }


def _configure_state(monkeypatch, tmp_path) -> None:
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))


def test_short_lived_export_uses_saved_server_draft_and_contains_only_client_config(monkeypatch, tmp_path):
    _configure_state(monkeypatch, tmp_path)
    design = _design()
    saved = client.post("/api/tunnels", json={
        "name": "Telegram edge",
        "local_role": "server",
        "design": design,
    })
    assert saved.status_code == 201
    draft_id = saved.json()["tunnel"]["tunnel_id"]

    captured: dict = {}
    compiled_client = design["client_config"]

    def compile_design(value: dict) -> dict:
        captured.update(value)
        return {
            "compiled": True,
            "errors": [],
            "warnings": [],
            "artifacts": {
                "client": {"config": compiled_client},
                "server": {"config": design["server_config"]},
            },
        }

    monkeypatch.setattr(main_module, "compile_config_pair", compile_design)
    monkeypatch.setattr(main_module, "validate_config_graph", lambda _config: {"valid": True, "errors": [], "warnings": []})

    response = client.post("/api/tunnel-bundle/template/export", json={"draft_id": draft_id})

    assert response.status_code == 200
    payload = response.json()
    assert payload["code"].startswith("WWM-TEMPLATE1:")
    assert payload["expires_in_seconds"] == 300
    assert payload["message"].find("Server graph") >= 0
    assert "Base64URL, not encryption" in payload["security_note"]
    parsed = parse_client_template_bundle(payload["code"])
    assert parsed["client_config"] == compiled_client
    assert parsed["client_config"]["nodes"][1]["settings"]["password"] == "shared-tunnel-secret"
    assert "shared-tunnel-secret" not in payload["code"]
    assert "server_config" not in parsed
    assert "server-private-destination-sentinel" not in str(parsed)
    assert "192.0.2.77" not in str(parsed)
    assert "private-final-service" not in str(parsed)
    assert captured["server_config"] == design["server_config"]
    assert captured["pairs"] == design["pairs"]


def test_short_lived_export_rejects_client_drafts_and_failed_pair_compilation(monkeypatch, tmp_path):
    _configure_state(monkeypatch, tmp_path)
    saved = client.post("/api/tunnels", json={
        "name": "Client role",
        "local_role": "client",
        "design": _design(),
    }).json()["tunnel"]

    rejected_role = client.post("/api/tunnel-bundle/template/export", json={"draft_id": saved["tunnel_id"]})
    assert rejected_role.status_code == 409

    server = client.post("/api/tunnels", json={
        "name": "Server role",
        "local_role": "server",
        "design": _design(),
    }).json()["tunnel"]
    monkeypatch.setattr(
        main_module, "compile_config_pair",
        lambda _design: {"compiled": False, "errors": [{"path": "pairs", "message": "pair mismatch"}], "warnings": []},
    )
    failed = client.post("/api/tunnel-bundle/template/export", json={"draft_id": server["tunnel_id"]})
    assert failed.status_code == 422
    assert "pair mismatch" in failed.json()["errors"][0]["message"]


def test_short_lived_import_stores_only_client_draft_and_rejects_replay(monkeypatch, tmp_path):
    _configure_state(monkeypatch, tmp_path)
    design = _design("client-shared-secret")
    code_response = main_module.create_client_template_bundle(
        design["client_config"],
        name="Received edge",
    )
    code = code_response["code"]
    monkeypatch.setattr(main_module, "validate_config_graph", lambda _config: {
        "valid": True, "nodes_checked": 3, "errors": [], "warnings": [],
    })

    def unexpected(*_args, **_kwargs):
        raise AssertionError("template-code import must not register, start, stop or probe Core")

    monkeypatch.setattr(main_module, "register_core_config", unexpected)
    monkeypatch.setattr(main_module, "register_core_tunnel", unexpected)
    monkeypatch.setattr(main_module, "run_core_service_action", unexpected)

    imported = client.post("/api/tunnel-bundle/template/import", json={"code": code})
    assert imported.status_code == 201
    result = imported.json()
    assert result["imported"] is True
    assert result["endpoint_draft"]["local_role"] == "client"
    assert result["endpoint_draft"]["status"] == "draft"
    assert result["message"].find("No Server graph") >= 0

    endpoint_id = result["endpoint_draft"]["endpoint_id"]
    listing = client.get("/api/tunnel-endpoints")
    assert listing.status_code == 200
    assert listing.json()["total"] == 1
    assert "client-shared-secret" not in listing.text
    assert "config" not in listing.json()["items"][0]

    loaded = client.get(f"/api/tunnel-endpoints/{endpoint_id}")
    assert loaded.status_code == 200
    assert loaded.json()["config"] == design["client_config"]
    assert "server_config" not in loaded.json()

    replay = client.post("/api/tunnel-bundle/template/import", json={"code": code})
    assert replay.status_code == 409
    assert "already been imported" in replay.json()["detail"]
    assert client.get("/api/tunnel-endpoints").json()["total"] == 1


def test_short_lived_import_validates_graph_before_consuming_code(monkeypatch, tmp_path):
    _configure_state(monkeypatch, tmp_path)
    code = main_module.create_client_template_bundle(
        _design()["client_config"],
        name="Invalid graph",
    )["code"]
    monkeypatch.setattr(main_module, "validate_config_graph", lambda _config: {
        "valid": False, "errors": [{"path": "nodes", "message": "invalid graph"}], "warnings": [],
    })

    response = client.post("/api/tunnel-bundle/template/import", json={"code": code})
    assert response.status_code == 422
    assert client.get("/api/tunnel-endpoints").json()["total"] == 0


def test_endpoint_draft_delete_and_unknown_id_only_affect_selected_local_draft(monkeypatch, tmp_path):
    _configure_state(monkeypatch, tmp_path)
    code = main_module.create_client_template_bundle(_design()["client_config"], name="Delete me")["code"]
    monkeypatch.setattr(main_module, "validate_config_graph", lambda _config: {"valid": True, "errors": [], "warnings": []})
    imported = client.post("/api/tunnel-bundle/template/import", json={"code": code}).json()
    endpoint_id = imported["endpoint_draft"]["endpoint_id"]

    assert client.get(f"/api/tunnel-endpoints/{endpoint_id}").status_code == 200
    assert client.delete(f"/api/tunnel-endpoints/{endpoint_id}").json()["deleted"] is True
    assert client.get(f"/api/tunnel-endpoints/{endpoint_id}").status_code == 404
    assert client.get("/api/tunnel-endpoints").json()["total"] == 0
    assert client.delete("/api/tunnel-endpoints/00000000-0000-4000-8000-000000000001").status_code == 404


def test_short_lived_endpoint_routes_reject_extra_fields_and_wrong_prefix():
    assert client.post("/api/tunnel-bundle/template/export", json={"draft_id": "id", "role": "client"}).status_code == 422
    assert client.post("/api/tunnel-bundle/template/import", json={"code": "WWM1:broken", "deploy": True}).status_code == 422
    assert client.post("/api/tunnel-bundle/template/import", json={"code": "WWM-ADVANCED1:broken"}).status_code == 422
    assert client.post("/api/tunnel-bundle/template/import", json={"code": "WWM-TEMPLATE1:broken"}).status_code == 422


def test_template_transfer_prefix_does_not_replace_legacy_bundle_prefixes():
    from waterwall_manager.advanced_tunnel_bundle import ADVANCED_BUNDLE_PREFIX
    from waterwall_manager.tunnel_bundle import BUNDLE_PREFIX
    from waterwall_manager.client_template_bundle import TEMPLATE_BUNDLE_PREFIX

    assert BUNDLE_PREFIX == "WWM1:"
    assert ADVANCED_BUNDLE_PREFIX == "WWM-ADVANCED1:"
    assert TEMPLATE_BUNDLE_PREFIX == "WWM-TEMPLATE1:"
    assert len({BUNDLE_PREFIX, ADVANCED_BUNDLE_PREFIX, TEMPLATE_BUNDLE_PREFIX}) == 3
