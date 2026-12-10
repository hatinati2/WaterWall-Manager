from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from waterwall_manager import main as main_module
from waterwall_manager.main import app
from waterwall_manager.multi_tunnel_generation import (
    MultiTunnelResolutionError,
    public_multi_tunnel_resolution,
    resolve_local_multi_tunnel_manifest,
)
from waterwall_manager.tunnel_store import create_tunnel_design, tunnel_design_sha256

client = TestClient(app)


def _design(secret: str, suffix: str = "one", *, valid_pair: bool = True) -> dict:
    client_exit = f"encrypt-client-{suffix}"
    server_exit = f"encrypt-server-{suffix}"
    return {
        "format": "WWM-ADVANCED-GRAPH",
        "version": 1,
        "endpoints": {
            "client": {"id": f"client-{suffix}", "label": f"Client {suffix}"},
            "server": {"id": f"server-{suffix}", "label": f"Server {suffix}"},
        },
        "client_config": {
            "name": f"client-config-{suffix}",
            "config-version": 1,
            "nodes": [
                {
                    "name": f"client-entry-{suffix}",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": client_exit,
                },
                {
                    "name": client_exit,
                    "type": "EncryptionClient",
                    "settings": {"password": secret},
                    "next": f"client-relay-{suffix}",
                },
                {
                    "name": f"client-relay-{suffix}",
                    "type": "TcpConnector",
                    "settings": {"address": "198.51.100.40", "port": 9443},
                },
            ],
        },
        "server_config": {
            "name": f"server-config-{suffix}",
            "config-version": 1,
            "nodes": [
                {
                    "name": f"server-entry-{suffix}",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 9443},
                    "next": server_exit,
                },
                {
                    "name": server_exit,
                    "type": "EncryptionServer",
                    "settings": {"password": secret},
                    "next": f"server-local-{suffix}",
                },
                {
                    "name": f"server-local-{suffix}",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 443},
                },
            ],
        },
        "pairs": [
            {
                "client_node": client_exit if valid_pair else "missing-client-node",
                "server_node": server_exit,
            }
        ],
    }


def _manifest_for(*items: tuple[str, dict]) -> dict:
    return {
        "manifest_version": 1,
        "tunnels": [
            {"name": name, "design_sha256": tunnel_design_sha256(document)}
            for name, document in items
        ],
    }


def _save(database, name: str, role: str, document: dict, now: int = 1000) -> dict:
    return create_tunnel_design(
        database,
        name=name,
        local_role=role,
        design=document,
        now_epoch=now,
    )


def test_local_manifest_resolution_compiles_all_entries_for_selected_role(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    first = _design("private-secret-one", "one")
    second = _design("private-secret-two", "two")
    _save(database, "First tunnel", "server", first)
    _save(database, "Second tunnel", "server", second, now=1001)
    manifest = _manifest_for(("First tunnel", first), ("Second tunnel", second))

    result = resolve_local_multi_tunnel_manifest(database, manifest, "server")

    assert result["resolved"] is True
    assert result["local_role"] == "server"
    assert result["tunnel_count"] == 2
    assert len(result["manifest_sha256"]) == 64
    assert len(result["generation_sha256"]) == 64
    assert all(item["local_role"] == "server" for item in result["tunnels"])
    assert all(item["node_count"] == 3 for item in result["tunnels"])
    assert all(
        item["config"]["nodes"][1]["settings"]["password"].startswith("private-secret")
        for item in result["tunnels"]
    )


def test_public_resolution_redacts_graphs_ids_and_credentials(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    document = _design("must-not-leak-this-secret")
    _save(database, "Private tunnel", "client", document)
    result = resolve_local_multi_tunnel_manifest(
        database,
        _manifest_for(("Private tunnel", document)),
        "client",
    )

    public = public_multi_tunnel_resolution(result)

    assert public["resolved"] is True
    assert public["core_files_written"] is False
    assert public["core_service_changed"] is False
    assert public["peer_contacted"] is False
    assert "config" not in public
    assert "tunnel_id" not in public["tunnels"][0]
    assert "must-not-leak-this-secret" not in str(public)
    assert "client_config" not in str(public)
    assert "server_config" not in str(public)


def test_local_resolution_rejects_missing_drafts_and_fingerprint_mismatch(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    document = _design("private-secret")
    _save(database, "Known tunnel", "client", document)

    with pytest.raises(MultiTunnelResolutionError) as missing:
        resolve_local_multi_tunnel_manifest(database, _manifest_for(("Missing tunnel", document)), "client")
    assert missing.value.code == "saved_design_not_found"

    altered = _design("different-secret")
    with pytest.raises(MultiTunnelResolutionError) as mismatch:
        resolve_local_multi_tunnel_manifest(database, _manifest_for(("Known tunnel", altered)), "client")
    assert mismatch.value.code == "design_fingerprint_mismatch"


def test_local_resolution_rejects_duplicate_saved_matches_and_role_mismatch(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    document = _design("private-secret")
    _save(database, "Repeated name", "server", document, now=1000)
    _save(database, "Repeated name", "server", document, now=1001)

    with pytest.raises(MultiTunnelResolutionError) as ambiguous:
        resolve_local_multi_tunnel_manifest(database, _manifest_for(("Repeated name", document)), "server")
    assert ambiguous.value.code == "saved_design_ambiguous"

    other_database = tmp_path / "other.sqlite3"
    _save(other_database, "Role mismatch", "client", document)
    with pytest.raises(MultiTunnelResolutionError) as mismatch:
        resolve_local_multi_tunnel_manifest(
            other_database,
            _manifest_for(("Role mismatch", document)),
            "server",
        )
    assert mismatch.value.code == "saved_design_role_mismatch"


def test_local_resolution_rejects_graphs_that_fail_pair_compilation(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    invalid = _design("private-secret", valid_pair=False)
    _save(database, "Invalid pair", "client", invalid)

    with pytest.raises(MultiTunnelResolutionError) as failure:
        resolve_local_multi_tunnel_manifest(database, _manifest_for(("Invalid pair", invalid)), "client")
    assert failure.value.code == "design_validation_failed"


def test_local_generation_digest_is_stable_when_manifest_entry_order_changes(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    first = _design("private-secret-one", "one")
    second = _design("private-secret-two", "two")
    _save(database, "First tunnel", "server", first)
    _save(database, "Second tunnel", "server", second, now=1001)

    forward = _manifest_for(("First tunnel", first), ("Second tunnel", second))
    reverse = {"manifest_version": 1, "tunnels": list(reversed(forward["tunnels"]))}
    first_result = resolve_local_multi_tunnel_manifest(database, forward, "server")
    second_result = resolve_local_multi_tunnel_manifest(database, reverse, "server")

    assert first_result["manifest_sha256"] == second_result["manifest_sha256"]
    assert first_result["generation_sha256"] == second_result["generation_sha256"]


def test_local_resolve_api_returns_only_redacted_metadata_and_never_touches_core(monkeypatch, tmp_path):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))
    document = _design("api-private-secret")
    saved = create_tunnel_design(
        tmp_path / "tunnels.sqlite3",
        name="API tunnel",
        local_role="server",
        design=document,
        now_epoch=1000,
    )
    manifest = _manifest_for(("API tunnel", document))

    def unexpected(*_args, **_kwargs):
        raise AssertionError("manifest resolution must not call Core lifecycle operations")

    monkeypatch.setattr(main_module, "register_core_tunnel", unexpected)
    monkeypatch.setattr(main_module, "run_core_service_action", unexpected)
    response = client.post(
        "/api/core/tunnels/resolve",
        json={"manifest": manifest, "local_role": "server"},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["resolved"] is True
    assert payload["tunnel_count"] == 1
    assert payload["tunnels"][0]["name"] == "API tunnel"
    assert '"config":' not in response.text
    assert saved["tunnel_id"] not in response.text
    assert "api-private-secret" not in response.text
    assert payload["core_files_written"] is False


def test_local_resolve_api_rejects_extra_fields_and_invalid_manifest(monkeypatch, tmp_path):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))

    extra = client.post(
        "/api/core/tunnels/resolve",
        json={"manifest": _manifest_for(("Example", _design("secret"))), "local_role": "client", "path": "/tmp/x"},
    )
    assert extra.status_code == 422

    invalid = client.post(
        "/api/core/tunnels/resolve",
        json={"manifest": {"manifest_version": 1, "tunnels": []}, "local_role": "client"},
    )
    assert invalid.status_code == 422
