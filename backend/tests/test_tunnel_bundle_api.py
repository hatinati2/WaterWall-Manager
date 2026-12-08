from __future__ import annotations

from fastapi.testclient import TestClient

from waterwall_manager import main
from waterwall_manager.main import app
from waterwall_manager.tunnel_bundle import create_client_tunnel_bundle, parse_client_tunnel_bundle

client = TestClient(app)


def _client_graph() -> dict:
    return {
        "name": "waterwall-topology-client",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "local-entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 1080, "nodelay": True},
                "next": "encrypt-out",
            },
            {
                "name": "encrypt-out",
                "type": "EncryptionClient",
                "settings": {
                    "algorithm": "chacha20-poly1305",
                    "password": "0123456789abcdef0123456789abcdef",
                    "salt": "unique-salt",
                    "kdf-iterations": 12000,
                    "packet-mode": False,
                    "max-frame-size": 16356,
                },
                "next": "remote-transport",
            },
            {
                "name": "remote-transport",
                "type": "TcpConnector",
                "settings": {"address": "91.107.144.214", "port": 24787, "nodelay": True},
            },
        ],
    }


def _server_graph() -> dict:
    return {
        "name": "waterwall-topology-server",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "remote-entry",
                "type": "TcpListener",
                "settings": {"address": "0.0.0.0", "port": 24787, "nodelay": True},
                "next": "decrypt-in",
            },
            {
                "name": "decrypt-in",
                "type": "EncryptionServer",
                "settings": {
                    "algorithm": "chacha20-poly1305",
                    "password": "0123456789abcdef0123456789abcdef",
                    "salt": "unique-salt",
                    "kdf-iterations": 12000,
                    "packet-mode": False,
                    "max-frame-size": 16356,
                },
                "next": "local-service",
            },
            {
                "name": "local-service",
                "type": "TcpConnector",
                "settings": {"address": "127.0.0.1", "port": 7589, "nodelay": True},
            },
        ],
    }


def test_export_bundle_validates_pair_and_returns_client_only_code(monkeypatch) -> None:
    calls: list[dict] = []
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(main, "validate_config_graph", lambda graph: {"valid": True})

    response = client.post(
        "/api/tunnel-bundle/export",
        json={
            "client_config": _client_graph(),
            "server_config": _server_graph(),
            "pairs": [{"client_node": "encrypt-out", "server_node": "decrypt-in"}],
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["code"].startswith("WWM1:")
    parsed = parse_client_tunnel_bundle(payload["code"])
    assert parsed["server"] == {"address": "91.107.144.214", "port": 24787}
    assert parsed["client_config"] == _client_graph()
    assert "127.0.0.1" not in payload["code"]  # The Base64 code itself is opaque text.
    assert "server_config" not in parsed
    assert "destination_address" not in str(parsed)
    assert payload["security_note"].startswith("Base64 is not encryption")


def test_export_bundle_rejects_pair_validation_failure(monkeypatch) -> None:
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": False})
    monkeypatch.setattr(
        main,
        "validate_config_graph",
        lambda *_: (_ for _ in ()).throw(AssertionError("graph export must stop after pair failure")),
    )

    response = client.post(
        "/api/tunnel-bundle/export",
        json={
            "client_config": _client_graph(),
            "server_config": _server_graph(),
            "pairs": [{"client_node": "encrypt-out", "server_node": "decrypt-in"}],
        },
    )

    assert response.status_code == 422


def test_import_bundle_registers_only_client_config_after_local_port_check(monkeypatch) -> None:
    code = create_client_tunnel_bundle(_client_graph())["code"]
    registered: list[tuple[dict, str]] = []
    monkeypatch.setattr(main, "validate_config_graph", lambda graph: {"valid": True})
    monkeypatch.setattr(
        main,
        "check_core_config_ports",
        lambda config, role: {"status": "clear", "conflicts": []},
    )
    monkeypatch.setattr(
        main,
        "register_core_config",
        lambda config, role: (
            registered.append((config, role))
            or {
                "config_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
                "config_sha256": "a" * 64,
                "nodes_sha256": "b" * 64,
                "node_count": 3,
                "status": {"service": {"config_ready": True, "active_state": "inactive"}},
            }
        ),
    )

    response = client.post(
        "/api/core/config/import-client-bundle",
        json={
            "code": code,
            "listen_address": "127.0.0.1",
            "listen_port": 1081,
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["imported"] is True
    assert result["role"] == "client"
    assert result["server"] == {"address": "91.107.144.214", "port": 24787}
    assert result["runtime_validation_skipped"] is True
    imported_config, role = registered[0]
    assert role == "client"
    assert imported_config["nodes"][0]["settings"]["port"] == 1081
    assert imported_config["nodes"][2]["settings"]["address"] == "91.107.144.214"


def test_import_bundle_rejects_tampered_code_before_core_side_effects(monkeypatch) -> None:
    code = create_client_tunnel_bundle(_client_graph())["code"]
    tampered = code[:-1] + ("A" if code[-1] != "A" else "B")
    monkeypatch.setattr(
        main,
        "check_core_config_ports",
        lambda *_: (_ for _ in ()).throw(AssertionError("port preflight must not run")),
    )
    monkeypatch.setattr(
        main,
        "register_core_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("config must not be registered")),
    )

    response = client.post(
        "/api/core/config/import-client-bundle",
        json={
            "code": tampered,
            "listen_address": "127.0.0.1",
            "listen_port": 1080,
        },
    )

    assert response.status_code == 422


def test_import_bundle_port_conflict_prevents_registration(monkeypatch) -> None:
    code = create_client_tunnel_bundle(_client_graph())["code"]
    monkeypatch.setattr(main, "validate_config_graph", lambda graph: {"valid": True})
    monkeypatch.setattr(
        main,
        "check_core_config_ports",
        lambda config, role: {
            "status": "conflict",
            "conflicts": [{"port": 1080, "bind_address": "127.0.0.1"}],
        },
    )
    monkeypatch.setattr(
        main,
        "register_core_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("config must not be registered")),
    )

    response = client.post(
        "/api/core/config/import-client-bundle",
        json={
            "code": code,
            "listen_address": "127.0.0.1",
            "listen_port": 1080,
        },
    )

    assert response.status_code == 409
    assert response.json()["code"] == "listener_conflict"


def test_import_bundle_rejects_extra_fields() -> None:
    response = client.post(
        "/api/core/config/import-client-bundle",
        json={
            "code": "WWM1:broken",
            "listen_address": "127.0.0.1",
            "listen_port": 1080,
            "command": "not-allowed",
        },
    )

    assert response.status_code == 422
