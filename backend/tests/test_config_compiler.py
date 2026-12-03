import hashlib
import json
from copy import deepcopy

from fastapi.testclient import TestClient

from waterwall_manager.config_compiler import compile_config_pair
from waterwall_manager.main import app

client = TestClient(app)


def compile_request() -> dict:
    return {
        "client_endpoint": {"id": "edge-a", "label": "Edge A"},
        "server_endpoint": {"id": "edge-b", "label": "Edge B"},
        "client_config": {
            "name": "client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "public-entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 8443},
                    "next": "encrypt-out",
                },
                {
                    "name": "encrypt-out",
                    "type": "EncryptionClient",
                    "settings": {"password": "one-shared-secret"},
                    "next": "relay",
                },
                {
                    "name": "relay",
                    "type": "TcpConnector",
                    "settings": {"address": "198.51.100.40", "port": 9443},
                },
            ],
        },
        "server_config": {
            "name": "server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "relay-entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 9443},
                    "next": "encrypt-in",
                },
                {
                    "name": "encrypt-in",
                    "type": "EncryptionServer",
                    "settings": {"password": "one-shared-secret"},
                    "next": "local-service",
                },
                {
                    "name": "local-service",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 443},
                },
            ],
        },
        "pairs": [
            {"client_node": "encrypt-out", "server_node": "encrypt-in"},
        ],
    }


def test_compiler_generates_two_configs_for_arbitrary_endpoint_ids() -> None:
    result = compile_config_pair(compile_request())

    assert result["compiled"] is True
    assert result["endpoints"]["client"] == {"id": "edge-a", "label": "Edge A"}
    assert result["endpoints"]["server"] == {"id": "edge-b", "label": "Edge B"}
    assert result["artifacts"]["client"]["file_name"] == "waterwall-client-edge-a.json"
    assert result["artifacts"]["server"]["file_name"] == "waterwall-server-edge-b.json"
    assert result["pair_manifest"] == [
        {
            "client_node": "encrypt-out",
            "server_node": "encrypt-in",
            "client_type": "EncryptionClient",
            "server_type": "EncryptionServer",
        }
    ]
    assert result["runtime_validation_required"] is True


def test_compiler_makes_encryption_defaults_explicit_on_both_sides() -> None:
    result = compile_config_pair(compile_request())

    client_settings = result["artifacts"]["client"]["config"]["nodes"][1]["settings"]
    server_settings = result["artifacts"]["server"]["config"]["nodes"][1]["settings"]
    for settings in (client_settings, server_settings):
        assert settings["packet-mode"] is False
        assert settings["salt"] == "waterwall-encryption"
        assert settings["kdf-iterations"] == 12000
        assert settings["algorithm"] == "chacha20-poly1305"
        assert settings["max-frame-size"] == 16356


def test_compiler_canonicalizes_legacy_algorithm_aliases() -> None:
    request = compile_request()
    request["client_config"]["nodes"][1]["settings"]["method"] = "chacha20poly1305"
    request["server_config"]["nodes"][1]["settings"]["algorithm"] = "chacha20-poly1305"

    result = compile_config_pair(request)

    assert result["compiled"] is True, result
    for role in ("client", "server"):
        settings = result["artifacts"][role]["config"]["nodes"][1]["settings"]
        assert settings["algorithm"] == "chacha20-poly1305"
        assert "method" not in settings
    assert any(item["change"] == "canonicalized documented alias" for item in result["normalizations"])


def test_packet_mode_compiles_to_xchacha_without_stream_frame_setting() -> None:
    request = compile_request()
    for document, encryption_name, in_name, out_name, in_ip, out_ip in (
        (request["client_config"], "encrypt-out", "ww-ci0", "ww-co0", "10.250.0.1/24", "10.250.1.1/24"),
        (request["server_config"], "encrypt-in", "ww-si0", "ww-so0", "10.251.0.1/24", "10.251.1.1/24"),
    ):
        encryption = document["nodes"][1]
        encryption["next"] = "packet-output"
        document["nodes"] = [
            {
                "name": "packet-input",
                "type": "TunDevice",
                "settings": {"device-name": in_name, "device-ip": in_ip},
                "next": encryption_name,
            },
            encryption,
            {
                "name": "packet-output",
                "type": "TunDevice",
                "settings": {"device-name": out_name, "device-ip": out_ip},
            },
        ]
        settings = document["nodes"][1]["settings"]
        settings["packet-mode"] = True
        settings["algorithm"] = "xchacha20-poly1305"

    result = compile_config_pair(request)

    assert result["compiled"] is True
    for role in ("client", "server"):
        settings = result["artifacts"][role]["config"]["nodes"][1]["settings"]
        assert settings["packet-mode"] is True
        assert settings["algorithm"] == "xchacha20-poly1305"
        assert "max-frame-size" not in settings


def test_max_frame_size_difference_is_preserved_as_warning() -> None:
    request = compile_request()
    request["client_config"]["nodes"][1]["settings"]["max-frame-size"] = 8192
    request["server_config"]["nodes"][1]["settings"]["max-frame-size"] = 16356

    result = compile_config_pair(request)

    assert result["compiled"] is True
    client_settings = result["artifacts"]["client"]["config"]["nodes"][1]["settings"]
    server_settings = result["artifacts"]["server"]["config"]["nodes"][1]["settings"]
    assert client_settings["max-frame-size"] == 8192
    assert server_settings["max-frame-size"] == 16356
    assert any("max-frame-size" in item["message"] for item in result["warnings"])


def test_compiler_refuses_invalid_password_pair_without_emitting_artifacts() -> None:
    request = compile_request()
    secret = "DIFFERENT_SECRET_MUST_NOT_LEAK"
    request["server_config"]["nodes"][1]["settings"]["password"] = secret

    result = compile_config_pair(request)

    assert result["compiled"] is False
    assert result["artifacts"] is None
    assert any(item["path"].endswith(".password") for item in result["errors"])
    assert secret not in json.dumps(result, ensure_ascii=False)


def test_compiler_rejects_path_like_endpoint_ids() -> None:
    request = compile_request()
    request["client_endpoint"]["id"] = "../other-server"

    result = compile_config_pair(request)

    assert result["compiled"] is False
    assert result["artifacts"] is None
    assert any(item["path"] == "client_endpoint.id" for item in result["errors"])


def test_compiler_accepts_plain_tcp_graphs_without_optional_pair_nodes() -> None:
    request = compile_request()
    request["client_config"]["nodes"] = [
        {
            "name": "listener-a",
            "type": "TcpListener",
            "settings": {"address": "0.0.0.0", "port": 8080},
            "next": "connector-a",
        },
        {
            "name": "connector-a",
            "type": "TcpConnector",
            "settings": {"address": "198.51.100.40", "port": 8081},
        },
    ]
    request["server_config"]["nodes"] = [
        {
            "name": "listener-b",
            "type": "TcpListener",
            "settings": {"address": "0.0.0.0", "port": 8081},
            "next": "connector-b",
        },
        {
            "name": "connector-b",
            "type": "TcpConnector",
            "settings": {"address": "127.0.0.1", "port": 443},
        },
    ]
    request["pairs"] = []

    result = compile_config_pair(request)

    assert result["compiled"] is True
    assert result["pair_manifest"] == []
    assert result["artifacts"]["client"]["config"]["nodes"][0]["type"] == "TcpListener"
    assert result["artifacts"]["server"]["config"]["nodes"][0]["type"] == "TcpListener"


def test_compiler_does_not_mutate_input_documents() -> None:
    request = compile_request()
    original = deepcopy(request)

    compile_config_pair(request)

    assert request == original


def test_artifact_sha256_is_for_canonical_config_json() -> None:
    result = compile_config_pair(compile_request())
    artifact = result["artifacts"]["client"]
    canonical = json.dumps(
        artifact["config"],
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    assert artifact["sha256"] == hashlib.sha256(canonical).hexdigest()


def test_compile_pair_http_endpoint() -> None:
    response = client.post("/api/compile/pair", json=compile_request())

    assert response.status_code == 200
    payload = response.json()
    assert payload["compiled"] is True
    assert payload["artifacts"]["client"]["file_name"] == "waterwall-client-edge-a.json"
    assert payload["artifacts"]["server"]["file_name"] == "waterwall-server-edge-b.json"
