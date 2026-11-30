from fastapi.testclient import TestClient

from waterwall_manager.main import app
from waterwall_manager.topology_builder import build_topology

client = TestClient(app)


def blueprint(template: str = "tcp-encrypted") -> dict:
    request = {
        "template": template,
        "client_endpoint": {"id": "source-west", "label": "Source edge"},
        "server_endpoint": {"id": "service-hub", "label": "Service hub"},
        "client": {
            "listen_address": "127.0.0.1",
            "listen_port": 1080,
            "remote_address": "203.0.113.44",
            "remote_port": 9443,
        },
        "server": {
            "listen_address": "0.0.0.0",
            "listen_port": 9443,
            "destination_address": "127.0.0.1",
            "destination_port": 443,
        },
    }
    if template == "tcp-encrypted":
        request["encryption"] = {
            "password": "replace-with-a-random-secret",
            "salt": "tunnel-alpha",
            "kdf_iterations": 12000,
        }
    return request


def test_encrypted_blueprint_generates_valid_generic_two_endpoint_configs() -> None:
    result = build_topology(blueprint())

    assert result["built"] is True
    assert result["compiled"] is True
    assert result["endpoints"]["client"]["id"] == "source-west"
    assert result["endpoints"]["server"]["id"] == "service-hub"
    assert result["pair_manifest"][0]["client_type"] == "EncryptionClient"
    assert result["pair_manifest"][0]["server_type"] == "EncryptionServer"
    assert [node["type"] for node in result["artifacts"]["client"]["config"]["nodes"]] == [
        "TcpListener",
        "EncryptionClient",
        "TcpConnector",
    ]
    assert [node["type"] for node in result["artifacts"]["server"]["config"]["nodes"]] == [
        "TcpListener",
        "EncryptionServer",
        "TcpConnector",
    ]
    assert result["topology"]["client_flow"][1] == "EncryptionClient"
    assert result["runtime_validation_required"] is True


def test_plain_tcp_blueprint_generates_two_listener_connector_graphs() -> None:
    result = build_topology(blueprint("tcp-forward"))

    assert result["built"] is True
    assert result["pair_manifest"] == []
    assert [node["type"] for node in result["artifacts"]["client"]["config"]["nodes"]] == [
        "TcpListener",
        "TcpConnector",
    ]
    assert [node["type"] for node in result["artifacts"]["server"]["config"]["nodes"]] == [
        "TcpListener",
        "TcpConnector",
    ]
    assert any("does not encrypt" in item["message"] for item in result["warnings"])


def test_blueprint_rejects_invalid_port_without_artifacts() -> None:
    request = blueprint()
    request["client"]["listen_port"] = 65536

    result = build_topology(request)

    assert result["built"] is False
    assert result["artifacts"] is None
    assert any(item["path"] == "client.listen_port" for item in result["errors"])


def test_blueprint_rejects_password_longer_than_32_utf8_bytes() -> None:
    request = blueprint()
    request["encryption"]["password"] = "x" * 33

    result = build_topology(request)

    assert result["built"] is False
    assert result["artifacts"] is None
    assert any(item["path"] == "encryption.password" for item in result["errors"])


def test_blueprint_rejects_unsupported_encryption_algorithm() -> None:
    request = blueprint()
    request["encryption"]["algorithm"] = "aes-256-gcm"

    result = build_topology(request)

    assert result["built"] is False
    assert any(item["path"] == "encryption.algorithm" for item in result["errors"])


def test_blueprint_rejects_encryption_settings_for_plain_template() -> None:
    request = blueprint("tcp-forward")
    request["encryption"] = {"password": "not-used"}

    result = build_topology(request)

    assert result["built"] is False
    assert any(item["path"] == "encryption" for item in result["errors"])


def test_blueprint_uses_client_remote_address_not_server_bind_address() -> None:
    request = blueprint()
    request["client"]["remote_address"] = "tunnel.example.net"
    request["server"]["listen_address"] = "127.0.0.1"

    result = build_topology(request)

    assert result["built"] is True
    connector = result["artifacts"]["client"]["config"]["nodes"][2]
    listener = result["artifacts"]["server"]["config"]["nodes"][0]
    assert connector["settings"]["address"] == "tunnel.example.net"
    assert listener["settings"]["address"] == "127.0.0.1"


def test_topology_build_http_endpoint() -> None:
    response = client.post("/api/build/topology", json=blueprint())

    assert response.status_code == 200
    payload = response.json()
    assert payload["built"] is True
    assert payload["template"] == "tcp-encrypted"
    assert payload["artifacts"]["client"]["file_name"] == "waterwall-client-source-west.json"
    assert payload["artifacts"]["server"]["file_name"] == "waterwall-server-service-hub.json"


def test_password_byte_limit_is_not_applied_when_kdf_iterations_is_one() -> None:
    request = blueprint()
    request["encryption"]["password"] = "x" * 40
    request["encryption"]["kdf_iterations"] = 1

    result = build_topology(request)

    assert result["built"] is True
