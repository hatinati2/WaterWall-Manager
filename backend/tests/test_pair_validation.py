from copy import deepcopy

from fastapi.testclient import TestClient

from waterwall_manager.main import app
from waterwall_manager.pair_validator import validate_config_pair

client = TestClient(app)


def client_config() -> dict:
    return {
        "name": "client-side",
        "config-version": 1,
        "nodes": [
            {
                "name": "entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 7589},
                "next": "header-out",
            },
            {
                "name": "header-out",
                "type": "HeaderClient",
                "settings": {"data": "src_context->port"},
                "next": "mux-out",
            },
            {
                "name": "mux-out",
                "type": "MuxClient",
                "settings": {"mode": "counter", "connection-capacity": 128},
                "next": "encrypt-out",
            },
            {
                "name": "encrypt-out",
                "type": "EncryptionClient",
                "settings": {
                    "algorithm": "chacha20poly1305",
                    "password": "shared-secret-for-tests",
                    "salt": "tunnel-a",
                    "kdf-iterations": 20000,
                    "max-frame-size": 16356,
                },
                "next": "relay",
            },
            {
                "name": "relay",
                "type": "TcpConnector",
                "settings": {"address": "198.51.100.20", "port": 7591},
            },
        ],
    }


def server_config() -> dict:
    return {
        "name": "server-side",
        "config-version": 1,
        "nodes": [
            {
                "name": "entry",
                "type": "TcpListener",
                "settings": {"address": "0.0.0.0", "port": 7591},
                "next": "encrypt-in",
            },
            {
                "name": "encrypt-in",
                "type": "EncryptionServer",
                "settings": {
                    "algorithm": "chacha20-poly1305",
                    "password": "shared-secret-for-tests",
                    "salt": "tunnel-a",
                    "kdf-iterations": 20000,
                    "max-frame-size": 16356,
                },
                "next": "mux-in",
            },
            {
                "name": "mux-in",
                "type": "MuxServer",
                "settings": {"keepalive": False, "max-children": 5000},
                "next": "header-in",
            },
            {
                "name": "header-in",
                "type": "HeaderServer",
                "settings": {"override": "dest_context->port"},
                "next": "service",
            },
            {
                "name": "service",
                "type": "TcpConnector",
                "settings": {"address": "127.0.0.1", "port": 443},
            },
        ],
    }


def pair_request() -> dict:
    return {
        "client_config": client_config(),
        "server_config": server_config(),
        "pairs": [
            {"client_node": "encrypt-out", "server_node": "encrypt-in"},
            {"client_node": "mux-out", "server_node": "mux-in"},
            {"client_node": "header-out", "server_node": "header-in"},
        ],
    }


def test_two_endpoint_pairing_accepts_compatible_graphs_and_settings() -> None:
    result = validate_config_pair(pair_request())

    assert result["valid"] is True
    assert result["pair_count"] == 3
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert result["runtime_validation_required"] is True
    assert any("reliable stream transport" in item["message"] for item in result["warnings"])


def test_encryption_secret_mismatch_is_reported_without_echoing_secret() -> None:
    request = pair_request()
    secret = "TOP_SECRET_DONT_ECHO"
    request["client_config"]["nodes"][3]["settings"]["password"] = secret

    result = validate_config_pair(request)
    serialized = str(result)

    assert result["valid"] is False
    assert any(item["path"].endswith(".password") for item in result["errors"])
    assert secret not in serialized


def test_encryption_kdf_mismatch_is_rejected() -> None:
    request = pair_request()
    request["server_config"]["nodes"][1]["settings"]["kdf-iterations"] = 12000

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(item["path"].endswith(".kdf-iterations") for item in result["errors"])


def test_mux_settings_are_not_required_to_be_identical() -> None:
    request = pair_request()
    request["client_config"]["nodes"][2]["settings"]["connection-capacity"] = 256
    request["server_config"]["nodes"][2]["settings"]["max-children"] = 250

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("not required to be identical" in item["message"] for item in result["warnings"])


def test_header_port_metadata_requires_port_header_reader() -> None:
    request = pair_request()
    request["server_config"]["nodes"][3]["settings"]["override"] = 8443

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(
        item["path"].endswith(".override") and "WaterWall port header" in item["message"]
        for item in result["errors"]
    )


def test_header_proxy_protocol_requires_source_fields_reader() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "proxy-protocol-v2",
        "frontend-ipv4": "203.0.113.10",
    }
    request["server_config"]["nodes"][3]["settings"]["override"] = "dest_context->port"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(
        item["path"].endswith(".override") and "PROXY protocol" in item["message"]
        for item in result["errors"]
    )


def test_missing_explicit_pair_mapping_is_rejected() -> None:
    request = pair_request()
    request["pairs"] = request["pairs"][:2]

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(
        item["path"] == "client_config.nodes[1]" and "explicit pair mapping" in item["message"]
        for item in result["errors"]
    )
    assert any(
        item["path"] == "server_config.nodes[3]" and "explicit pair mapping" in item["message"]
        for item in result["errors"]
    )


def test_pair_with_wrong_node_type_is_rejected() -> None:
    request = pair_request()
    request["pairs"][0]["server_node"] = "mux-in"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("must pair with EncryptionServer" in item["message"] for item in result["errors"])


def test_duplicate_node_mapping_is_rejected() -> None:
    request = pair_request()
    request["pairs"].append(
        {"client_node": "encrypt-out", "server_node": "encrypt-in"}
    )

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("can be mapped only once" in item["message"] for item in result["errors"])


def test_invalid_endpoint_graph_is_reflected_in_pair_result() -> None:
    request = pair_request()
    request["server_config"]["nodes"][0]["next"] = "missing"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(item["path"] == "server_config.nodes[0].next" for item in result["errors"])


def test_pair_validation_accepts_generic_endpoint_identity_metadata() -> None:
    request = pair_request()
    request["client_endpoint"] = {"id": "edge-a", "label": "Any region A"}
    request["server_endpoint"] = {"id": "edge-b", "label": "Any region B"}

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert not any("Unknown pair-request field" in item["message"] for item in result["warnings"])


def test_pair_validation_http_endpoint() -> None:
    response = client.post("/api/validate/pair", json=pair_request())

    assert response.status_code == 200
    assert response.json()["valid"] is True
    assert response.json()["pair_count"] == 3


def test_input_documents_are_not_mutated() -> None:
    request = pair_request()
    before = deepcopy(request)

    validate_config_pair(request)

    assert request == before
