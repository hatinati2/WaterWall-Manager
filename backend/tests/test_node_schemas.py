import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from waterwall_manager.main import app
from waterwall_manager.node_schema_service import (
    NodeSchemaError,
    get_node_schema,
    list_node_schemas,
    validate_node_config,
)

client = TestClient(app)

SCHEMA_NODE_TYPES = {
    "TcpListener",
    "UdpListener",
    "TcpConnector",
    "UdpConnector",
    "EncryptionClient",
    "EncryptionServer",
    "MuxClient",
    "MuxServer",
    "HeaderClient",
    "HeaderServer",
    "Socks5Client",
    "Socks5Server",
    "VlessClient",
    "VlessServer",
    "TrojanClient",
    "TrojanServer",
}


def test_all_extracted_node_schemas_are_valid_json_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    schema_paths = sorted((root / "catalog" / "schemas" / "nodes").glob("*.schema.json"))
    assert {path.name.removesuffix(".schema.json") for path in schema_paths} == SCHEMA_NODE_TYPES
    for path in schema_paths:
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        assert schema["x-waterwall"]["node_type"] == path.name.removesuffix(".schema.json")
        assert schema["x-waterwall"]["runtime_support"] == "must-probe-installed-build"


def test_schema_catalog_lists_all_reference_extractions() -> None:
    result = list_node_schemas()
    assert result["schema_count"] == 16
    assert result["catalog_node_count"] == 95
    assert result["runtime_probe_required"] is True
    assert {item["type"] for item in result["items"]} == SCHEMA_NODE_TYPES


def test_tcp_listener_accepts_port_and_rejects_reversed_port_range() -> None:
    valid = {
        "name": "entry",
        "type": "TcpListener",
        "settings": {"address": "0.0.0.0", "port": 7589},
        "next": "outbound",
    }
    assert validate_node_config("TcpListener", valid)["valid"] is True

    invalid = {
        "name": "entry",
        "type": "TcpListener",
        "settings": {"address": "0.0.0.0", "port-range": [9000, 8000]},
        "next": "outbound",
    }
    result = validate_node_config("TcpListener", invalid)
    assert result["valid"] is False
    assert any(item["path"] == "settings.port-range" for item in result["errors"])


def test_tcp_connector_accepts_destination_context_tokens() -> None:
    config = {
        "name": "outbound",
        "type": "TcpConnector",
        "settings": {
            "address": "dest_context->address",
            "port": "dest_context->port",
            "nodelay": True,
        },
    }
    assert validate_node_config("TcpConnector", config)["valid"] is True


def test_udp_connector_rejects_invalid_random_port_range() -> None:
    config = {
        "name": "udp-out",
        "type": "UdpConnector",
        "settings": {
            "address": "1.1.1.1",
            "port": "random(9000,8000)",
        },
    }
    result = validate_node_config("UdpConnector", config)
    assert result["valid"] is False
    assert any("random(min,max)" in item["message"] for item in result["errors"])


def test_encryption_schema_enforces_password_utf8_byte_limit() -> None:
    config = {
        "name": "enc-client",
        "type": "EncryptionClient",
        "settings": {"password": "p" * 33, "kdf-iterations": 12000},
        "next": "carrier",
    }
    result = validate_node_config("EncryptionClient", config)
    assert result["valid"] is False
    assert any(item["path"] == "settings.password" for item in result["errors"])


def test_mux_client_requires_setting_for_selected_mode() -> None:
    config = {
        "name": "mux",
        "type": "MuxClient",
        "settings": {"mode": "counter"},
        "next": "carrier",
    }
    result = validate_node_config("MuxClient", config)
    assert result["valid"] is False
    assert any("connection-capacity" in item["message"] for item in result["errors"])

    config["settings"]["connection-capacity"] = 128
    assert validate_node_config("MuxClient", config)["valid"] is True


def test_mux_server_checks_idle_and_memory_watermark_relationships() -> None:
    config = {
        "name": "mux-server",
        "type": "MuxServer",
        "settings": {
            "initial-child-idle-timeout-ms": 10000,
            "active-child-idle-timeout-ms": 5000,
            "memory-high-watermark-percent": 80,
            "memory-low-watermark-percent": 85,
        },
        "next": "outbound",
    }
    result = validate_node_config("MuxServer", config)
    assert result["valid"] is False
    paths = {item["path"] for item in result["errors"]}
    assert "settings.active-child-idle-timeout-ms" in paths
    assert "settings.memory-low-watermark-percent" in paths


def test_header_client_requires_frontend_ip_for_proxy_protocol() -> None:
    config = {
        "name": "header",
        "type": "HeaderClient",
        "settings": {"data": "proxy-protocol-v2"},
        "next": "carrier",
    }
    result = validate_node_config("HeaderClient", config)
    assert result["valid"] is False
    assert any("frontend-ipv4" in item["message"] for item in result["errors"])

    config["settings"]["frontend-ipv4"] = "192.0.2.10"
    assert validate_node_config("HeaderClient", config)["valid"] is True


def test_unknown_node_settings_are_preserved_with_warning() -> None:
    config = {
        "name": "entry",
        "type": "TcpListener",
        "settings": {
            "address": "127.0.0.1",
            "port": 8000,
            "future-setting": "preserve-me",
        },
        "next": "outbound",
    }
    result = validate_node_config("TcpListener", config)
    assert result["valid"] is True
    assert any(item["path"] == "settings.future-setting" for item in result["warnings"])


def test_node_schema_and_validation_http_endpoints() -> None:
    listing = client.get("/api/catalog/schemas")
    assert listing.status_code == 200
    assert listing.json()["schema_count"] == 16

    schema = client.get("/api/catalog/schemas/HeaderClient")
    assert schema.status_code == 200
    assert schema.json()["x-waterwall"]["documentation_version"] == 155

    validation = client.post(
        "/api/validate/node/TcpListener",
        json={
            "name": "entry",
            "type": "TcpListener",
            "settings": {"address": "0.0.0.0", "port": 7589},
            "next": "outbound",
        },
    )
    assert validation.status_code == 200
    assert validation.json()["valid"] is True
    assert validation.json()["runtime_validation_required"] is True


def test_unknown_or_unsafe_node_schema_is_rejected() -> None:
    with pytest.raises(NodeSchemaError):
        get_node_schema("../TcpListener")
    assert get_node_schema("UnknownNode") is None


def test_legacy_weighted_destination_alias_preserves_all_documented_options() -> None:
    for node_type in ("TcpConnector", "UdpConnector"):
        schema = get_node_schema(node_type)
        assert schema is not None
        settings = schema["properties"]["settings"]["properties"]
        assert settings["adresses"]["deprecated"] is True
        assert settings["adresses"]["items"]["properties"] == settings["addresses"]["items"]["properties"]



def test_socks5_client_requires_final_target_and_paired_credentials() -> None:
    config = {
        "name": "socks-out",
        "type": "Socks5Client",
        "settings": {
            "address": "dest_context->address",
            "port": "dest_context->port",
            "user": "proxy-user",
        },
        "next": "carrier",
    }
    result = validate_node_config("Socks5Client", config)
    assert result["valid"] is False
    assert any("pass" in item["message"] or "password" in item["message"] for item in result["errors"])

    config["settings"]["pass"] = "proxy-password"
    assert validate_node_config("Socks5Client", config)["valid"] is True


def test_socks5_server_requires_auth_mode_and_udp_reply_address() -> None:
    config = {
        "name": "socks-entry",
        "type": "Socks5Server",
        "settings": {"auth-client-node-name": "auth", "udp": True},
        "next": "outbound",
    }
    result = validate_node_config("Socks5Server", config)
    assert result["valid"] is False
    assert any(item["path"] == "settings.ipv4" for item in result["errors"])

    config["settings"]["ipv4"] = "192.0.2.20"
    assert validate_node_config("Socks5Server", config)["valid"] is True


def test_vless_client_checks_uuid_and_target_aliases() -> None:
    config = {
        "name": "vless-out",
        "type": "VlessClient",
        "settings": {
            "uuid": "8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3",
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "dest_context->protocol",
        },
        "next": "carrier",
    }
    assert validate_node_config("VlessClient", config)["valid"] is True
    config["settings"]["uuid"] = "not-a-uuid"
    assert validate_node_config("VlessClient", config)["valid"] is False


def test_vless_server_enforces_local_or_database_authentication() -> None:
    config = {
        "name": "vless-in",
        "type": "VlessServer",
        "settings": {"connect": True, "udp": False},
        "next": "outbound",
    }
    assert validate_node_config("VlessServer", config)["valid"] is False
    config["settings"]["uuids"] = ["8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3"]
    assert validate_node_config("VlessServer", config)["valid"] is True
    config["settings"]["auth-client-node-name"] = "auth"
    assert validate_node_config("VlessServer", config)["valid"] is False


def test_trojan_client_accepts_sha224_and_requires_destination() -> None:
    config = {
        "name": "trojan-out",
        "type": "TrojanClient",
        "settings": {
            "sha224": "a" * 56,
            "target-address": "example.com",
            "port": 443,
            "protocol": "tcp",
        },
        "next": "tls",
    }
    assert validate_node_config("TrojanClient", config)["valid"] is True
    config["settings"]["password"] = "raw-password"
    assert validate_node_config("TrojanClient", config)["valid"] is False


def test_trojan_server_enforces_one_authentication_source_and_transport() -> None:
    config = {
        "name": "trojan-in",
        "type": "TrojanServer",
        "settings": {"password": "shared-password", "connect": True, "udp": False},
        "next": "outbound",
    }
    assert validate_node_config("TrojanServer", config)["valid"] is True
    config["settings"]["auth-client-node-name"] = "auth"
    assert validate_node_config("TrojanServer", config)["valid"] is False
    config["settings"].pop("password")
    config["settings"]["connect"] = False
    assert validate_node_config("TrojanServer", config)["valid"] is False


def test_proxy_dns_chain_can_use_the_same_proxy_client_transport() -> None:
    config = {
        "name": "vless-out",
        "type": "VlessClient",
        "settings": {
            "uuid": "8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3",
            "address": "example.com",
            "port": 443,
            "dns-behaviour": {
                "resolve": True,
                "mode": "chain",
                "servers": ["203.0.113.53:53"],
            },
        },
        "next": "carrier",
    }
    result = validate_node_config("VlessClient", config)
    assert result["valid"] is True



def test_socks5_client_requires_final_target_and_paired_credentials() -> None:
    config = {
        "name": "socks-out",
        "type": "Socks5Client",
        "settings": {
            "address": "dest_context->address",
            "port": "dest_context->port",
            "user": "proxy-user",
        },
        "next": "carrier",
    }
    result = validate_node_config("Socks5Client", config)
    assert result["valid"] is False
    assert any("pass" in item["message"] or "password" in item["message"] for item in result["errors"])

    config["settings"]["pass"] = "proxy-password"
    assert validate_node_config("Socks5Client", config)["valid"] is True


def test_socks5_server_requires_auth_mode_and_udp_reply_address() -> None:
    config = {
        "name": "socks-entry",
        "type": "Socks5Server",
        "settings": {"auth-client-node-name": "auth", "udp": True},
        "next": "outbound",
    }
    result = validate_node_config("Socks5Server", config)
    assert result["valid"] is False
    assert any("ipv4" in item["message"] for item in result["errors"])

    config["settings"]["ipv4"] = "192.0.2.20"
    assert validate_node_config("Socks5Server", config)["valid"] is True


def test_vless_client_checks_uuid_and_target_aliases() -> None:
    config = {
        "name": "vless-out",
        "type": "VlessClient",
        "settings": {
            "uuid": "8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3",
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "dest_context->protocol",
        },
        "next": "carrier",
    }
    assert validate_node_config("VlessClient", config)["valid"] is True
    config["settings"]["uuid"] = "not-a-uuid"
    assert validate_node_config("VlessClient", config)["valid"] is False


def test_vless_server_enforces_local_or_database_authentication() -> None:
    config = {
        "name": "vless-in",
        "type": "VlessServer",
        "settings": {"connect": True, "udp": False},
        "next": "outbound",
    }
    assert validate_node_config("VlessServer", config)["valid"] is False
    config["settings"]["uuids"] = ["8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3"]
    assert validate_node_config("VlessServer", config)["valid"] is True
    config["settings"]["auth-client-node-name"] = "auth"
    assert validate_node_config("VlessServer", config)["valid"] is False


def test_trojan_client_accepts_sha224_and_requires_destination() -> None:
    config = {
        "name": "trojan-out",
        "type": "TrojanClient",
        "settings": {
            "sha224": "a" * 56,
            "target-address": "example.com",
            "port": 443,
            "protocol": "tcp",
        },
        "next": "tls",
    }
    assert validate_node_config("TrojanClient", config)["valid"] is True
    config["settings"]["password"] = "raw-password"
    assert validate_node_config("TrojanClient", config)["valid"] is False


def test_trojan_server_enforces_one_authentication_source_and_transport() -> None:
    config = {
        "name": "trojan-in",
        "type": "TrojanServer",
        "settings": {"password": "shared-password", "connect": True, "udp": False},
        "next": "outbound",
    }
    assert validate_node_config("TrojanServer", config)["valid"] is True
    config["settings"]["auth-client-node-name"] = "auth"
    assert validate_node_config("TrojanServer", config)["valid"] is False
    config["settings"].pop("password")
    config["settings"]["connect"] = False
    assert validate_node_config("TrojanServer", config)["valid"] is False


def test_proxy_dns_chain_can_use_the_same_proxy_client_transport() -> None:
    config = {
        "name": "vless-out",
        "type": "VlessClient",
        "settings": {
            "uuid": "8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3",
            "address": "example.com",
            "port": 443,
            "dns-behaviour": {
                "resolve": True,
                "mode": "chain",
                "servers": ["203.0.113.53:53"],
            },
        },
        "next": "carrier",
    }
    result = validate_node_config("VlessClient", config)
    assert result["valid"] is True
