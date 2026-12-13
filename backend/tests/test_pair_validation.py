import base64
import hashlib
from copy import deepcopy

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient

from waterwall_manager.catalog_service import get_node_catalog
from waterwall_manager.main import app
from waterwall_manager.pair_validator import (
    CLIENT_SERVER_PAIRS,
    OPTIONAL_TRANSPORT_CLIENT_TYPES,
    validate_config_pair,
)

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


def packet_mode_pair_request() -> dict:
    request = pair_request()
    client_encryption = request["client_config"]["nodes"][3]
    server_encryption = request["server_config"]["nodes"][1]
    client_encryption["next"] = "packet-output"
    server_encryption["next"] = "packet-output"

    request["client_config"]["nodes"] = [
        {
            "name": "packet-input",
            "type": "TunDevice",
            "settings": {"device-name": "ww-ci0", "device-ip": "10.250.0.1/24"},
            "next": "encrypt-out",
        },
        client_encryption,
        {
            "name": "packet-output",
            "type": "TunDevice",
            "settings": {"device-name": "ww-co0", "device-ip": "10.250.1.1/24"},
        },
    ]
    request["server_config"]["nodes"] = [
        {
            "name": "packet-input",
            "type": "TunDevice",
            "settings": {"device-name": "ww-si0", "device-ip": "10.251.0.1/24"},
            "next": "encrypt-in",
        },
        server_encryption,
        {
            "name": "packet-output",
            "type": "TunDevice",
            "settings": {"device-name": "ww-so0", "device-ip": "10.251.1.1/24"},
        },
    ]
    request["pairs"] = [
        {"client_node": "encrypt-out", "server_node": "encrypt-in"},
    ]
    return request



VLESS_TEST_UUID = "5783a3e7-e373-51cd-8642-c83782b807c5"


def vless_socks5_tls_pair_request(
    *,
    client_uuid: str = VLESS_TEST_UUID,
    server_uuid: str | None = None,
) -> dict:
    if server_uuid is None:
        server_uuid = client_uuid
    return {
        "client_config": {
            "name": "vless-socks5-client",
            "config-version": 1,
            "nodes": [
                {
                    "name": "local-socks",
                    "type": "TcpUdpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "socks",
                },
                {
                    "name": "socks",
                    "type": "Socks5Server",
                    "settings": {
                        "no-auth": True,
                        "connect": True,
                        "udp": True,
                        "ipv4": "127.0.0.1",
                    },
                    "next": "vless-out",
                },
                {
                    "name": "vless-out",
                    "type": "VlessClient",
                    "settings": {
                        "uuid": client_uuid,
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                        "protocol": "dest_context->protocol",
                        "dns-behaviour": {"resolve": False},
                    },
                    "next": "tls-client",
                },
                {
                    "name": "tls-client",
                    "type": "TlsClient",
                    "settings": {"sni": "tunnel.example.test", "verify": True},
                    "next": "server",
                },
                {
                    "name": "server",
                    "type": "TcpConnector",
                    "settings": {"address": "198.51.100.20", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "vless-socks5-server",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "tls-server",
                },
                {
                    "name": "tls-server",
                    "type": "TlsServer",
                    "settings": {
                        "cert-file": "/etc/waterwall/fullchain.pem",
                        "key-file": "/etc/waterwall/privkey.pem",
                    },
                    "next": "vless-in",
                },
                {
                    "name": "vless-in",
                    "type": "VlessServer",
                    "settings": {
                        "uuid": server_uuid,
                        "connect": True,
                        "udp": True,
                    },
                    "next": "outbound",
                },
                {
                    "name": "outbound",
                    "type": "TcpUdpConnector",
                    "settings": {
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                    },
                },
            ],
        },
        "pairs": [
            {"client_node": "vless-out", "server_node": "vless-in"},
            {"client_node": "tls-client", "server_node": "tls-server"},
        ],
    }


def vless_pair_request(
    *,
    client_uuid: str = VLESS_TEST_UUID,
    server_settings: dict | None = None,
    protocol: str = "tcp",
) -> dict:
    client_vless_settings = {
        "uuid": client_uuid,
        "address": "example.net",
        "port": 443,
        "protocol": protocol,
    }
    if server_settings is None:
        server_settings = {"uuid": VLESS_TEST_UUID}
    return {
        "client_config": {
            "name": "vless-client-config",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "vless-out",
                },
                {
                    "name": "vless-out",
                    "type": "VlessClient",
                    "settings": client_vless_settings,
                    "next": "relay",
                },
                {
                    "name": "relay",
                    "type": "TcpConnector",
                    "settings": {"address": "vless.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "vless-server-config",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "vless-in",
                },
                {
                    "name": "vless-in",
                    "type": "VlessServer",
                    "settings": server_settings,
                    "next": "service",
                },
                {
                    "name": "service",
                    "type": "TcpConnector",
                    "settings": {
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                    },
                },
            ],
        },
        "pairs": [{"client_node": "vless-out", "server_node": "vless-in"}],
    }



VMESS_REMOTE_EXIT_TEST_UUID = "11111111-2222-4333-8444-555555555555"


def vmess_socks5_tls_pair_request(
    *, client_uuid: str = VMESS_REMOTE_EXIT_TEST_UUID,
    server_uuid: str = VMESS_REMOTE_EXIT_TEST_UUID,
) -> dict:
    return {
        "client_config": {
            "name": "vmess-socks5-client",
            "config-version": 1,
            "nodes": [
                {
                    "name": "local-socks",
                    "type": "TcpUdpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "socks",
                },
                {
                    "name": "socks",
                    "type": "Socks5Server",
                    "settings": {
                        "no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"
                    },
                    "next": "vmess",
                },
                {
                    "name": "vmess",
                    "type": "VmessClient",
                    "settings": {
                        "uuid": client_uuid,
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                        "protocol": "dest_context->protocol",
                        "security": "aes-128-gcm",
                        "dns-behaviour": {"resolve": False},
                    },
                    "next": "tls",
                },
                {
                    "name": "tls",
                    "type": "TlsClient",
                    "settings": {"sni": "tunnel.example.test", "verify": True},
                    "next": "server",
                },
                {
                    "name": "server",
                    "type": "TcpConnector",
                    "settings": {"address": "198.51.100.20", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "vmess-socks5-server",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "tls",
                },
                {
                    "name": "tls",
                    "type": "TlsServer",
                    "settings": {
                        "cert-file": "/etc/waterwall/fullchain.pem",
                        "key-file": "/etc/waterwall/privkey.pem",
                    },
                    "next": "vmess",
                },
                {
                    "name": "vmess",
                    "type": "VmessServer",
                    "settings": {"uuid": server_uuid, "connect": True, "udp": True},
                    "next": "outbound",
                },
                {
                    "name": "outbound",
                    "type": "TcpUdpConnector",
                    "settings": {
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                    },
                },
            ],
        },
        "pairs": [
            {"client_node": "vmess", "server_node": "vmess"},
            {"client_node": "tls", "server_node": "tls"},
        ],
    }


def test_guided_vmess_over_tls_remote_socks5_pair_validates_both_protocol_layers() -> None:
    request = vmess_socks5_tls_pair_request()
    result = validate_config_pair(request)

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert result["pair_count"] == 2
    assert [item["client_type"] for item in result["pair_checks"]] == ["VmessClient", "TlsClient"]
    assert [item["server_type"] for item in result["pair_checks"]] == ["VmessServer", "TlsServer"]
    assert any("UUIDv5/UUID identity is present" in check for check in result["pair_checks"][0]["checks"])
    assert any("TCP/UDP command selection" in check for check in result["pair_checks"][0]["checks"])
    assert any("body-security mode is allowed" in check for check in result["pair_checks"][0]["checks"])
    assert any("TlsServer accepts any Client SNI" in check for check in result["pair_checks"][1]["checks"])

    client_nodes = request["client_config"]["nodes"]
    server_nodes = request["server_config"]["nodes"]
    assert [node["type"] for node in client_nodes] == [
        "TcpUdpListener", "Socks5Server", "VmessClient", "TlsClient", "TcpConnector"
    ]
    assert [node["type"] for node in server_nodes] == [
        "TcpListener", "TlsServer", "VmessServer", "TcpUdpConnector"
    ]
    assert client_nodes[0]["settings"] == {"address": "127.0.0.1", "port": 1080}
    assert client_nodes[1]["settings"] == {
        "no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"
    }
    assert client_nodes[2]["settings"]["protocol"] == "dest_context->protocol"
    assert client_nodes[2]["settings"]["security"] == "aes-128-gcm"
    assert client_nodes[2]["settings"]["dns-behaviour"] == {"resolve": False}
    assert client_nodes[2]["settings"]["uuid"] == server_nodes[2]["settings"]["uuid"]
    assert server_nodes[2]["settings"] == {
        "uuid": VMESS_REMOTE_EXIT_TEST_UUID, "connect": True, "udp": True
    }
    assert client_nodes[3]["settings"]["verify"] is True
    assert server_nodes[1]["settings"]["cert-file"] == "/etc/waterwall/fullchain.pem"
    assert server_nodes[1]["settings"]["key-file"] == "/etc/waterwall/privkey.pem"
    assert "key-file" not in client_nodes[3]["settings"]


def test_guided_vmess_over_tls_remote_socks5_pair_rejects_mismatched_uuid() -> None:
    private_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    result = validate_config_pair(
        vmess_socks5_tls_pair_request(
            client_uuid=private_uuid,
            server_uuid=VMESS_REMOTE_EXIT_TEST_UUID,
        )
    )

    assert result["valid"] is False
    assert any("not present" in item["message"] for item in result["errors"])
    assert private_uuid not in str(result)


def test_guided_vless_over_tls_remote_socks5_pair_validates_both_protocol_layers() -> None:
    request = vless_socks5_tls_pair_request()
    result = validate_config_pair(request)

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert result["pair_count"] == 2
    assert [item["client_type"] for item in result["pair_checks"]] == ["VlessClient", "TlsClient"]
    assert [item["server_type"] for item in result["pair_checks"]] == ["VlessServer", "TlsServer"]
    assert any("UUID membership" in check for check in result["pair_checks"][0]["checks"])
    assert any("command selection" in check for check in result["pair_checks"][0]["checks"])
    assert any("SNI" in check for check in result["pair_checks"][1]["checks"])

    client_nodes = request["client_config"]["nodes"]
    server_nodes = request["server_config"]["nodes"]
    assert [node["type"] for node in client_nodes] == [
        "TcpUdpListener", "Socks5Server", "VlessClient", "TlsClient", "TcpConnector"
    ]
    assert [node["type"] for node in server_nodes] == [
        "TcpListener", "TlsServer", "VlessServer", "TcpUdpConnector"
    ]
    assert client_nodes[0]["settings"] == {"address": "127.0.0.1", "port": 1080}
    assert client_nodes[1]["settings"] == {
        "no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"
    }
    assert client_nodes[2]["settings"]["protocol"] == "dest_context->protocol"
    assert client_nodes[2]["settings"]["dns-behaviour"] == {"resolve": False}
    assert client_nodes[2]["settings"]["uuid"] == server_nodes[2]["settings"]["uuid"]
    assert server_nodes[2]["settings"] == {
        "uuid": VLESS_TEST_UUID, "connect": True, "udp": True
    }
    assert client_nodes[3]["settings"]["verify"] is True
    assert server_nodes[1]["settings"]["cert-file"] == "/etc/waterwall/fullchain.pem"
    assert server_nodes[1]["settings"]["key-file"] == "/etc/waterwall/privkey.pem"
    assert "key-file" not in client_nodes[3]["settings"]


def test_guided_vless_over_tls_remote_socks5_pair_rejects_mismatched_uuid() -> None:
    private_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    result = validate_config_pair(
        vless_socks5_tls_pair_request(client_uuid=private_uuid, server_uuid=VLESS_TEST_UUID)
    )

    assert result["valid"] is False
    assert any("not present" in item["message"] for item in result["errors"])
    assert private_uuid not in str(result)


def test_vless_pair_accepts_matching_dashed_client_and_compact_server_uuid() -> None:
    result = validate_config_pair(
        vless_pair_request(
            server_settings={"uuid": VLESS_TEST_UUID.replace("-", "")}
        )
    )

    assert result["valid"] is True
    assert any("UUID membership" in check for check in result["pair_checks"][0]["checks"])


def test_vless_pair_rejects_uuid_mismatch_without_echoing_identity() -> None:
    private_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    result = validate_config_pair(
        vless_pair_request(
            client_uuid=private_uuid,
            server_settings={"uuids": [VLESS_TEST_UUID]},
        )
    )

    assert result["valid"] is False
    assert any("not present" in item["message"] for item in result["errors"])
    assert private_uuid not in str(result)


def test_vless_pair_accepts_user_object_identity_alias() -> None:
    result = validate_config_pair(
        vless_pair_request(
            server_settings={"users": [{"user-id": VLESS_TEST_UUID, "username": "demo"}]}
        )
    )

    assert result["valid"] is True


def test_vless_pair_rejects_disabled_server_command() -> None:
    result = validate_config_pair(
        vless_pair_request(server_settings={"uuid": VLESS_TEST_UUID, "connect": False})
    )

    assert result["valid"] is False
    assert any("connect=true" in item["message"] for item in result["errors"])


def test_vless_pair_checks_udp_command_selection() -> None:
    result = validate_config_pair(
        vless_pair_request(
            protocol="udp",
            server_settings={"uuid": VLESS_TEST_UUID, "connect": True, "udp": False},
        )
    )

    assert result["valid"] is False
    assert any("udp=true" in item["message"] for item in result["errors"])


def test_vless_dynamic_protocol_requires_both_server_commands() -> None:
    result = validate_config_pair(
        vless_pair_request(
            protocol="dest_context->protocol",
            server_settings={"uuid": VLESS_TEST_UUID, "connect": True, "udp": False},
        )
    )

    assert result["valid"] is False
    assert any("udp=true" in item["message"] for item in result["errors"])


def test_vless_database_auth_requires_existing_authentication_client_and_warns() -> None:
    request = vless_pair_request(
        server_settings={"auth-client-node-name": "auth-db"}
    )
    request["server_config"]["nodes"].extend(
        [
            {
                "name": "auth-db",
                "type": "AuthenticationClient",
                "settings": {"name": "edge-test", "secret": "secret-for-tests"},
                "next": "auth-relay",
            },
            {
                "name": "auth-relay",
                "type": "TcpConnector",
                "settings": {"address": "127.0.0.1", "port": 9876},
            },
        ]
    )

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("cannot be verified" in item["message"] for item in result["warnings"])


def test_vless_database_auth_rejects_missing_authentication_client_reference() -> None:
    result = validate_config_pair(
        vless_pair_request(
            server_settings={"auth-client-node-name": "missing-auth-db"}
        )
    )

    assert result["valid"] is False
    assert any("existing AuthenticationClient" in item["message"] for item in result["errors"])



def test_vless_pair_rejects_non_string_protocol_without_crashing() -> None:
    request = vless_pair_request()
    request["client_config"]["nodes"][1]["settings"]["protocol"] = ["tcp"]

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("protocol must be a string" in item["message"] for item in result["errors"])

def test_vless_pair_rejects_malformed_client_uuid() -> None:
    result = validate_config_pair(
        vless_pair_request(client_uuid="not-a-uuid")
    )

    assert result["valid"] is False
    assert any("32-character hexadecimal" in item["message"] for item in result["errors"])




VMESS_SHORT_ID_UUID = "106b9dde-356b-5769-b2f6-7ea4193ec5f7"


def vmess_pair_request(
    *,
    client_id: str = "waterwall",
    server_settings: dict | None = None,
    client_settings: dict | None = None,
    protocol: str | None = None,
    auth_chain: bool = False,
    client_source_type: str | None = None,
) -> dict:
    if client_settings is None:
        client_settings = {
            "id": client_id,
            "address": "final-destination.example",
            "port": 8443,
        }
        if protocol is not None:
            client_settings["protocol"] = protocol
    if server_settings is None:
        server_settings = {"uuid": VMESS_SHORT_ID_UUID}
    server_connect = server_settings.get("connect", True) is True
    server_udp = server_settings.get("udp", True) is True
    if server_connect and server_udp:
        outbound_type = "TcpUdpConnector"
    elif server_connect:
        outbound_type = "TcpConnector"
    else:
        outbound_type = "UdpConnector"
    server_nodes = [
        {
            "name": "entry",
            "type": "TcpListener",
            "settings": {"address": "0.0.0.0", "port": 443},
            "next": "vmess-in",
        },
        {
            "name": "vmess-in",
            "type": "VmessServer",
            "settings": server_settings,
            "next": "service",
        },
        {
            "name": "service",
            "type": outbound_type,
            "settings": {
                "address": "dest_context->address",
                "port": "dest_context->port",
            },
        },
    ]
    if auth_chain:
        server_nodes.extend(
            [
                {
                    "name": "auth-db",
                    "type": "AuthenticationClient",
                    "settings": {"name": "edge-test", "secret": "secret-for-tests"},
                    "next": "auth-relay",
                },
                {
                    "name": "auth-relay",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 9876},
                },
            ]
        )
    selected_protocol = (
        protocol
        if protocol is not None
        else client_settings.get("protocol", client_settings.get("proto", "tcp"))
    )
    if not isinstance(selected_protocol, str):
        selected_protocol = "tcp"
    normalized_protocol = selected_protocol.casefold()
    inferred_source_type = (
        "TcpUdpListener"
        if normalized_protocol in {"dest_context->protocol", "line->dest_ctx->protocol"}
        else "UdpListener"
        if normalized_protocol in {"udp", "udp-associate"}
        else "TcpListener"
    )
    source_type = client_source_type or inferred_source_type
    return {
        "client_config": {
            "name": "vmess-client-config",
            "nodes": [
                {
                    "name": "entry",
                    "type": source_type,
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "vmess-out",
                },
                {
                    "name": "vmess-out",
                    "type": "VmessClient",
                    "settings": client_settings,
                    "next": "relay",
                },
                {
                    "name": "relay",
                    "type": "TcpConnector",
                    "settings": {"address": "vmess.example.net", "port": 443},
                },
            ],
        },
        "server_config": {"name": "vmess-server-config", "nodes": server_nodes},
        "pairs": [{"client_node": "vmess-out", "server_node": "vmess-in"}],
    }


def test_vmess_static_udp_requires_udp_capable_application_input() -> None:
    result = validate_config_pair(
        vmess_pair_request(protocol="udp", client_source_type="TcpListener")
    )

    assert result["valid"] is False
    assert any("upstream UDP-capable source" in item["message"] for item in result["errors"])


def test_vmess_static_tcp_rejects_udp_only_application_input() -> None:
    result = validate_config_pair(
        vmess_pair_request(protocol="tcp", client_source_type="UdpListener")
    )

    assert result["valid"] is False
    assert any("upstream TCP-capable source" in item["message"] for item in result["errors"])


def test_vmess_dynamic_protocol_uses_known_single_transport_source() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            protocol="dest_context->protocol",
            client_source_type="TcpListener",
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "connect": True,
                "udp": False,
            },
        )
    )

    assert result["valid"] is True


def test_vmess_dynamic_protocol_on_udp_only_source_requires_udp_command() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            protocol="line->dest_ctx->protocol",
            client_source_type="UdpListener",
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "connect": False,
                "udp": True,
            },
        )
    )

    assert result["valid"] is True


def test_vmess_client_rejects_direct_udp_connector_for_stream_carrier() -> None:
    request = vmess_pair_request()
    request["client_config"]["nodes"][2]["type"] = "UdpConnector"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("byte stream" in item["message"] for item in result["errors"])


def test_vmess_pair_normalizes_short_id_to_waterwall_uuidv5_vector() -> None:
    result = validate_config_pair(vmess_pair_request())

    assert result["valid"] is True
    assert any("UUIDv5/UUID identity" in item for item in result["pair_checks"][0]["checks"])


def test_vmess_pair_matches_compact_and_dashed_uuid_forms() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            client_id="5783a3e7-e373-51cd-8642-c83782b807c5",
            server_settings={"users": ["5783A3E7E37351CD8642C83782B807C5"]},
        )
    )

    assert result["valid"] is True


def test_vmess_pair_matches_short_id_and_uuid_user_object_alias() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={
                "users": [{"user-id": VMESS_SHORT_ID_UUID, "username": "demo"}]
            }
        )
    )

    assert result["valid"] is True


def test_vmess_pair_accepts_uuid_plus_uuids_and_users_sources() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "uuids": ["5783a3e7-e373-51cd-8642-c83782b807c5"],
                "users": [{"id": "test"}],
            }
        )
    )

    assert result["valid"] is True


def test_vmess_pair_rejects_identity_mismatch_without_echoing_identifier() -> None:
    private_id = "private-vmess-identity"
    result = validate_config_pair(
        vmess_pair_request(
            client_id=private_id,
            server_settings={"uuids": [VMESS_SHORT_ID_UUID]},
        )
    )

    assert result["valid"] is False
    assert any("not present" in item["message"] for item in result["errors"])
    assert private_id not in str(result)


def test_vmess_pair_preserves_short_id_whitespace_and_case() -> None:
    spaced = validate_config_pair(
        vmess_pair_request(
            client_id="waterwall ",
            server_settings={"uuid": VMESS_SHORT_ID_UUID},
        )
    )
    upper = validate_config_pair(
        vmess_pair_request(
            client_id="WATERWALL",
            server_settings={"uuid": VMESS_SHORT_ID_UUID},
        )
    )

    assert spaced["valid"] is False
    assert upper["valid"] is False


def test_vmess_pair_rejects_invalid_uuid_sized_identity() -> None:
    result = validate_config_pair(
        vmess_pair_request(client_id="g2345678901234567890123456789012")
    )

    assert result["valid"] is False
    assert any("strict dashed/compact UUID" in item["message"] for item in result["errors"])


def test_vmess_pair_rejects_short_identity_over_30_utf8_bytes() -> None:
    result = validate_config_pair(vmess_pair_request(client_id=("é" * 15) + "a"))

    assert result["valid"] is False
    assert any("1..30 bytes" in item["message"] for item in result["errors"])


def test_vmess_pair_rejects_embedded_nul_identity_without_echoing_it() -> None:
    private_id = "water\x00wall"
    result = validate_config_pair(vmess_pair_request(client_id=private_id))

    assert result["valid"] is False
    assert private_id not in str(result)


def test_vmess_pair_requires_exactly_one_client_identity_alias() -> None:
    request = vmess_pair_request(
        client_settings={
            "uuid": VMESS_SHORT_ID_UUID,
            "id": "waterwall",
            "address": "target.example",
            "port": 443,
        }
    )

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("exactly one credential field" in item["message"] for item in result["errors"])


def test_vmess_pair_rejects_duplicate_normalized_server_identities() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "uuids": ["waterwall"],
            }
        )
    )

    assert result["valid"] is False
    assert any("Duplicate normalized VMess identity" in item["message"] for item in result["errors"])


def test_vmess_pair_rejects_users_and_clients_together() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={
                "users": ["waterwall"],
                "clients": ["another"],
            }
        )
    )

    assert result["valid"] is False
    assert any("either users or clients" in item["message"] for item in result["errors"])


def test_vmess_database_auth_requires_authentication_client_and_warns() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={"auth-client-node-name": "auth-db"},
            auth_chain=True,
        )
    )

    assert result["valid"] is True
    assert any("cannot be verified" in item["message"] for item in result["warnings"])
    assert any(
        "AuthenticationClient reference" in item
        for item in result["pair_checks"][0]["checks"]
    )


def test_vmess_database_auth_rejects_missing_authentication_client() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={"auth-client-node-name": "missing-auth-db"}
        )
    )

    assert result["valid"] is False
    assert any("existing AuthenticationClient" in item["message"] for item in result["errors"])


def test_vmess_database_auth_rejects_mixed_local_credentials() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={
                "auth-client-node-name": "auth-db",
                "uuid": VMESS_SHORT_ID_UUID,
            },
            auth_chain=True,
        )
    )

    assert result["valid"] is False
    assert any("not both" in item["message"] for item in result["errors"])


def test_vmess_pair_rejects_disabled_server_tcp_command() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={"uuid": VMESS_SHORT_ID_UUID, "connect": False}
        )
    )

    assert result["valid"] is False
    assert any("connect=true" in item["message"] for item in result["errors"])


def test_vmess_pair_checks_udp_command_selection_case_insensitively() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            protocol="UDP-ASSOCIATE",
            server_settings={"uuid": VMESS_SHORT_ID_UUID, "udp": False},
        )
    )

    assert result["valid"] is False
    assert any("udp=true" in item["message"] for item in result["errors"])


def test_vmess_dynamic_protocol_requires_both_server_commands() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            protocol="dest_context->protocol",
            server_settings={"uuid": VMESS_SHORT_ID_UUID, "connect": True, "udp": False},
        )
    )

    assert result["valid"] is False
    assert any("udp=true" in item["message"] for item in result["errors"])


def test_vmess_pair_accepts_matching_fixed_body_security_mode() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            client_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "address": "final.example",
                "port": 8443,
                "security": "CHACHA20-POLY1305",
            },
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "allowed-security": ["chacha20-poly1305"],
            },
        )
    )

    assert result["valid"] is True


def test_vmess_pair_rejects_body_security_not_allowed_by_server() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "allowed-security": ["chacha20-poly1305"],
            }
        )
    )

    assert result["valid"] is False
    assert any("does not include" in item["message"] for item in result["errors"])


def test_vmess_pair_rejects_server_allowed_security_case_mismatch() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "allowed-security": ["AES-128-GCM"],
            }
        )
    )

    assert result["valid"] is False
    assert any("exact lowercase" in item["message"] for item in result["errors"])


def test_vmess_auto_security_warns_when_server_allows_only_one_cipher() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            client_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "address": "target.example",
                "port": 443,
                "security": "auto",
            },
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "allowed-security": ["aes-128-gcm"],
            },
        )
    )

    assert result["valid"] is True
    assert any("depends on the client build and host" in item["message"] for item in result["warnings"])


def test_vmess_auto_security_rejects_server_with_no_encrypted_modes() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            client_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "address": "target.example",
                "port": 443,
                "security": "auto",
            },
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "allowed-security": ["none", "zero"],
            },
        )
    )

    assert result["valid"] is False
    assert any("at least one encrypted AES/ChaCha" in item["message"] for item in result["errors"])


def test_vmess_zero_security_rejects_udp_and_warns_for_dynamic_protocol() -> None:
    request = vmess_pair_request(protocol="udp")
    request["client_config"]["nodes"][1]["settings"]["security"] = "zero"
    fixed_udp = validate_config_pair(request)

    dynamic = vmess_pair_request(protocol="dest_context->protocol")
    dynamic["client_config"]["nodes"][1]["settings"]["security"] = "zero"
    dynamic_result = validate_config_pair(dynamic)

    assert fixed_udp["valid"] is False
    assert any("supports TCP only" in item["message"] for item in fixed_udp["errors"])
    assert dynamic_result["valid"] is True
    assert any("UDP flow" in item["message"] for item in dynamic_result["warnings"])


def test_vmess_packetaddr_requires_server_packetaddr_and_udp() -> None:
    request = vmess_pair_request(
        protocol="udp",
        server_settings={
            "uuid": VMESS_SHORT_ID_UUID,
            "packetaddr": False,
        },
    )
    request["client_config"]["nodes"][1]["settings"]["packet-encoding"] = "packetaddr"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("packetaddr=true" in item["message"] for item in result["errors"])


def test_vmess_packetaddr_is_rejected_with_fixed_tcp() -> None:
    request = vmess_pair_request()
    request["client_config"]["nodes"][1]["settings"]["packet-encoding"] = "packetaddr"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("not valid with fixed TCP" in item["message"] for item in result["errors"])


def test_vmess_packetaddr_dynamic_protocol_warns_about_tcp_and_udp_paths() -> None:
    request = vmess_pair_request(protocol="dest_context->protocol")
    request["client_config"]["nodes"][1]["settings"]["packet-encoding"] = "packetaddr"

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("TCP offers retain ordinary destination encoding" in item["message"] for item in result["warnings"])


def test_vmess_server_direct_dual_protocol_output_requires_tcp_udp_connector() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "connect": True,
                "udp": True,
            }
        )
    )

    assert result["valid"] is True
    assert any("direct outbound connector" in check for check in result["pair_checks"][0]["checks"])


def test_vmess_dual_protocol_server_rejects_tcp_only_direct_connector() -> None:
    request = vmess_pair_request()
    request["server_config"]["nodes"][2]["type"] = "TcpConnector"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("requires a direct TcpUdpConnector" in item["message"] for item in result["errors"])


def test_vmess_udp_only_server_accepts_tcp_udp_direct_connector() -> None:
    request = vmess_pair_request(
        protocol="udp",
        server_settings={
            "uuid": VMESS_SHORT_ID_UUID,
            "connect": False,
            "udp": True,
        }
    )
    request["server_config"]["nodes"][2]["type"] = "TcpUdpConnector"

    result = validate_config_pair(request)

    assert result["valid"] is True


def test_vmess_server_tcp_only_rejects_direct_udp_connector() -> None:
    request = vmess_pair_request(
        server_settings={
            "uuid": VMESS_SHORT_ID_UUID,
            "connect": True,
            "udp": False,
        }
    )
    request["server_config"]["nodes"][2]["type"] = "UdpConnector"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("TCP-only VmessServer cannot use" in item["message"] for item in result["errors"])


def test_vmess_server_udp_only_rejects_direct_tcp_connector() -> None:
    request = vmess_pair_request(
        protocol="udp",
        server_settings={
            "uuid": VMESS_SHORT_ID_UUID,
            "connect": False,
            "udp": True,
        }
    )
    request["server_config"]["nodes"][2]["type"] = "TcpConnector"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("UDP-only VmessServer cannot use" in item["message"] for item in result["errors"])


def test_vmess_server_udp_only_accepts_udp_connector() -> None:
    request = vmess_pair_request(
        protocol="udp",
        server_settings={
            "uuid": VMESS_SHORT_ID_UUID,
            "connect": False,
            "udp": True,
        }
    )
    request["server_config"]["nodes"][2]["type"] = "UdpConnector"

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("direct outbound connector" in check for check in result["pair_checks"][0]["checks"])


def test_vmess_server_tcp_only_accepts_tcp_connector() -> None:
    request = vmess_pair_request(
        server_settings={
            "uuid": VMESS_SHORT_ID_UUID,
            "connect": True,
            "udp": False,
        }
    )
    request["server_config"]["nodes"][2]["type"] = "TcpConnector"

    result = validate_config_pair(request)

    assert result["valid"] is True


def test_vmess_client_target_destination_is_not_compared_with_server_listener() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            client_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "address": "different-final-destination.example",
                "port": 80,
            },
            server_settings={"uuid": VMESS_SHORT_ID_UUID},
        )
    )

    assert result["valid"] is True
    assert any("final proxied destination" in item["message"] for item in result["warnings"])




def test_vmess_server_udp_only_rejects_raw_zero_security_allow_list() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "connect": False,
                "allowed-security": ["zero"],
            }
        )
    )

    assert result["valid"] is False
    assert any("raw zero cannot represent UDP" in item["message"] for item in result["errors"])


def test_vmess_server_rejects_null_allowed_security() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "allowed-security": None,
            }
        )
    )

    assert result["valid"] is False
    assert any("non-empty array" in item["message"] for item in result["errors"])


def test_vmess_none_security_with_chunked_udp_is_compatible() -> None:
    result = validate_config_pair(
        vmess_pair_request(
            protocol="udp",
            client_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "address": "final.example",
                "port": 53,
                "protocol": "udp",
                "security": "none",
            },
            server_settings={
                "uuid": VMESS_SHORT_ID_UUID,
                "allowed-security": ["none"],
                "udp": True,
            },
        )
    )

    assert result["valid"] is True


def test_vmess_packetaddr_udp_uses_server_default_enabled_setting() -> None:
    request = vmess_pair_request(protocol="udp")
    request["client_config"]["nodes"][1]["settings"]["packet-encoding"] = "packetaddr"

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("packetaddr mode" in item for item in result["pair_checks"][0]["checks"])


def test_vmess_auto_security_accepts_server_default_allow_list() -> None:
    request = vmess_pair_request()
    request["client_config"]["nodes"][1]["settings"]["security"] = "auto"

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("both possible encrypted modes" in item for item in result["pair_checks"][0]["checks"])


TROJAN_TEST_PASSWORD = "waterwall-trojan-test-password"


def trojan_pair_request(
    *,
    client_password: str = TROJAN_TEST_PASSWORD,
    server_settings: dict | None = None,
    protocol: str = "tcp",
    client_password_field: str = "password",
) -> dict:
    client_settings = {
        client_password_field: client_password,
        "address": "trojan.example.net",
        "port": 443,
        "protocol": protocol,
    }
    if server_settings is None:
        server_settings = {"password": TROJAN_TEST_PASSWORD}
    return {
        "client_config": {
            "name": "trojan-client-config",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "trojan-out",
                },
                {
                    "name": "trojan-out",
                    "type": "TrojanClient",
                    "settings": client_settings,
                    "next": "relay",
                },
                {
                    "name": "relay",
                    "type": "TcpConnector",
                    "settings": {"address": "trojan.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "trojan-server-config",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "trojan-in",
                },
                {
                    "name": "trojan-in",
                    "type": "TrojanServer",
                    "settings": server_settings,
                    "next": "service",
                },
                {
                    "name": "service",
                    "type": "TcpConnector",
                    "settings": {
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                    },
                },
            ],
        },
        "pairs": [{"client_node": "trojan-out", "server_node": "trojan-in"}],
    }


def test_trojan_pair_accepts_matching_raw_passwords() -> None:
    result = validate_config_pair(trojan_pair_request())

    assert result["valid"] is True
    assert any("SHA224 password membership" in check for check in result["pair_checks"][0]["checks"])


def test_trojan_pair_accepts_precomputed_client_sha224_digest() -> None:
    digest = hashlib.sha224(TROJAN_TEST_PASSWORD.encode("utf-8")).hexdigest()
    result = validate_config_pair(
        trojan_pair_request(
            client_password=digest.upper(),
            client_password_field="sha224",
        )
    )

    assert result["valid"] is True


def test_trojan_pair_rejects_password_mismatch_without_echoing_password() -> None:
    private_password = "private-trojan-password-not-for-output"
    result = validate_config_pair(
        trojan_pair_request(
            client_password=private_password,
            server_settings={"passwords": ["a-different-password"]},
        )
    )

    assert result["valid"] is False
    assert any("does not match" in item["message"] for item in result["errors"])
    assert private_password not in str(result)


def test_trojan_pair_accepts_server_user_object_password_alias() -> None:
    result = validate_config_pair(
        trojan_pair_request(
            server_settings={"users": [{"pass": TROJAN_TEST_PASSWORD, "username": "demo"}]}
        )
    )

    assert result["valid"] is True


def test_trojan_pair_rejects_duplicate_server_passwords() -> None:
    result = validate_config_pair(
        trojan_pair_request(
            server_settings={"passwords": [TROJAN_TEST_PASSWORD, TROJAN_TEST_PASSWORD]}
        )
    )

    assert result["valid"] is False
    assert any("duplicate passwords" in item["message"] for item in result["errors"])


def test_trojan_pair_checks_udp_command_selection() -> None:
    result = validate_config_pair(
        trojan_pair_request(
            protocol="udp",
            server_settings={"password": TROJAN_TEST_PASSWORD, "connect": True, "udp": False},
        )
    )

    assert result["valid"] is False
    assert any("TrojanServer udp=true" in item["message"] for item in result["errors"])


def test_trojan_dynamic_protocol_requires_both_server_commands() -> None:
    result = validate_config_pair(
        trojan_pair_request(
            protocol="dest_context->protocol",
            server_settings={"password": TROJAN_TEST_PASSWORD, "connect": False, "udp": True},
        )
    )

    assert result["valid"] is False
    assert any("TrojanServer connect=true" in item["message"] for item in result["errors"])


def test_trojan_database_auth_requires_existing_authentication_client_and_warns() -> None:
    request = trojan_pair_request(
        server_settings={"auth-client-node-name": "auth-db"}
    )
    request["server_config"]["nodes"].extend(
        [
            {
                "name": "auth-db",
                "type": "AuthenticationClient",
                "settings": {"name": "edge-test", "secret": "secret-for-tests"},
                "next": "auth-relay",
            },
            {
                "name": "auth-relay",
                "type": "TcpConnector",
                "settings": {"address": "127.0.0.1", "port": 9876},
            },
        ]
    )

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("cannot be verified" in item["message"] for item in result["warnings"])


def test_trojan_database_auth_rejects_missing_authentication_client_reference() -> None:
    result = validate_config_pair(
        trojan_pair_request(
            server_settings={"auth-client-node-name": "missing-auth-db"}
        )
    )

    assert result["valid"] is False
    assert any("existing AuthenticationClient" in item["message"] for item in result["errors"])


def test_trojan_pair_rejects_malformed_precomputed_digest() -> None:
    result = validate_config_pair(
        trojan_pair_request(
            client_password="not-a-sha224-digest",
            client_password_field="sha224",
        )
    )

    assert result["valid"] is False
    assert any("56 hexadecimal characters" in item["message"] for item in result["errors"])



TROJAN_REMOTE_EXIT_TEST_PASSWORD = "waterwall-guided-trojan-test-password"


def trojan_socks5_tls_pair_request(
    *,
    client_password: str = TROJAN_REMOTE_EXIT_TEST_PASSWORD,
    server_password: str = TROJAN_REMOTE_EXIT_TEST_PASSWORD,
) -> dict:
    return {
        "client_config": {
            "name": "trojan-socks5-client",
            "config-version": 1,
            "nodes": [
                {
                    "name": "local-socks",
                    "type": "TcpUdpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "socks",
                },
                {
                    "name": "socks",
                    "type": "Socks5Server",
                    "settings": {
                        "no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"
                    },
                    "next": "trojan",
                },
                {
                    "name": "trojan",
                    "type": "TrojanClient",
                    "settings": {
                        "password": client_password,
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                        "protocol": "dest_context->protocol",
                        "dns-behaviour": {"resolve": False},
                    },
                    "next": "tls",
                },
                {
                    "name": "tls",
                    "type": "TlsClient",
                    "settings": {"sni": "tunnel.example.test", "verify": True},
                    "next": "server",
                },
                {
                    "name": "server",
                    "type": "TcpConnector",
                    "settings": {"address": "198.51.100.20", "port": 443, "nodelay": True},
                },
            ],
        },
        "server_config": {
            "name": "trojan-socks5-server",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443, "nodelay": True},
                    "next": "tls",
                },
                {
                    "name": "tls",
                    "type": "TlsServer",
                    "settings": {
                        "cert-file": "/etc/waterwall/fullchain.pem",
                        "key-file": "/etc/waterwall/privkey.pem",
                    },
                    "next": "trojan",
                },
                {
                    "name": "trojan",
                    "type": "TrojanServer",
                    "settings": {"password": server_password, "connect": True, "udp": True},
                    "next": "outbound",
                },
                {
                    "name": "outbound",
                    "type": "TcpUdpConnector",
                    "settings": {
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                        "nodelay": True,
                    },
                },
            ],
        },
        "pairs": [
            {"client_node": "trojan", "server_node": "trojan"},
            {"client_node": "tls", "server_node": "tls"},
        ],
    }


def test_guided_trojan_over_tls_remote_socks5_pair_validates_both_protocol_layers() -> None:
    request = trojan_socks5_tls_pair_request()
    result = validate_config_pair(request)

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert result["pair_count"] == 2
    assert [item["client_type"] for item in result["pair_checks"]] == ["TrojanClient", "TlsClient"]
    assert [item["server_type"] for item in result["pair_checks"]] == ["TrojanServer", "TlsServer"]
    assert any("SHA224 password membership" in check for check in result["pair_checks"][0]["checks"])
    assert any("TrojanClient command selection versus TrojanServer connect/udp flags" in check for check in result["pair_checks"][0]["checks"])
    assert any("TlsServer accepts any Client SNI" in check for check in result["pair_checks"][1]["checks"])

    client_nodes = request["client_config"]["nodes"]
    server_nodes = request["server_config"]["nodes"]
    assert [node["type"] for node in client_nodes] == [
        "TcpUdpListener", "Socks5Server", "TrojanClient", "TlsClient", "TcpConnector"
    ]
    assert [node["type"] for node in server_nodes] == [
        "TcpListener", "TlsServer", "TrojanServer", "TcpUdpConnector"
    ]
    assert client_nodes[0]["settings"] == {"address": "127.0.0.1", "port": 1080}
    assert client_nodes[1]["settings"] == {
        "no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"
    }
    assert client_nodes[2]["settings"]["protocol"] == "dest_context->protocol"
    assert client_nodes[2]["settings"]["dns-behaviour"] == {"resolve": False}
    assert client_nodes[2]["settings"]["password"] == server_nodes[2]["settings"]["password"]
    assert server_nodes[2]["settings"] == {
        "password": TROJAN_REMOTE_EXIT_TEST_PASSWORD, "connect": True, "udp": True
    }
    assert client_nodes[3]["settings"]["verify"] is True
    assert server_nodes[1]["settings"]["cert-file"] == "/etc/waterwall/fullchain.pem"
    assert server_nodes[1]["settings"]["key-file"] == "/etc/waterwall/privkey.pem"
    assert "key-file" not in client_nodes[3]["settings"]


def test_guided_trojan_over_tls_remote_socks5_pair_rejects_mismatched_password_without_echoing_it() -> None:
    private_password = "private-guided-trojan-password-not-for-output"
    result = validate_config_pair(
        trojan_socks5_tls_pair_request(
            client_password=private_password,
            server_password="a-different-trojan-password",
        )
    )

    assert result["valid"] is False
    assert any("does not match" in item["message"] for item in result["errors"])
    assert private_password not in str(result)


def socks5_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
    client_transport: str = "TcpConnector",
    server_transport: str = "TcpConnector",
    server_listener: str = "TcpListener",
    client_listener: str = "TcpListener",
    auth_chain: bool = False,
) -> dict:
    if client_settings is None:
        client_settings = {
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "tcp",
        }
    if server_settings is None:
        server_settings = {"no-auth": True, "connect": True, "udp": False}
    client_next = "proxy-transport"
    client_nodes = [
        {
            "name": "entry",
            "type": client_listener,
            "settings": {"address": "127.0.0.1", "port": 1080},
            "next": "socks-out",
        },
        {
            "name": "socks-out",
            "type": "Socks5Client",
            "settings": client_settings,
            "next": client_next,
        },
        {
            "name": client_next,
            "type": client_transport,
            "settings": {"address": "proxy.example.net", "port": 1080},
        },
    ]
    server_nodes = [
        {
            "name": "entry",
            "type": server_listener,
            "settings": {"address": "0.0.0.0", "port": 1080},
            "next": "socks-in",
        },
        {
            "name": "socks-in",
            "type": "Socks5Server",
            "settings": server_settings,
            "next": "outbound",
        },
        {
            "name": "outbound",
            "type": server_transport,
            "settings": {
                "address": "dest_context->address",
                "port": "dest_context->port",
            },
        },
    ]
    if auth_chain:
        server_nodes.extend(
            [
                {
                    "name": "auth-db",
                    "type": "AuthenticationClient",
                    "settings": {"name": "edge-test", "secret": "secret-for-tests"},
                    "next": "auth-transport",
                },
                {
                    "name": "auth-transport",
                    "type": "TcpConnector",
                    "settings": {"address": "auth.example.net", "port": 9000},
                },
            ]
        )
    return {
        "client_config": {
            "name": "socks-client-config",
            "config-version": 1,
            "nodes": client_nodes,
        },
        "server_config": {
            "name": "socks-server-config",
            "config-version": 1,
            "nodes": server_nodes,
        },
        "pairs": [{"client_node": "socks-out", "server_node": "socks-in"}],
    }


def test_socks5_pair_accepts_explicit_no_auth_tcp_mode() -> None:
    result = validate_config_pair(socks5_pair_request())

    assert result["valid"] is True
    assert any("no-auth mode" in check for check in result["pair_checks"][0]["checks"])
    assert any("no authenticated user identity" in item["message"] for item in result["warnings"])


def test_socks5_pair_accepts_authenticated_mode_with_client_credentials() -> None:
    request = socks5_pair_request(
        client_settings={
            "address": "example.net",
            "port": 443,
            "user": "proxy-user",
            "pass": "proxy-password",
        },
        server_settings={
            "auth-client-node-name": "auth-db",
            "connect": True,
            "udp": False,
        },
        auth_chain=True,
    )

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("AuthenticationClient reference" in check for check in result["pair_checks"][0]["checks"])
    assert any("cannot be verified" in item["message"] for item in result["warnings"])


def test_socks5_pair_rejects_authenticated_server_without_client_credentials() -> None:
    request = socks5_pair_request(
        server_settings={
            "auth-client-node-name": "auth-db",
            "connect": True,
            "udp": False,
        },
        auth_chain=True,
    )

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("requires Socks5Client username and password" in item["message"] for item in result["errors"])


def test_socks5_pair_rejects_missing_authentication_client_reference() -> None:
    request = socks5_pair_request(
        client_settings={
            "address": "example.net",
            "port": 443,
            "username": "proxy-user",
            "password": "proxy-password",
        },
        server_settings={
            "auth-client-node-name": "missing-auth-db",
            "connect": True,
            "udp": False,
        },
    )

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("existing AuthenticationClient" in item["message"] for item in result["errors"])


def test_socks5_pair_rejects_conflicting_authentication_modes() -> None:
    result = validate_config_pair(
        socks5_pair_request(
            server_settings={
                "auth-client-node-name": "auth-db",
                "no-auth": True,
                "connect": True,
                "udp": False,
            },
            auth_chain=True,
        )
    )

    assert result["valid"] is False
    assert any("not both" in item["message"] for item in result["errors"])


def test_socks5_pair_requires_exactly_one_explicit_authentication_mode() -> None:
    result = validate_config_pair(
        socks5_pair_request(
            server_settings={"connect": True, "udp": False}
        )
    )

    assert result["valid"] is False
    assert any("exactly one authentication mode" in item["message"] for item in result["errors"])


def test_socks5_pair_rejects_incomplete_client_credentials() -> None:
    result = validate_config_pair(
        socks5_pair_request(
            client_settings={
                "address": "example.net",
                "port": 443,
                "user": "proxy-user",
            }
        )
    )

    assert result["valid"] is False
    assert any("username and password together" in item["message"] for item in result["errors"])


def test_socks5_pair_rejects_mixed_client_credential_aliases() -> None:
    result = validate_config_pair(
        socks5_pair_request(
            client_settings={
                "address": "example.net",
                "port": 443,
                "user": "proxy-user",
                "password": "proxy-password",
            }
        )
    )

    assert result["valid"] is False
    assert any("matching aliases" in item["message"] for item in result["errors"])


def test_socks5_pair_rejects_credentials_over_255_utf8_bytes_without_echoing() -> None:
    private_value = "é" * 128
    result = validate_config_pair(
        socks5_pair_request(
            client_settings={
                "address": "example.net",
                "port": 443,
                "username": private_value,
                "password": "proxy-password",
            }
        )
    )

    assert result["valid"] is False
    assert any("255 UTF-8 bytes" in item["message"] for item in result["errors"])
    assert private_value not in str(result)


def test_socks5_pair_rejects_nul_in_credentials() -> None:
    result = validate_config_pair(
        socks5_pair_request(
            client_settings={
                "address": "example.net",
                "port": 443,
                "user": "proxy\x00user",
                "pass": "proxy-password",
            }
        )
    )

    assert result["valid"] is False
    assert any("NUL byte" in item["message"] for item in result["errors"])



def test_socks5_pair_rejects_non_string_protocol_without_crashing() -> None:
    result = validate_config_pair(
        socks5_pair_request(
            client_settings={
                "address": "example.net",
                "port": 443,
                "protocol": ["udp"],
            }
        )
    )

    assert result["valid"] is False
    assert any("protocol must be a string" in item["message"] for item in result["errors"])

def test_socks5_pair_accepts_udp_with_dual_protocol_listener_and_connector() -> None:
    request = socks5_pair_request(
        client_settings={
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "udp",
        },
        server_settings={
            "no-auth": True,
            "connect": True,
            "udp": True,
            "ipv4": "203.0.113.10",
        },
        client_listener="TcpUdpListener",
        server_transport="TcpUdpConnector",
        client_transport="TcpUdpConnector",
        server_listener="TcpUdpListener",
    )

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("dynamic UDP provider" in check for check in result["pair_checks"][0]["checks"])
    assert any("TcpUdpConnector" in check for check in result["pair_checks"][0]["checks"])


def test_socks5_pair_rejects_udp_server_with_tcp_only_listener() -> None:
    request = socks5_pair_request(
        client_settings={
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "udp",
        },
        server_settings={
            "no-auth": True,
            "connect": True,
            "udp": True,
            "ipv4": "203.0.113.10",
        },
        client_listener="TcpUdpListener",
        server_transport="TcpUdpConnector",
        client_transport="TcpUdpConnector",
        server_listener="TcpListener",
    )

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("dynamic UDP provider" in item["message"] for item in result["errors"])


def test_socks5_pair_rejects_udp_client_with_direct_tcp_connector() -> None:
    request = socks5_pair_request(
        client_settings={
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "udp",
        },
        server_settings={
            "no-auth": True,
            "connect": True,
            "udp": True,
            "ipv4": "203.0.113.10",
        },
        client_listener="TcpUdpListener",
        server_transport="TcpUdpConnector",
        client_transport="TcpConnector",
        server_listener="TcpUdpListener",
    )

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("single-protocol connector cannot carry both" in item["message"] for item in result["errors"])



def test_socks5_pair_rejects_udp_server_with_tcp_only_downstream_connector() -> None:
    result = validate_config_pair(
        socks5_pair_request(
            client_settings={
                "address": "dest_context->address",
                "port": "dest_context->port",
                "protocol": "udp",
            },
            server_settings={
                "no-auth": True,
                "connect": True,
                "udp": True,
                "ipv4": "203.0.113.10",
            },
            client_listener="TcpUdpListener",
            client_transport="TcpUdpConnector",
            server_transport="TcpConnector",
            server_listener="TcpUdpListener",
        )
    )

    assert result["valid"] is False
    assert any("cannot send UDP relay datagrams" in item["message"] for item in result["errors"])


def test_socks5_pair_rejects_udp_client_with_direct_udp_only_connector() -> None:
    result = validate_config_pair(
        socks5_pair_request(
            client_settings={
                "address": "dest_context->address",
                "port": "dest_context->port",
                "protocol": "udp",
            },
            server_settings={
                "no-auth": True,
                "connect": True,
                "udp": True,
                "ipv4": "203.0.113.10",
            },
            client_listener="TcpUdpListener",
            client_transport="UdpConnector",
            server_transport="TcpUdpConnector",
            server_listener="TcpUdpListener",
        )
    )

    assert result["valid"] is False
    assert any("single-protocol connector cannot carry both" in item["message"] for item in result["errors"])


def test_socks5_pair_accepts_udp_ipv4_alias() -> None:
    result = validate_config_pair(
        socks5_pair_request(
            client_settings={
                "address": "dest_context->address",
                "port": "dest_context->port",
                "protocol": "udp",
            },
            server_settings={
                "no-auth": True,
                "connect": True,
                "udp": True,
                "udp-ipv4": "203.0.113.10",
            },
            client_listener="TcpUdpListener",
            client_transport="TcpUdpConnector",
            server_transport="TcpUdpConnector",
            server_listener="TcpUdpListener",
        )
    )

    assert result["valid"] is True

def test_socks5_pair_rejects_udp_server_without_advertised_ipv4() -> None:
    request = socks5_pair_request(
        client_settings={
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "udp",
        },
        server_settings={
            "no-auth": True,
            "connect": True,
            "udp": True,
        },
        client_listener="TcpUdpListener",
        server_transport="TcpUdpConnector",
        client_transport="TcpUdpConnector",
        server_listener="TcpUdpListener",
    )

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("advertised IPv4 address" in item["message"] for item in result["errors"])


def test_socks5_dynamic_protocol_on_tcp_only_input_needs_only_connect() -> None:
    request = socks5_pair_request(
        client_settings={
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "dest_context->protocol",
        },
        server_settings={
            "no-auth": True,
            "connect": True,
            "udp": False,
        },
        client_transport="TcpConnector",
        client_listener="TcpListener",
    )

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("command selection" in check for check in result["pair_checks"][0]["checks"])



def test_socks5_pair_rejects_unspecified_udp_advertised_address() -> None:
    result = validate_config_pair(
        socks5_pair_request(
            client_settings={
                "address": "dest_context->address",
                "port": "dest_context->port",
                "protocol": "udp",
            },
            server_settings={
                "no-auth": True,
                "connect": True,
                "udp": True,
                "ipv4": "0.0.0.0",
            },
            client_listener="TcpUdpListener",
            client_transport="TcpUdpConnector",
            server_transport="TcpUdpConnector",
            server_listener="TcpUdpListener",
        )
    )

    assert result["valid"] is False
    assert any("unspecified wildcard bind" in item["message"] for item in result["errors"])

def test_socks5_dynamic_protocol_on_tcp_udp_input_requires_both_server_commands() -> None:
    request = socks5_pair_request(
        client_settings={
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "dest_context->protocol",
        },
        server_settings={
            "no-auth": True,
            "connect": True,
            "udp": False,
        },
        server_transport="TcpUdpConnector",
        client_transport="TcpUdpConnector",
        server_listener="TcpUdpListener",
        client_listener="TcpUdpListener",
    )

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("Socks5Server udp=true" in item["message"] for item in result["errors"])


def test_socks5_static_udp_rejects_tcp_only_client_input() -> None:
    request = socks5_pair_request(
        client_settings={
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "udp",
        },
        server_settings={
            "no-auth": True,
            "connect": True,
            "udp": True,
            "ipv4": "203.0.113.10",
        },
        server_transport="TcpUdpConnector",
        client_transport="TcpUdpConnector",
        server_listener="TcpUdpListener",
        client_listener="TcpListener",
    )

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("upstream UDP-capable source" in item["message"] for item in result["errors"])


def http_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    if client_settings is None:
        client_settings = {
            "host": "tunnel.example.net",
            "scheme": "http",
            "path": "/api/tunnel",
            "method": "POST",
        }
    if server_settings is None:
        server_settings = {
            "host": "tunnel.example.net",
            "path": "/api/tunnel",
            "method": "POST",
        }
    return {
        "client_config": {
            "name": "http-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "http-out",
                },
                {
                    "name": "http-out",
                    "type": "HttpClient",
                    "settings": client_settings,
                    "next": "transport",
                },
                {
                    "name": "transport",
                    "type": "TcpConnector",
                    "settings": {"address": "server.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "http-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "http-in",
                },
                {
                    "name": "http-in",
                    "type": "HttpServer",
                    "settings": server_settings,
                    "next": "service",
                },
                {
                    "name": "service",
                    "type": "TcpConnector",
                    "settings": {
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                    },
                },
            ],
        },
        "pairs": [{"client_node": "http-out", "server_node": "http-in"}],
    }


def test_http_pair_accepts_client_http2_and_server_both_default() -> None:
    result = validate_config_pair(http_pair_request())

    assert result["valid"] is True
    assert any("wire-version capability" in check for check in result["pair_checks"][0]["checks"])
    assert any("HTTP request path match" in check for check in result["pair_checks"][0]["checks"])


def test_http_pair_rejects_expected_host_mismatch() -> None:
    request = http_pair_request(
        server_settings={
            "host": "other.example.net",
            "path": "/api/tunnel",
            "method": "POST",
        }
    )

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("HttpClient host must match" in item["message"] for item in result["errors"])


def test_http_pair_accepts_unrestricted_server_host() -> None:
    request = http_pair_request(
        server_settings={"path": "/api/tunnel", "method": "POST"}
    )

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert not any(item["path"].endswith(".host") for item in result["errors"])


def test_http_pair_rejects_path_mismatch() -> None:
    result = validate_config_pair(
        http_pair_request(
            server_settings={
                "host": "tunnel.example.net",
                "path": "/other",
                "method": "POST",
            }
        )
    )

    assert result["valid"] is False
    assert any("request path must match" in item["message"] for item in result["errors"])


def test_http_pair_rejects_method_mismatch() -> None:
    result = validate_config_pair(
        http_pair_request(
            server_settings={
                "host": "tunnel.example.net",
                "path": "/api/tunnel",
                "method": "PUT",
            }
        )
    )

    assert result["valid"] is False
    assert any("request method must match" in item["message"] for item in result["errors"])


def test_http_pair_rejects_http1_client_against_http2_only_server() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "path": "/api/tunnel",
                "method": "POST",
                "http-version": 1,
            },
            server_settings={
                "host": "tunnel.example.net",
                "path": "/api/tunnel",
                "method": "POST",
                "http-version": 2,
            },
        )
    )

    assert result["valid"] is False
    assert any("no common HTTP wire protocol" in item["message"] for item in result["errors"])


def test_http_pair_rejects_both_client_against_http2_only_server() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "path": "/api/tunnel",
                "method": "POST",
                "http-version": "both",
            },
            server_settings={
                "host": "tunnel.example.net",
                "path": "/api/tunnel",
                "method": "POST",
                "http-version": 2,
            },
        )
    )

    assert result["valid"] is False
    assert any("starts with HTTP/1.1" in item["message"] for item in result["errors"])


def test_http_pair_accepts_both_client_against_http1_server_with_fallback_warning() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "path": "/api/tunnel",
                "method": "POST",
                "http-version": "both",
            },
            server_settings={
                "host": "tunnel.example.net",
                "path": "/api/tunnel",
                "method": "POST",
                "http-version": 1,
            },
        )
    )

    assert result["valid"] is True
    assert any("will not accept" in item["message"] for item in result["warnings"])


def test_http_pair_rejects_websocket_mode_disagreement() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "path": "/ws",
                "websocket": True,
                "http-version": 1,
            },
            server_settings={
                "host": "tunnel.example.net",
                "path": "/ws",
                "http-version": 1,
            },
        )
    )

    assert result["valid"] is False
    assert any("agree on whether WebSocket" in item["message"] for item in result["errors"])


def test_http_pair_accepts_websocket_handshake_expectations() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "ws.example.net",
                "scheme": "http",
                "path": "/ws",
                "websocket": True,
                "websocket-origin": "https://app.example.net",
                "websocket-subprotocol": "waterwall",
                "http-version": 2,
            },
            server_settings={
                "host": "WS.EXAMPLE.NET",
                "path": "/ws",
                "websocket": True,
                "websocket-origin": "https://app.example.net",
                "websocket-subprotocol": "waterwall",
                "http-version": "both",
            },
        )
    )

    assert result["valid"] is True
    assert any("WebSocket mode and handshake" in check for check in result["pair_checks"][0]["checks"])


def test_http_pair_rejects_websocket_path_mismatch() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "ws.example.net",
                "scheme": "http",
                "path": "/ws",
                "websocket": True,
                "http-version": 1,
            },
            server_settings={
                "host": "ws.example.net",
                "path": "/other",
                "websocket": True,
                "http-version": 1,
            },
        )
    )

    assert result["valid"] is False
    assert any("request path must match" in item["message"] for item in result["errors"])


def test_http_pair_rejects_websocket_origin_mismatch() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "ws.example.net",
                "scheme": "http",
                "path": "/ws",
                "websocket": True,
                "websocket-origin": "https://wrong.example.net",
                "http-version": 1,
            },
            server_settings={
                "host": "ws.example.net",
                "path": "/ws",
                "websocket": True,
                "websocket-origin": "https://app.example.net",
                "http-version": 1,
            },
        )
    )

    assert result["valid"] is False
    assert any("WebSocket Origin must match" in item["message"] for item in result["errors"])


def test_http_pair_rejects_websocket_subprotocol_mismatch() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "ws.example.net",
                "scheme": "http",
                "path": "/ws",
                "websocket": True,
                "websocket-subprotocol": "other",
                "http-version": 1,
            },
            server_settings={
                "host": "ws.example.net",
                "path": "/ws",
                "websocket": True,
                "websocket-subprotocol": "waterwall",
                "http-version": 1,
            },
        )
    )

    assert result["valid"] is False
    assert any("WebSocket subprotocol must match" in item["message"] for item in result["errors"])


def test_http_pair_warns_for_offered_unimplemented_websocket_extensions() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "ws.example.net",
                "scheme": "http",
                "path": "/ws",
                "websocket": True,
                "websocket-extensions": "permessage-deflate",
                "http-version": 1,
            },
            server_settings={
                "host": "ws.example.net",
                "path": "/ws",
                "websocket": True,
                "http-version": 1,
            },
        )
    )

    assert result["valid"] is True
    assert any("does not implement negotiated WebSocket extensions" in item["message"] for item in result["warnings"])


def test_http_pair_accepts_http1_split_with_matching_metadata_and_token() -> None:
    split = {
        "upload-method": "POST",
        "download-method": "GET",
        "upload-path": "/upload",
        "download-path": "/download",
        "id-placement": "query",
        "id-name": "sid",
        "direction-placement": "header",
        "direction-name": "X-Direction",
        "upload-value": "up",
        "download-value": "down",
        "token": "shared-test-token",
        "token-placement": "header",
        "token-name": "X-Tunnel-Token",
    }
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "split",
                "split": split,
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "split": {
                    **split,
                    "direction-placement": "http-header",
                    "direction-name": "x-direction",
                    "token-name": "x-tunnel-token",
                },
            },
        )
    )

    assert result["valid"] is True
    assert any("split request methods" in check for check in result["pair_checks"][0]["checks"])
    assert any("split shared token" in check for check in result["pair_checks"][0]["checks"])



def test_http_pair_accepts_client_nested_upload_download_form() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "split",
                "split": {
                    "upload": {"method": "POST", "path": "/up"},
                    "download": {"method": "GET", "path": "/down"},
                },
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "split": {
                    "upload-method": "POST",
                    "download-method": "GET",
                    "upload-path": "/up",
                    "download-path": "/down",
                },
            },
        )
    )

    assert result["valid"] is True


def test_http_pair_rejects_mixed_client_direct_and_nested_split_form() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "split",
                "split": {
                    "upload-method": "POST",
                    "upload": {"path": "/up"},
                },
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "split": {"upload-method": "POST", "upload-path": "/up"},
            },
        )
    )

    assert result["valid"] is False
    assert any("consistently" in item["message"] for item in result["errors"])


def test_http_pair_rejects_nested_server_split_fields() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "split",
                "split": {},
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "split": {"upload": {"method": "POST"}},
            },
        )
    )

    assert result["valid"] is False
    assert any("HttpServer split settings use the documented direct" in item["message"] for item in result["errors"])

def test_http_pair_rejects_split_pairing_id_mismatch() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "split",
                "split": {"id-name": "client-id"},
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "split": {"id-name": "server-id"},
            },
        )
    )

    assert result["valid"] is False
    assert any("split id-name values must match" in item["message"] for item in result["errors"])


def test_http_pair_rejects_split_upload_download_method_mismatch() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "split",
                "split": {"upload-method": "PUT", "download-method": "GET"},
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "split": {"upload-method": "POST", "download-method": "GET"},
            },
        )
    )

    assert result["valid"] is False
    assert any("split upload-method values must match" in item["message"] for item in result["errors"])


def test_http_pair_rejects_split_token_mismatch_without_echoing_tokens() -> None:
    private_token = "do-not-echo-shared-http-token"
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "split",
                "split": {"token": private_token},
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "split": {"token": "different-token"},
            },
        )
    )

    assert result["valid"] is False
    assert any("split tokens must match" in item["message"] for item in result["errors"])
    assert private_token not in str(result)


def test_http_pair_rejects_split_token_configured_on_only_one_side() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "split",
                "split": {"token": "client-only-token"},
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "split": {},
            },
        )
    )

    assert result["valid"] is False
    assert any("must be configured on both" in item["message"] for item in result["errors"])


def test_http_pair_rejects_split_without_explicit_http1_on_both_nodes() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http1-mode": "split",
                "split": {},
            },
            server_settings={
                "host": "tunnel.example.net",
                "http1-mode": "split",
                "split": {},
            },
        )
    )

    assert result["valid"] is False
    assert sum("requires http-version=1 explicitly" in item["message"] for item in result["errors"]) == 2


def test_http_pair_rejects_split_with_websocket() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "split",
                "websocket": True,
                "split": {},
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "websocket": True,
                "split": {},
            },
        )
    )

    assert result["valid"] is False
    assert any("cannot be combined with WebSocket" in item["message"] for item in result["errors"])


def test_http_pair_rejects_single_split_mode_disagreement() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "single",
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "split": {},
            },
        )
    )

    assert result["valid"] is False
    assert any("same HTTP/1.1 single/split mode" in item["message"] for item in result["errors"])


def test_http_pair_accepts_legacy_http1_split_alias() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-split": True,
                "split": {},
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
                "http1-mode": "split",
                "split": {},
            },
        )
    )

    assert result["valid"] is True


def test_http_pair_rejects_conflicting_http1_split_aliases() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "http-version": 1,
                "http1-mode": "single",
                "http1-split": True,
            },
            server_settings={
                "host": "tunnel.example.net",
                "http-version": 1,
            },
        )
    )

    assert result["valid"] is False
    assert any("conflicting modes" in item["message"] for item in result["errors"])


def test_http_pair_rejects_custom_upgrade_token_mismatch() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "http",
                "path": "/api/tunnel",
                "method": "POST",
                "http-version": "both",
                "upgrade": True,
                "upgrade-protocol": "custom-a",
            },
            server_settings={
                "host": "tunnel.example.net",
                "path": "/api/tunnel",
                "method": "POST",
                "http-version": "both",
                "upgrade": True,
                "upgrade-protocol": "custom-b",
            },
        )
    )

    assert result["valid"] is False
    assert any("same HTTP/1.1 upgrade token" in item["message"] for item in result["errors"])


def test_http_pair_warns_when_https_metadata_has_no_tls_nodes() -> None:
    result = validate_config_pair(
        http_pair_request(
            client_settings={
                "host": "tunnel.example.net",
                "scheme": "https",
                "path": "/api/tunnel",
                "method": "POST",
            },
            server_settings={
                "host": "tunnel.example.net",
                "path": "/api/tunnel",
                "method": "POST",
            },
        )
    )

    assert result["valid"] is True
    assert any("scheme=https is HTTP metadata only" in item["message"] for item in result["warnings"])






def udp_over_tcp_pair_request() -> dict:
    return {
        "client_config": {
            "name": "udp-over-tcp-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "udp-entry",
                    "type": "UdpListener",
                    "settings": {"address": "127.0.0.1", "port": 5353},
                    "next": "frame-out",
                },
                {
                    "name": "frame-out",
                    "type": "UdpOverTcpClient",
                    "next": "tcp-carrier",
                },
                {
                    "name": "tcp-carrier",
                    "type": "TcpConnector",
                    "settings": {"address": "server.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "udp-over-tcp-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "tcp-entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "frame-in",
                },
                {
                    "name": "frame-in",
                    "type": "UdpOverTcpServer",
                    "next": "udp-service",
                },
                {
                    "name": "udp-service",
                    "type": "UdpConnector",
                    "settings": {"address": "192.0.2.10", "port": 5353},
                },
            ],
        },
        "pairs": [{"client_node": "frame-out", "server_node": "frame-in"}],
    }


def test_udp_over_tcp_pair_accepts_fixed_length_prefix_framing() -> None:
    result = validate_config_pair(udp_over_tcp_pair_request())

    assert result["valid"] is True
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert result["pair_checks"][0]["client_type"] == "UdpOverTcpClient"
    assert result["pair_checks"][0]["server_type"] == "UdpOverTcpServer"
    assert any(
        "fixed 2-byte big-endian UDP datagram length framing" in check
        for check in result["pair_checks"][0]["checks"]
    )


def test_udp_over_tcp_pair_accepts_well_known_server_udp_destination_port() -> None:
    request = udp_over_tcp_pair_request()
    request["server_config"]["nodes"][2]["settings"]["port"] = 53

    result = validate_config_pair(request)

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["server_graph"]["valid"] is True



def kcp_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    if client_settings is None:
        client_settings = {}
    if server_settings is None:
        server_settings = {}
    return {
        "client_config": {
            "name": "kcp-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "kcp-out",
                },
                {
                    "name": "kcp-out",
                    "type": "KcpClient",
                    "settings": client_settings,
                    "next": "carrier",
                },
                {
                    "name": "carrier",
                    "type": "UdpConnector",
                    "settings": {"address": "server.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "kcp-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "UdpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "kcp-in",
                },
                {
                    "name": "kcp-in",
                    "type": "KcpServer",
                    "settings": server_settings,
                    "next": "application",
                },
                {
                    "name": "application",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 53},
                },
            ],
        },
        "pairs": [{"client_node": "kcp-out", "server_node": "kcp-in"}],
    }


def test_guided_kcp_over_udp_template_validates_both_graphs_and_matching_fec() -> None:
    result = validate_config_pair(
        kcp_pair_request(
            client_settings={
                "fec": True,
                "fec-data-shards": 10,
                "fec-parity-shards": 3,
            },
            server_settings={
                "fec": True,
                "fec-data-shards": 10,
                "fec-parity-shards": 3,
            },
        )
    )

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert any(
        "shared KCP FEC data/parity shard counts match" in check
        for check in result["pair_checks"][0]["checks"]
    )
    assert any(
        "smaller close-drain interval (30000 ms)" in check
        for check in result["pair_checks"][0]["checks"]
    )


def test_kcp_pair_accepts_defaults_with_fec_disabled() -> None:
    result = validate_config_pair(kcp_pair_request())

    assert result["valid"] is True
    assert any("KCP FEC is disabled on both peers" in check for check in result["pair_checks"][0]["checks"])
    assert any("smaller close-drain interval (30000 ms)" in check for check in result["pair_checks"][0]["checks"])


def test_kcp_pair_accepts_matching_enabled_fec_and_default_shards() -> None:
    result = validate_config_pair(
        kcp_pair_request(
            client_settings={"fec": True},
            server_settings={"fec": True},
        )
    )

    assert result["valid"] is True
    assert any("shared KCP FEC data/parity shard counts match" in check for check in result["pair_checks"][0]["checks"])


def test_kcp_pair_rejects_fec_enabled_on_only_one_peer() -> None:
    result = validate_config_pair(
        kcp_pair_request(
            client_settings={"fec": True},
            server_settings={"fec": False},
        )
    )

    assert result["valid"] is False
    assert any("same FEC enabled/disabled mode" in item["message"] for item in result["errors"])


def test_kcp_pair_rejects_mismatched_fec_shard_counts() -> None:
    result = validate_config_pair(
        kcp_pair_request(
            client_settings={"fec": True, "fec-data-shards": 10, "fec-parity-shards": 3},
            server_settings={"fec": True, "fec-data-shards": 12, "fec-parity-shards": 3},
        )
    )

    assert result["valid"] is False
    assert any("identical FEC data/parity shard counts" in item["message"] for item in result["errors"])


def test_kcp_pair_negotiates_the_smaller_close_interval_without_error() -> None:
    result = validate_config_pair(
        kcp_pair_request(
            client_settings={"close-drain-timeout-ms": 20000},
            server_settings={"close-drain-timeout-ms": 10000},
        )
    )

    assert result["valid"] is True
    assert any("smaller close-drain interval (10000 ms)" in check for check in result["pair_checks"][0]["checks"])


def test_kcp_pair_does_not_compare_local_mtu_or_kcp_tuning() -> None:
    result = validate_config_pair(
        kcp_pair_request(
            client_settings={
                "send-mtu": 1300,
                "kcp-nodelay": True,
                "kcp-interval-ms": 10,
                "kcp-resend": 2,
                "kcp-send-window": 4096,
                "kcp-recv-window": 4096,
                "ping-interval-ms": 8000,
            },
            server_settings={
                "send-mtu": 1450,
                "kcp-nodelay": False,
                "kcp-interval-ms": 25,
                "kcp-resend": 4,
                "kcp-send-window": 8192,
                "kcp-recv-window": 8192,
                "ping-interval-ms": 15000,
            },
        )
    )

    assert result["valid"] is True
    assert not any("send-mtu" in item["message"] or "kcp-" in item["message"] for item in result["errors"])



def quic_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    if client_settings is None:
        client_settings = {"sni": "quic.example.net"}
    if server_settings is None:
        server_settings = {
            "cert-file": "/etc/waterwall/quic/server.crt",
            "key-file": "/etc/waterwall/quic/server.key",
        }
    return {
        "client_config": {
            "name": "quic-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "quic-out",
                },
                {
                    "name": "quic-out",
                    "type": "QuicClient",
                    "settings": client_settings,
                    "next": "carrier",
                },
                {
                    "name": "carrier",
                    "type": "UdpConnector",
                    "settings": {"address": "server.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "quic-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "UdpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "quic-in",
                },
                {
                    "name": "quic-in",
                    "type": "QuicServer",
                    "settings": server_settings,
                    "next": "application",
                },
                {
                    "name": "application",
                    "type": "TcpConnector",
                    "settings": {"address": "dest_context->address", "port": "dest_context->port"},
                },
            ],
        },
        "pairs": [{"client_node": "quic-out", "server_node": "quic-in"}],
    }


def test_quic_pair_accepts_matching_default_alpn() -> None:
    result = validate_config_pair(quic_pair_request())

    assert result["valid"] is True
    assert any("shared QUIC ALPN protocol matches (h3)" in check for check in result["pair_checks"][0]["checks"])


def test_quic_pair_accepts_default_and_explicit_matching_alpn() -> None:
    result = validate_config_pair(
        quic_pair_request(
            client_settings={"sni": "quic.example.net", "protocol": "h3"},
        )
    )

    assert result["valid"] is True
    assert any("shared QUIC ALPN protocol matches (h3)" in check for check in result["pair_checks"][0]["checks"])


def test_quic_pair_rejects_mismatched_alpn_identifiers() -> None:
    result = validate_config_pair(
        quic_pair_request(
            client_settings={"sni": "quic.example.net", "protocol": "h3"},
            server_settings={
                "cert-file": "/etc/waterwall/quic/server.crt",
                "key-file": "/etc/waterwall/quic/server.key",
                "protocol": "h2",
            },
        )
    )

    assert result["valid"] is False
    assert any("exact same ALPN protocol identifier" in item["message"] for item in result["errors"])


def test_quic_pair_compares_alpn_identifiers_case_sensitively() -> None:
    result = validate_config_pair(
        quic_pair_request(
            client_settings={"sni": "quic.example.net", "protocol": "H3"},
            server_settings={
                "cert-file": "/etc/waterwall/quic/server.crt",
                "key-file": "/etc/waterwall/quic/server.key",
                "protocol": "h3",
            },
        )
    )

    assert result["valid"] is False
    assert any("exact same ALPN protocol identifier" in item["message"] for item in result["errors"])


def test_quic_pair_does_not_compare_local_tls_or_resource_settings() -> None:
    result = validate_config_pair(
        quic_pair_request(
            client_settings={
                "sni": "quic.example.net",
                "verify": False,
                "ca-file": "/client/private/roots.pem",
                "handshake-timeout-ms": 20000,
                "idle-timeout-ms": 90000,
                "close-drain-timeout-ms": 15000,
                "max-packet-size": 1200,
                "max-buffered-bytes": 131072,
                "max-buffered-buffers": 1000,
                "receive-window-bytes": 65536,
            },
            server_settings={
                "cert-file": "/server/certs/fullchain.pem",
                "key-file": "/server/private/server.key",
                "handshake-timeout-ms": 30000,
                "idle-timeout-ms": 120000,
                "close-drain-timeout-ms": 25000,
                "max-packet-size": 1452,
                "max-buffered-bytes": 262144,
                "max-buffered-buffers": 2048,
                "receive-window-bytes": 131072,
            },
        )
    )

    assert result["valid"] is True
    assert any("shared QUIC ALPN protocol matches (h3)" in check for check in result["pair_checks"][0]["checks"])



def reality_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    if client_settings is None:
        client_settings = {
            "sni": "www.example.net",
            "password": "shared-reality-secret",
        }
    if server_settings is None:
        server_settings = {
            "destination": "visitor",
            "password": "shared-reality-secret",
        }
    return {
        "client_config": {
            "name": "reality-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "reality-out",
                },
                {
                    "name": "reality-out",
                    "type": "RealityClient",
                    "settings": client_settings,
                    "next": "transport",
                },
                {
                    "name": "transport",
                    "type": "TcpConnector",
                    "settings": {"address": "server.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "reality-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "reality-in",
                },
                {
                    "name": "reality-in",
                    "type": "RealityServer",
                    "settings": server_settings,
                    "next": "protected",
                },
                {
                    "name": "protected",
                    "type": "TcpConnector",
                    "settings": {"address": "dest_context->address", "port": "dest_context->port"},
                },
                {
                    "name": "visitor",
                    "type": "TcpConnector",
                    "settings": {"address": "www.example.net", "port": 443},
                },
            ],
        },
        "pairs": [{"client_node": "reality-out", "server_node": "reality-in"}],
    }


def test_reality_pair_accepts_matching_shared_settings_and_defaults() -> None:
    result = validate_config_pair(reality_pair_request())

    assert result["valid"] is True
    assert any("shared Reality password matches" in check for check in result["pair_checks"][0]["checks"])
    assert any("shared Reality algorithm matches" in check for check in result["pair_checks"][0]["checks"])
    assert any("shared Reality salt matches" in check for check in result["pair_checks"][0]["checks"])
    assert any("shared Reality KDF iteration count matches" in check for check in result["pair_checks"][0]["checks"])
    assert any("visitor destination reference exists" in check for check in result["pair_checks"][0]["checks"])


def test_reality_pair_accepts_equivalent_algorithm_aliases_and_case() -> None:
    result = validate_config_pair(
        reality_pair_request(
            client_settings={
                "sni": "www.example.net",
                "password": "shared-reality-secret",
                "algorithm": "AES-GCM",
                "method": "ignored-client-alias",
            },
            server_settings={
                "destination": "visitor",
                "password": "shared-reality-secret",
                "method": "aes256gcm",
            },
        )
    )

    assert result["valid"] is True
    assert any("shared Reality algorithm matches" in check for check in result["pair_checks"][0]["checks"])


def test_reality_pair_uses_algorithm_over_method_alias() -> None:
    result = validate_config_pair(
        reality_pair_request(
            client_settings={
                "sni": "www.example.net",
                "password": "shared-reality-secret",
                "algorithm": "aes-gcm",
                "method": "chacha20-poly1305",
            },
            server_settings={
                "destination": "visitor",
                "password": "shared-reality-secret",
                "algorithm": "aes-256-gcm",
            },
        )
    )

    assert result["valid"] is True
    assert any("shared Reality algorithm matches" in check for check in result["pair_checks"][0]["checks"])


def test_reality_pair_rejects_password_mismatch_without_echoing_credentials() -> None:
    client_secret = "private-client-reality-secret"
    server_secret = "private-server-reality-secret"
    result = validate_config_pair(
        reality_pair_request(
            client_settings={"sni": "www.example.net", "password": client_secret},
            server_settings={"destination": "visitor", "password": server_secret},
        )
    )

    assert result["valid"] is False
    assert any("same shared password" in item["message"] for item in result["errors"])
    assert client_secret not in str(result)
    assert server_secret not in str(result)


def test_reality_pair_rejects_algorithm_mismatch() -> None:
    result = validate_config_pair(
        reality_pair_request(
            client_settings={
                "sni": "www.example.net",
                "password": "shared-reality-secret",
                "algorithm": "chacha20-poly1305",
            },
            server_settings={
                "destination": "visitor",
                "password": "shared-reality-secret",
                "algorithm": "aes-gcm",
            },
        )
    )

    assert result["valid"] is False
    assert any("effective algorithms do not match" in item["message"] for item in result["errors"])


def test_reality_pair_compares_effective_salt_default_with_explicit_default() -> None:
    result = validate_config_pair(
        reality_pair_request(
            server_settings={
                "destination": "visitor",
                "password": "shared-reality-secret",
                "salt": "waterwall-reality",
            }
        )
    )

    assert result["valid"] is True
    assert any("shared Reality salt matches" in check for check in result["pair_checks"][0]["checks"])


def test_reality_pair_rejects_salt_mismatch_without_echoing_salt() -> None:
    private_salt = "client-private-salt"
    result = validate_config_pair(
        reality_pair_request(
            client_settings={
                "sni": "www.example.net",
                "password": "shared-reality-secret",
                "salt": private_salt,
            },
            server_settings={
                "destination": "visitor",
                "password": "shared-reality-secret",
                "salt": "different-private-salt",
            },
        )
    )

    assert result["valid"] is False
    assert any("effective salts do not match" in item["message"] for item in result["errors"])
    assert private_salt not in str(result)
    assert "different-private-salt" not in str(result)


def test_reality_pair_rejects_kdf_iteration_mismatch() -> None:
    result = validate_config_pair(
        reality_pair_request(
            client_settings={
                "sni": "www.example.net",
                "password": "shared-reality-secret",
                "kdf-iterations": 12000,
            },
            server_settings={
                "destination": "visitor",
                "password": "shared-reality-secret",
                "kdf-iterations": 16000,
            },
        )
    )

    assert result["valid"] is False
    assert any("kdf-iterations must match" in item["message"] for item in result["errors"])


def test_reality_pair_does_not_compare_server_local_settings() -> None:
    result = validate_config_pair(
        reality_pair_request(
            client_settings={
                "sni": "www.example.net",
                "password": "shared-reality-secret",
                "algorithm": "aes-gcm",
                "salt": "same-salt",
                "kdf-iterations": 3333,
            },
            server_settings={
                "destination": "visitor",
                "password": "shared-reality-secret",
                "algorithm": "aes-256-gcm",
                "salt": "same-salt",
                "kdf-iterations": 3333,
                "sniffing-attempts": 12,
                "tls12-gcm-server-nonce-policy": "random",
            },
        )
    )

    assert result["valid"] is True
    assert not any("sniffing" in item["message"] or "nonce-policy" in item["message"] for item in result["errors"])


def test_reality_pair_rejects_missing_server_visitor_destination_reference() -> None:
    result = validate_config_pair(
        reality_pair_request(
            server_settings={
                "destination": "missing-visitor-node",
                "password": "shared-reality-secret",
            }
        )
    )

    assert result["valid"] is False
    assert any("visitor-target node" in item["message"] for item in result["errors"])



def tls_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    if client_settings is None:
        client_settings = {
            "sni": "tls.example.net",
        }
    if server_settings is None:
        server_settings = {
            "cert-file": "/etc/waterwall/tls/fullchain.pem",
            "key-file": "/etc/waterwall/tls/private.key",
            "sni": "tls.example.net",
        }
    return {
        "client_config": {
            "name": "tls-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "tls-out",
                },
                {
                    "name": "tls-out",
                    "type": "TlsClient",
                    "settings": client_settings,
                    "next": "transport",
                },
                {
                    "name": "transport",
                    "type": "TcpConnector",
                    "settings": {"address": "server.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "tls-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "tls-in",
                },
                {
                    "name": "tls-in",
                    "type": "TlsServer",
                    "settings": server_settings,
                    "next": "service",
                },
                {
                    "name": "service",
                    "type": "TcpConnector",
                    "settings": {
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                    },
                },
            ],
        },
        "pairs": [{"client_node": "tls-out", "server_node": "tls-in"}],
    }


def test_tls_pair_accepts_matching_sni_and_default_alpn_intersection() -> None:
    result = validate_config_pair(tls_pair_request())

    assert result["valid"] is True
    assert any("SNI matches" in check for check in result["pair_checks"][0]["checks"])
    assert any("http/1.1" in check for check in result["pair_checks"][0]["checks"])
    assert any("embedded" in item["message"] for item in result["warnings"])
    assert any("certificate/key file existence" in item["message"] for item in result["warnings"])


def test_tls_pair_compares_sni_case_insensitively() -> None:
    result = validate_config_pair(
        tls_pair_request(
            client_settings={"sni": "TLS.Example.NET"},
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
                "sni": "tls.example.net",
            },
        )
    )

    assert result["valid"] is True
    assert any("SNI matches" in check for check in result["pair_checks"][0]["checks"])


def test_tls_pair_accepts_unrestricted_server_sni() -> None:
    result = validate_config_pair(
        tls_pair_request(
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
            }
        )
    )

    assert result["valid"] is True
    assert any("accepts any Client SNI" in check for check in result["pair_checks"][0]["checks"])


def test_tls_pair_rejects_server_sni_mismatch() -> None:
    result = validate_config_pair(
        tls_pair_request(
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
                "sni": "other.example.net",
            }
        )
    )

    assert result["valid"] is False
    assert any("does not match the TlsServer SNI filter" in item["message"] for item in result["errors"])


def test_tls_pair_no_alpn_overlap_warns_but_does_not_fail_tls_handshake() -> None:
    result = validate_config_pair(
        tls_pair_request(
            client_settings={"sni": "tls.example.net", "alpns": ["h2"]},
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
                "sni": "tls.example.net",
                "select-alpns": ["http/1.1"],
            },
        )
    )

    assert result["valid"] is True
    assert any("no common ALPN" in item["message"] for item in result["warnings"])


def test_tls_pair_accepts_disabled_server_alpn_selection() -> None:
    result = validate_config_pair(
        tls_pair_request(
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
                "sni": "tls.example.net",
                "select-alpns": [],
            }
        )
    )

    assert result["valid"] is True
    assert any("ALPN selection is disabled" in item["message"] for item in result["warnings"])


def test_tls_pair_accepts_deprecated_server_alpns_string_values() -> None:
    result = validate_config_pair(
        tls_pair_request(
            client_settings={"sni": "tls.example.net", "alpns": ["http/1.1"]},
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
                "sni": "tls.example.net",
                "alpns": ["http/1.1"],
            },
        )
    )

    assert result["valid"] is True
    assert any("http/1.1" in check for check in result["pair_checks"][0]["checks"])


def test_tls_pair_accepts_deprecated_server_alpns_object_values() -> None:
    result = validate_config_pair(
        tls_pair_request(
            client_settings={"sni": "tls.example.net", "alpns": ["h2"]},
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
                "sni": "tls.example.net",
                "alpns": [{"value": "h2"}],
            },
        )
    )

    assert result["valid"] is True
    assert any("h2" in check for check in result["pair_checks"][0]["checks"])


def test_tls_pair_rejects_both_nonempty_server_alpn_fields() -> None:
    result = validate_config_pair(
        tls_pair_request(
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
                "sni": "tls.example.net",
                "select-alpns": ["http/1.1"],
                "alpns": ["http/1.1"],
            }
        )
    )

    assert result["valid"] is False
    assert any("must not configure non-empty select-alpns" in item["message"] for item in result["errors"])


def test_tls_pair_warns_when_client_certificate_verification_is_disabled() -> None:
    result = validate_config_pair(
        tls_pair_request(client_settings={"sni": "tls.example.net", "verify": False})
    )

    assert result["valid"] is True
    assert any("verify=false skips server certificate verification" in item["message"] for item in result["warnings"])


def test_tls_pair_rejects_non_boolean_client_verify_value() -> None:
    result = validate_config_pair(
        tls_pair_request(client_settings={"sni": "tls.example.net", "verify": "false"})
    )

    assert result["valid"] is False
    assert any("verify must be a JSON boolean" in item["message"] for item in result["errors"])


def test_tls_pair_normalizes_server_tls_version_aliases() -> None:
    result = validate_config_pair(
        tls_pair_request(
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
                "sni": "tls.example.net",
                "min-version": "TLS1.2",
                "max-version": "1.3",
            }
        )
    )

    assert result["valid"] is True
    assert any("version range is ordered" in check for check in result["pair_checks"][0]["checks"])


def test_tls_pair_rejects_server_min_version_greater_than_max_version() -> None:
    result = validate_config_pair(
        tls_pair_request(
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
                "sni": "tls.example.net",
                "min-version": "TLSv1.3",
                "max-version": "TLSv1.2",
            }
        )
    )

    assert result["valid"] is False
    assert any("must not be greater than max-version" in item["message"] for item in result["errors"])


def test_tls_pair_does_not_claim_to_check_server_certificate_files() -> None:
    result = validate_config_pair(
        tls_pair_request(
            server_settings={
                "cert-file": "/path/that/does/not/exist/fullchain.pem",
                "key-file": "/path/that/does/not/exist/private.key",
                "sni": "tls.example.net",
            }
        )
    )

    assert result["valid"] is True
    assert any("cannot be checked from the config document" in item["message"] for item in result["warnings"])


def test_tls_pair_rejects_duplicate_client_alpn_entries() -> None:
    result = validate_config_pair(
        tls_pair_request(
            client_settings={
                "sni": "tls.example.net",
                "alpns": ["h2", "h2"],
            }
        )
    )

    assert result["valid"] is False
    assert any("must be unique" in item["message"] for item in result["errors"])


def test_tls_pair_rejects_server_sni_over_255_bytes() -> None:
    result = validate_config_pair(
        tls_pair_request(
            server_settings={
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/private.key",
                "sni": "a" * 256,
            }
        )
    )

    assert result["valid"] is False
    assert any("must not exceed 255 UTF-8 bytes" in item["message"] for item in result["errors"])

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




def test_encryption_salt_mismatch_is_rejected_without_echoing_salt() -> None:
    request = pair_request()
    private_salt = "client-private-salt"
    request["client_config"]["nodes"][3]["settings"]["salt"] = private_salt

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(item["path"].endswith(".salt") for item in result["errors"])
    assert private_salt not in str(result)


def test_encryption_algorithm_mismatch_is_rejected() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["algorithm"] = "aes-gcm"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(item["path"].endswith(".algorithm") for item in result["errors"])


def test_encryption_frame_size_mismatch_is_a_warning() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["max-frame-size"] = 8192

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("receiver rejects encrypted records" in item["message"] for item in result["warnings"])

def test_encryption_rejects_normal_line_password_over_32_bytes_without_echoing() -> None:
    request = pair_request()
    private_password = "this-normal-line-password-is-longer-than-thirty-two-bytes"
    request["client_config"]["nodes"][3]["settings"]["password"] = private_password

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("must not exceed 32 UTF-8 bytes" in item["message"] for item in result["errors"])
    assert private_password not in str(result)


def test_encryption_packet_mode_accepts_long_password_with_xchacha() -> None:
    request = packet_mode_pair_request()
    long_password = "packet-mode-shared-secret-longer-than-thirty-two-bytes"
    for document, index in (
        ("client_config", 1),
        ("server_config", 1),
    ):
        settings = request[document]["nodes"][index]["settings"]
        settings.update(
            {
                "password": long_password,
                "packet-mode": True,
                "algorithm": "xchacha20-poly1305",
            }
        )
        settings.pop("max-frame-size", None)

    result = validate_config_pair(request)

    assert result["valid"] is True, result
    assert any("packet-mode AEAD settings validated" in check for check in result["pair_checks"][0]["checks"])
    assert long_password not in str(result)


def test_encryption_packet_mode_rejects_normal_chacha_algorithm() -> None:
    request = pair_request()
    for document, index in (
        ("client_config", 3),
        ("server_config", 1),
    ):
        settings = request[document]["nodes"][index]["settings"]
        settings["packet-mode"] = True
        settings["algorithm"] = "chacha20-poly1305"
        settings.pop("max-frame-size", None)

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert sum("packet mode accepts only" in item["message"] for item in result["errors"]) == 2


def test_encryption_normal_mode_rejects_xchacha_algorithm() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["algorithm"] = "xchacha20-poly1305"
    request["server_config"]["nodes"][1]["settings"]["algorithm"] = "xchacha20-poly1305"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert sum("XChaCha20-Poly1305 is packet-mode only" in item["message"] for item in result["errors"]) == 2


def test_encryption_accepts_password_longer_than_32_bytes_when_kdf_is_one() -> None:
    request = pair_request()
    password = "normal-line-secret-over-thirty-two-bytes"
    for document, index in (
        ("client_config", 3),
        ("server_config", 1),
    ):
        settings = request[document]["nodes"][index]["settings"]
        settings["password"] = password
        settings["kdf-iterations"] = 1

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert password not in str(result)


def test_encryption_rejects_salt_over_32_utf8_bytes() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["salt"] = "é" * 17

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("salt must not exceed 32 UTF-8 bytes" in item["message"] for item in result["errors"])


def test_encryption_rejects_non_string_salt() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["salt"] = ["not", "a", "string"]

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("salt must be a string" in item["message"] for item in result["errors"])


def test_encryption_rejects_kdf_iterations_outside_documented_range() -> None:
    for invalid_value in (0, 1_000_001, True, 1.5):
        request = pair_request()
        request["client_config"]["nodes"][3]["settings"]["kdf-iterations"] = invalid_value

        result = validate_config_pair(request)

        assert result["valid"] is False
        assert any("from 1 through 1000000" in item["message"] for item in result["errors"])


def test_encryption_rejects_max_frame_size_outside_documented_range() -> None:
    for invalid_value in (0, 16357, True, 100.5):
        request = pair_request()
        request["client_config"]["nodes"][3]["settings"]["max-frame-size"] = invalid_value

        result = validate_config_pair(request)

        assert result["valid"] is False
        assert any("from 1 through 16356" in item["message"] for item in result["errors"])


def test_encryption_packet_mode_rejects_max_frame_size_presence() -> None:
    request = pair_request()
    for document, index in (
        ("client_config", 3),
        ("server_config", 1),
    ):
        settings = request[document]["nodes"][index]["settings"]
        settings["packet-mode"] = True
        settings["algorithm"] = "xchacha20-poly1305"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert sum("rejected in packet mode" in item["message"] for item in result["errors"]) == 2


def test_encryption_rejects_non_boolean_packet_mode() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["packet-mode"] = "true"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("packet-mode must be a JSON boolean" in item["message"] for item in result["errors"])


def test_encryption_method_alias_is_accepted_when_algorithm_is_absent() -> None:
    request = pair_request()
    for document, index in (
        ("client_config", 3),
        ("server_config", 1),
    ):
        settings = request[document]["nodes"][index]["settings"]
        settings.pop("algorithm", None)
        settings["method"] = "chacha20"

    result = validate_config_pair(request)

    assert result["valid"] is True


def test_encryption_rejects_algorithm_and_method_configured_together() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["method"] = "aes-gcm"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("must not configure both algorithm and its method" in item["message"] for item in result["errors"])



def test_encryption_numeric_algorithm_vs_textual_name_is_unverifiable_warning() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["algorithm"] = 1

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("cannot map that enum" in item["message"] for item in result["warnings"])


def test_encryption_different_numeric_algorithm_enums_are_unverifiable_warning() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["algorithm"] = 1
    request["server_config"]["nodes"][1]["settings"]["algorithm"] = 2

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("numeric WaterWall algorithm enum" in item["message"] for item in result["warnings"])


def test_encryption_packet_mode_uses_xchacha_default_when_algorithm_is_omitted() -> None:
    request = packet_mode_pair_request()
    for document, index in (
        ("client_config", 1),
        ("server_config", 1),
    ):
        settings = request[document]["nodes"][index]["settings"]
        settings["packet-mode"] = True
        settings.pop("algorithm", None)
        settings.pop("max-frame-size", None)

    result = validate_config_pair(request)

    assert result["valid"] is True, result
    assert any("XChaCha20-Poly1305 compatibility" in check for check in result["pair_checks"][0]["checks"])

def test_encryption_rejects_unknown_algorithm_string() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["algorithm"] = "made-up-cipher"
    request["server_config"]["nodes"][1]["settings"]["algorithm"] = "made-up-cipher"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert sum("accepts ChaCha20-Poly1305 or AES-256-GCM" in item["message"] for item in result["errors"]) == 2


def test_encryption_warns_for_matching_numeric_algorithm_enums() -> None:
    request = pair_request()
    request["client_config"]["nodes"][3]["settings"]["algorithm"] = 1
    request["server_config"]["nodes"][1]["settings"]["algorithm"] = 1

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("numeric algorithm enum" in item["message"] for item in result["warnings"])

def test_mux_settings_are_not_required_to_be_identical() -> None:
    request = pair_request()
    request["client_config"]["nodes"][2]["settings"]["connection-capacity"] = 256
    request["server_config"]["nodes"][2]["settings"]["max-children"] = 250

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("not required to be identical" in item["message"] for item in result["warnings"])



def test_mux_pair_warns_when_server_keepalive_responder_is_disabled() -> None:
    request = pair_request()
    request["client_config"]["nodes"][2]["settings"]["keepalive"] = True
    request["server_config"]["nodes"][2]["settings"]["keepalive"] = False

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("consumes them without Pong" in item["message"] for item in result["warnings"])


def test_mux_pair_accepts_keepalive_disabled_on_client() -> None:
    request = pair_request()
    request["client_config"]["nodes"][2]["settings"]["keepalive"] = False
    request["server_config"]["nodes"][2]["settings"]["keepalive"] = True

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("keepalive probes are disabled" in check for check in result["pair_checks"][1]["checks"])
    assert not any("without Pong" in item["message"] for item in result["warnings"])


def test_mux_pair_warns_when_client_per_parent_children_exceed_server_cap() -> None:
    request = pair_request()
    request["client_config"]["nodes"][2]["settings"]["max-children"] = 12000
    request["server_config"]["nodes"][2]["settings"]["max-children"] = 10000

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("additional Open frames can be rejected" in item["message"] for item in result["warnings"])


def test_mux_pair_accepts_client_child_cap_below_server_cap() -> None:
    request = pair_request()
    request["client_config"]["nodes"][2]["settings"]["max-children"] = 5000
    request["server_config"]["nodes"][2]["settings"]["max-children"] = 10000

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("does not exceed MuxServer cap" in check for check in result["pair_checks"][1]["checks"])


def test_mux_pair_does_not_compare_rotation_capacity_with_live_child_cap() -> None:
    request = pair_request()
    request["client_config"]["nodes"][2]["settings"]["mode"] = "counter"
    request["client_config"]["nodes"][2]["settings"]["connection-capacity"] = 256
    request["client_config"]["nodes"][2]["settings"]["max-children"] = 10000
    request["server_config"]["nodes"][2]["settings"]["max-children"] = 10000

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("parent-rotation mode is client-only" in check for check in result["pair_checks"][1]["checks"])
    assert not any("additional Open frames can be rejected" in item["message"] for item in result["warnings"])


def test_mux_pair_warns_for_server_aggregate_live_child_ceiling() -> None:
    request = pair_request()
    request["server_config"]["nodes"][2]["settings"]["max-live-children"] = 20000

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("aggregate admission ceiling" in item["message"] for item in result["warnings"])


def test_mux_pair_rejects_non_boolean_keepalive() -> None:
    request = pair_request()
    request["client_config"]["nodes"][2]["settings"]["keepalive"] = "yes"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("MuxClient keepalive must be a JSON boolean" in item["message"] for item in result["errors"])




def test_mux_pair_rejects_server_per_parent_cap_above_aggregate_cap() -> None:
    request = pair_request()
    request["server_config"]["nodes"][2]["settings"]["max-children"] = 10000
    request["server_config"]["nodes"][2]["settings"]["max-live-children"] = 5000

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("must not exceed non-zero max-live-children" in item["message"] for item in result["errors"])


def test_mux_pair_accepts_server_per_parent_cap_within_aggregate_cap() -> None:
    request = pair_request()
    settings = request["server_config"]["nodes"][2]["settings"]
    settings["max-children"] = 500
    settings["max-live-children"] = 1000
    settings["memory-fallback-max-live-children"] = 800

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("per-parent max-children does not exceed aggregate" in check for check in result["pair_checks"][1]["checks"])
    assert any("memory fallback live-child ceiling is positive" in check for check in result["pair_checks"][1]["checks"])


def test_mux_pair_rejects_non_positive_memory_fallback_ceiling() -> None:
    request = pair_request()
    request["server_config"]["nodes"][2]["settings"]["memory-fallback-max-live-children"] = 0

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("must be a positive JSON integer" in item["message"] for item in result["errors"])


def test_mux_pair_rejects_memory_fallback_ceiling_above_aggregate_cap() -> None:
    request = pair_request()
    settings = request["server_config"]["nodes"][2]["settings"]
    settings["max-live-children"] = 5000
    settings["memory-fallback-max-live-children"] = 6000

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("memory-fallback-max-live-children must not exceed" in item["message"] for item in result["errors"])


def test_mux_pair_warns_when_profile_default_fallback_cannot_be_checked() -> None:
    request = pair_request()
    request["server_config"]["nodes"][2]["settings"]["max-live-children"] = 10000

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("derived from the WaterWall RAM profile" in item["message"] for item in result["warnings"])


def test_mux_pair_rejects_boolean_memory_fallback_ceiling() -> None:
    request = pair_request()
    request["server_config"]["nodes"][2]["settings"]["memory-fallback-max-live-children"] = True

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("must be a positive JSON integer" in item["message"] for item in result["errors"])

def test_mux_pair_rejects_non_string_mode_without_crashing() -> None:
    request = pair_request()
    request["client_config"]["nodes"][2]["settings"]["mode"] = ["timer"]

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("mode" in item["path"] for item in result["errors"])

def test_mux_pair_rejects_non_positive_child_caps() -> None:
    request = pair_request()
    request["client_config"]["nodes"][2]["settings"]["max-children"] = 0

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("MuxClient max-children must be a positive JSON integer" in item["message"] for item in result["errors"])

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



def test_header_protocol_metadata_requires_protocol_header_reader() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "dest_context->protocol",
    }
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "line->dest_ctx->protocol",
    }

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("protocol header" in check for check in result["pair_checks"][2]["checks"])


def test_header_protocol_metadata_warns_that_it_does_not_frame_udp() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "src_context->protocol",
    }
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "dest_context->protocol",
    }

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("does not frame UDP datagrams" in item["message"] for item in result["warnings"])


def test_header_protocol_metadata_rejects_port_header_reader() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "src_context->protocol",
    }
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "dest_context->port",
    }

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("one-byte protocol header requires" in item["message"] for item in result["errors"])


def test_header_line_mark_matches_line_mark_reader_and_accepts_zero_mark() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "line-mark",
        "mark": "00" * 16,
    }
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "line-mark",
    }

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("16-byte line mark" in check for check in result["pair_checks"][2]["checks"])


def test_header_line_mark_without_configured_mark_warns_about_inherited_mark() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {"data": "line-mark"}
    request["server_config"]["nodes"][3]["settings"] = {"override": "line-mark"}

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("incoming line to already have a mark" in item["message"] for item in result["warnings"])


def test_header_line_mark_rejects_invalid_mark_without_echoing_it() -> None:
    private_mark = "zz" * 16
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "line-mark",
        "mark": private_mark,
    }
    request["server_config"]["nodes"][3]["settings"] = {"override": "line-mark"}

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("exactly 32 hexadecimal characters" in item["message"] for item in result["errors"])
    assert private_mark not in str(result)


def test_header_mark_is_rejected_outside_line_mark_mode() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "src_context->port",
        "mark": "00112233445566778899aabbccddeeff",
    }
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "dest_context->port",
    }

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("only when data is exactly line-mark" in item["message"] for item in result["errors"])


def test_header_proxy_protocol_accepts_ipv4_and_warns_about_limits() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "proxy-protocol-v2",
        "frontend-ipv4": "203.0.113.10",
    }
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "proxy-protocol->source-fields",
    }

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("TCP4" in item["message"] for item in result["warnings"])
    assert any("can be forged" in item["message"] for item in result["warnings"])


def test_header_proxy_protocol_rejects_non_ipv4_frontend() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "proxy-protocol",
        "frontend-ipv4": "2001:db8::10",
    }
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "proxy-protocol->source-fields",
    }

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("must be an IPv4 address" in item["message"] for item in result["errors"])


def test_header_proxy_protocol_rejects_wildcard_frontend_ipv4() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "proxy-protocol-v1",
        "frontend-ipv4": "0.0.0.0",
    }
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "proxy-protocol->source-fields",
    }

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("not a wildcard address" in item["message"] for item in result["errors"])


def test_header_mode_strings_are_case_sensitive_like_waterwall_runtime() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "Proxy-Protocol-v2",
        "frontend-ipv4": "203.0.113.10",
    }
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "proxy-protocol->source-fields",
    }

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("not an exact WaterWall-supported" in item["message"] for item in result["errors"])


def test_header_constant_port_below_server_minimum_is_rejected() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {"data": 9}
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "dest_context->port",
    }

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("rejects decoded WaterWall port headers below 10" in item["message"] for item in result["errors"])


def test_header_source_port_warns_about_server_minimum() -> None:
    request = pair_request()
    request["client_config"]["nodes"][1]["settings"] = {
        "data": "line->src_ctx->port",
    }
    request["server_config"]["nodes"][3]["settings"] = {
        "override": "line->dest_ctx->port",
    }

    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any("runtime source port must be at least 10" in item["message"] for item in result["warnings"])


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


def keepalive_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    return {
        "client_config": {
            "name": "keepalive-client-config",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "keepalive-out",
                },
                {
                    "name": "keepalive-out",
                    "type": "KeepAliveClient",
                    "settings": client_settings,
                    "next": "relay",
                },
                {
                    "name": "relay",
                    "type": "TcpConnector",
                    "settings": {"address": "keepalive.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "keepalive-server-config",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "keepalive-in",
                },
                {
                    "name": "keepalive-in",
                    "type": "KeepAliveServer",
                    "settings": server_settings,
                    "next": "service",
                },
                {
                    "name": "service",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 8080},
                },
            ],
        },
        "pairs": [{"client_node": "keepalive-out", "server_node": "keepalive-in"}],
    }


def test_keepalive_pair_accepts_documented_defaults_and_empty_server_settings() -> None:
    result = validate_config_pair(
        keepalive_pair_request(client_settings={}, server_settings={})
    )

    assert result["valid"] is True
    assert any("ping interval" in item for item in result["pair_checks"][0]["checks"])
    assert any("five-byte frame headers" in item["message"] for item in result["warnings"])


def test_keepalive_pair_validates_client_interval_and_watchdog_bounds() -> None:
    result = validate_config_pair(
        keepalive_pair_request(
            client_settings={
                "ping-interval": 0,
                "sensitive-mode": True,
                "tolerance-ms": 2147483648,
            },
            server_settings={},
        )
    )

    assert result["valid"] is False
    assert any("ping-interval" in item["path"] for item in result["errors"])
    assert any("tolerance-ms" in item["path"] for item in result["errors"])


def test_keepalive_pair_rejects_non_boolean_sensitive_mode() -> None:
    result = validate_config_pair(
        keepalive_pair_request(
            client_settings={"sensitive-mode": "true"},
            server_settings={},
        )
    )

    assert result["valid"] is False
    assert any(
        "sensitive-mode must be a JSON boolean" in item["message"]
        for item in result["errors"]
    )


def test_keepalive_peer_local_watchdog_settings_do_not_need_to_match() -> None:
    result = validate_config_pair(
        keepalive_pair_request(
            client_settings={
                "ping-interval": 15000,
                "sensitive-mode": True,
                "tolerance-ms": 45000,
            },
            server_settings={},
        )
    )

    assert result["valid"] is True


def test_keepalive_server_unknown_settings_are_reported_as_warning() -> None:
    result = validate_config_pair(
        keepalive_pair_request(
            client_settings={},
            server_settings={"ping-interval": 5000},
        )
    )

    assert result["valid"] is True
    assert any(
        "no server-specific settings" in item["message"]
        for item in result["warnings"]
    )


def connection_fisher_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    client_node = {
        "name": "fisher-out",
        "type": "ConnectionFisherClient",
        "next": "tcp-out",
    }
    if client_settings is not None:
        client_node["settings"] = client_settings

    server_node = {
        "name": "fisher-in",
        "type": "ConnectionFisherServer",
        "next": "service",
    }
    if server_settings is not None:
        server_node["settings"] = server_settings

    return {
        "client_config": {
            "name": "connection-fisher-client-config",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 15432},
                    "next": "fisher-out",
                },
                client_node,
                {
                    "name": "tcp-out",
                    "type": "TcpConnector",
                    "settings": {
                        "address": "gateway.example.net",
                        "port": 7443,
                    },
                },
            ],
        },
        "server_config": {
            "name": "connection-fisher-server-config",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 7443},
                    "next": "fisher-in",
                },
                server_node,
                {
                    "name": "service",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 5432},
                },
            ],
        },
        "pairs": [{"client_node": "fisher-out", "server_node": "fisher-in"}],
    }


def test_connection_fisher_pair_accepts_documented_default_and_fixed_peer_markers() -> None:
    result = validate_config_pair(connection_fisher_pair_request())

    assert result["valid"] is True
    assert any(
        "simultaneous-tries-perline" in item
        for item in result["pair_checks"][0]["checks"]
    )
    assert any(
        "FISH?" in item["message"] and "not authenticate" in item["message"]
        for item in result["warnings"]
    )


def test_connection_fisher_pair_rejects_simultaneous_tries_below_one() -> None:
    result = validate_config_pair(
        connection_fisher_pair_request(
            client_settings={"simultaneous-tries-perline": 0}
        )
    )

    assert result["valid"] is False
    assert any(
        item["path"].endswith(".simultaneous-tries-perline")
        for item in result["errors"]
    )


def test_connection_fisher_pair_rejects_non_integer_simultaneous_tries() -> None:
    result = validate_config_pair(
        connection_fisher_pair_request(
            client_settings={"simultaneous-tries-perline": True}
        )
    )

    assert result["valid"] is False
    assert any(
        "JSON integer of at least 1" in item["message"]
        for item in result["errors"]
    )


def test_connection_fisher_pair_warns_about_undocumented_server_settings() -> None:
    result = validate_config_pair(
        connection_fisher_pair_request(server_settings={"custom": True})
    )

    assert result["valid"] is True
    assert any(
        "no server-specific settings" in item["message"]
        for item in result["warnings"]
    )



def authentication_pair_request(
    *,
    client_credentials: list[tuple[str, str]] | None = None,
    server_credentials: list[dict] | None = None,
) -> dict:
    if client_credentials is None:
        client_credentials = [("edge-a", "client-secret-a")]
    if server_credentials is None:
        server_credentials = [
            {"name": name, "secret": secret, "allow-user-pull": True}
            for name, secret in client_credentials
        ]

    client_nodes = []
    pairs = []
    for index, (name, secret) in enumerate(client_credentials):
        client_node_name = f"auth-client-{index}"
        relay_name = f"auth-relay-{index}"
        client_nodes.extend(
            [
                {
                    "name": client_node_name,
                    "type": "AuthenticationClient",
                    "settings": {"name": name, "secret": secret},
                    "next": relay_name,
                },
                {
                    "name": relay_name,
                    "type": "TcpConnector",
                    "settings": {"address": "auth.example.net", "port": 9000},
                },
            ]
        )
        pairs.append(
            {"client_node": client_node_name, "server_node": "auth-db"}
        )

    return {
        "client_config": {
            "name": "authentication-client-config",
            "config-version": 1,
            "nodes": client_nodes,
        },
        "server_config": {
            "name": "authentication-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "auth-entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 9000},
                    "next": "auth-db",
                },
                {
                    "name": "auth-db",
                    "type": "AuthenticationServer",
                    "settings": {
                        "db-path": "./users.db",
                        "file-save-rate-ms": 1000,
                        "auth-clients": server_credentials,
                    },
                },
            ],
        },
        "pairs": pairs,
    }


def make_tester_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    return {
        "client_config": {
            "name": "tester-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "tester-out",
                    "type": "TesterClient",
                    "settings": client_settings or {},
                    "next": "relay",
                },
                {
                    "name": "relay",
                    "type": "TcpConnector",
                    "settings": {"address": "203.0.113.20", "port": 9443},
                },
            ],
        },
        "server_config": {
            "name": "tester-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 9443},
                    "next": "tester-in",
                },
                {
                    "name": "tester-in",
                    "type": "TesterServer",
                    "settings": server_settings or {},
                },
            ],
        },
        "pairs": [{"client_node": "tester-out", "server_node": "tester-in"}],
    }


def ping6_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    return {
        "client_config": {
            "name": "ping6-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "raw-out",
                    "type": "RawSocket",
                    "settings": {},
                    "next": "ping6-out",
                },
                {
                    "name": "ping6-out",
                    "type": "Ping6Client",
                    "settings": client_settings or {},
                    "next": "relay",
                },
                {
                    "name": "relay",
                    "type": "TcpConnector",
                    "settings": {"address": "203.0.113.20", "port": 9443},
                },
            ],
        },
        "server_config": {
            "name": "ping6-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "raw-in",
                    "type": "RawSocket",
                    "settings": {},
                    "next": "ping6-in",
                },
                {
                    "name": "ping6-in",
                    "type": "Ping6Server",
                    "settings": server_settings or {},
                    "next": "relay-out",
                },
                {
                    "name": "relay-out",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 8443},
                },
            ],
        },
        "pairs": [{"client_node": "ping6-out", "server_node": "ping6-in"}],
    }


def reverse_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    return {
        "client_config": {
            "name": "reverse-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "bridge-local",
                    "type": "Bridge",
                    "settings": {"pair": "bridge-reverse"},
                    "next": "outbound-to-core",
                },
                {
                    "name": "outbound-to-core",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 3000, "nodelay": True},
                },
                {
                    "name": "bridge-reverse",
                    "type": "Bridge",
                    "settings": {"pair": "bridge-local"},
                    "next": "reverse-out",
                },
                {
                    "name": "reverse-out",
                    "type": "ReverseClient",
                    "settings": client_settings or {},
                    "next": "relay",
                },
                {
                    "name": "relay",
                    "type": "TcpConnector",
                    "settings": {"address": "reverse.example.net", "port": 9443, "nodelay": True},
                },
            ],
        },
        "server_config": {
            "name": "reverse-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "users-inbound",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 18080, "nodelay": True},
                    "next": "bridge-users",
                },
                {
                    "name": "bridge-users",
                    "type": "Bridge",
                    "settings": {"pair": "bridge-reverse"},
                },
                {
                    "name": "bridge-reverse",
                    "type": "Bridge",
                    "settings": {"pair": "bridge-users"},
                },
                {
                    "name": "reverse-in",
                    "type": "ReverseServer",
                    "settings": server_settings or {},
                    "next": "bridge-reverse",
                },
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {
                        "address": "0.0.0.0",
                        "port": 9443,
                        "nodelay": True,
                        "whitelist": ["198.51.100.20/32"],
                    },
                    "next": "reverse-in",
                },
            ],
        },
        "pairs": [
            {"client_node": "reverse-out", "server_node": "reverse-in"},
            {"client_node": "relay", "server_node": "entry"},
        ],
    }


def test_pair_map_covers_every_client_pair_declared_by_catalog() -> None:
    catalog = get_node_catalog()
    expected = {
        item["type"]: item["paired_node"]
        for item in catalog["nodes"]
        if item.get("paired_node")
        and (
            item["type"].endswith("Client")
            or item["type"] in {"PacketsToStream", "TcpConnector", "TcpUdpConnector"}
        )
    }

    assert expected
    assert {key: CLIENT_SERVER_PAIRS[key] for key in expected} == expected
    assert OPTIONAL_TRANSPORT_CLIENT_TYPES == {"TcpConnector", "TcpUdpConnector"}


def test_authentication_pair_matches_named_server_credential_without_echoing_secret() -> None:
    request = authentication_pair_request()
    result = validate_config_pair(request)

    assert result["valid"] is True
    assert any(
        "shared Authentication control-plane secret matches" in check
        for check in result["pair_checks"][0]["checks"]
    )


def test_authentication_pair_rejects_secret_mismatch_without_echoing_values() -> None:
    request = authentication_pair_request(
        client_credentials=[("edge-a", "private-client-secret")],
        server_credentials=[{"name": "edge-a", "secret": "different-server-secret"}],
    )
    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(
        "secret must match" in item["message"]
        for item in result["errors"]
    )
    serialized_diagnostics = repr(result["errors"] + result["warnings"])
    assert "private-client-secret" not in serialized_diagnostics
    assert "different-server-secret" not in serialized_diagnostics


def test_authentication_pair_requires_a_matching_server_client_name() -> None:
    request = authentication_pair_request(
        client_credentials=[("edge-a", "client-secret-a")],
        server_credentials=[{"name": "edge-b", "secret": "client-secret-a"}],
    )
    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(
        "name must match an entry" in item["message"]
        for item in result["errors"]
    )


def test_multiple_authentication_clients_can_map_to_one_authentication_server() -> None:
    request = authentication_pair_request(
        client_credentials=[("edge-a", "secret-a"), ("edge-b", "secret-b")],
        server_credentials=[
            {"name": "edge-a", "secret": "secret-a"},
            {"name": "edge-b", "secret": "secret-b"},
        ],
    )
    result = validate_config_pair(request)

    assert result["pair_count"] == 2
    assert result["valid"] is True
    assert {item["server_node"] for item in result["pair_checks"]} == {"auth-db"}


def test_reverse_pair_accepts_defaults_and_matching_shared_handshake() -> None:
    default_result = validate_config_pair(reverse_pair_request())
    shared_result = validate_config_pair(
        reverse_pair_request(
            client_settings={
                "reverse-secret-length": 768,
                "reverse-secret": "private-reverse-secret",
            },
            server_settings={
                "reverse-secret-length": 768,
                "reverse-secret": "private-reverse-secret",
            },
        )
    )

    assert any(
        "shared reverse-secret-length" in check
        for check in default_result["pair_checks"][0]["checks"]
    )
    assert any(
        "shared optional reverse-secret" in check
        for check in shared_result["pair_checks"][0]["checks"]
    )
    assert not any(
        "reverse-secret" in item["path"]
        for item in shared_result["errors"]
    )


def test_reverse_pair_rejects_handshake_length_and_secret_mismatch_without_echoing_secret() -> None:
    result = validate_config_pair(
        reverse_pair_request(
            client_settings={
                "reverse-secret-length": 700,
                "reverse-secret": "private-client-reverse-secret",
            },
            server_settings={
                "reverse-secret-length": 701,
                "reverse-secret": "private-server-reverse-secret",
            },
        )
    )

    assert any(
        "same reverse-secret-length" in item["message"]
        for item in result["errors"]
    )
    assert any(
        "same reverse-secret" in item["message"]
        for item in result["errors"]
    )
    serialized_diagnostics = repr(result["errors"] + result["warnings"])
    assert "private-client-reverse-secret" not in serialized_diagnostics
    assert "private-server-reverse-secret" not in serialized_diagnostics


def test_ping6_pair_accepts_matching_direct_mode_defaults() -> None:
    result = validate_config_pair(ping6_pair_request())

    assert any(
        "shared immutable Ping6 mode" in check
        for check in result["pair_checks"][0]["checks"]
    )
    assert not any(
        item["path"].endswith(".mode")
        for item in result["errors"]
    )


def test_ping6_pair_requires_same_mode_and_mirrored_inner_ipv6_endpoints() -> None:
    result = validate_config_pair(
        ping6_pair_request(
            client_settings={
                "mode": "ipv6-in-ipv4",
                "local-ipv6": "2001:db8::1",
                "peer-ipv6": "2001:db8::2",
            },
            server_settings={
                "mode": "ipv6-in-ipv4",
                "local-ipv6": "2001:db8::9",
                "peer-ipv6": "2001:db8::1",
            },
        )
    )

    assert any(
        "inner IPv6 endpoints must be mirrored" in item["message"]
        for item in result["errors"]
    )


def test_ping6_pair_rejects_mode_mismatch() -> None:
    result = validate_config_pair(
        ping6_pair_request(
            client_settings={"mode": "direct"},
            server_settings={"mode": "ipv6-in-ipv4"},
        )
    )

    assert any(
        "same immutable mode" in item["message"]
        for item in result["errors"]
    )


def test_tester_pair_accepts_matching_defaults_and_packet_ipv4_envelope() -> None:
    result = validate_config_pair(
        make_tester_pair_request(
            client_settings={
                "packet-mode": True,
                "chunk-count": 8,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                    "ttl": 32,
                    "worker-affine-flow": True,
                },
            },
            server_settings={
                "packet-mode": True,
                "chunk-count": 8,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                    "protocol": 17,
                    "ttl": 64,
                    "worker-affine-flow": True,
                },
            },
        )
    )

    assert any(
        "shared deterministic chunk-count prefix" in check
        for check in result["pair_checks"][0]["checks"]
    )
    assert not any(
        "packet-ipv4" in item["path"]
        for item in result["errors"]
    )


def test_tester_pair_rejects_packet_mode_and_chunk_count_mismatches() -> None:
    result = validate_config_pair(
        make_tester_pair_request(
            client_settings={"packet-mode": True, "chunk-count": 8},
            server_settings={"packet-mode": False, "chunk-count": 7},
        )
    )

    assert any("same packet-mode" in item["message"] for item in result["errors"])
    assert any("same deterministic chunk-count" in item["message"] for item in result["errors"])


def test_tester_pair_requires_matching_worker_affinity_but_keeps_ttl_directional() -> None:
    matching_with_directional_ttl = validate_config_pair(
        make_tester_pair_request(
            client_settings={
                "packet-mode": True,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                    "ttl": 48,
                    "worker-affine-flow": True,
                },
            },
            server_settings={
                "packet-mode": True,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                    "ttl": 64,
                    "worker-affine-flow": True,
                },
            },
        )
    )
    mismatched_worker_affinity = validate_config_pair(
        make_tester_pair_request(
            client_settings={
                "packet-mode": True,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                    "worker-affine-flow": True,
                },
            },
            server_settings={
                "packet-mode": True,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                    "worker-affine-flow": False,
                },
            },
        )
    )

    assert not any(
        item["path"].endswith(".ttl")
        for item in matching_with_directional_ttl["errors"]
    )
    assert any(
        "worker-affine-flow values must match" in item["message"]
        for item in mismatched_worker_affinity["errors"]
    )


def test_tester_pair_rejects_packet_ipv4_request_envelope_mismatch() -> None:
    result = validate_config_pair(
        make_tester_pair_request(
            client_settings={
                "packet-mode": True,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "tcp",
                },
            },
            server_settings={
                "packet-mode": True,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.21",
                    "transport": "tcp",
                },
            },
        )
    )

    assert any(
        "packet-ipv4 dest-ip must describe the same request envelope" in item["message"]
        for item in result["errors"]
    )


def test_half_duplex_pair_documents_dynamic_intro_pairing_without_settings_comparison() -> None:
    result = validate_config_pair(
        {
            "client_config": {
                "name": "half-client-config",
                "nodes": [
                    {
                        "name": "half-out",
                        "type": "HalfDuplexClient",
                        "next": "relay",
                    },
                    {
                        "name": "relay",
                        "type": "TcpConnector",
                        "settings": {"address": "203.0.113.20", "port": 9443},
                    },
                ],
            },
            "server_config": {
                "name": "half-server-config",
                "nodes": [
                    {
                        "name": "entry",
                        "type": "TcpListener",
                        "settings": {"address": "0.0.0.0", "port": 9443},
                        "next": "half-in",
                    },
                    {
                        "name": "half-in",
                        "type": "HalfDuplexServer",
                        "next": "service",
                    },
                    {
                        "name": "service",
                        "type": "TcpConnector",
                        "settings": {"address": "127.0.0.1", "port": 8080},
                    },
                ],
            },
            "pairs": [{"client_node": "half-out", "server_node": "half-in"}],
        }
    )

    assert any(
        "generated 17-byte intro" in check
        for check in result["pair_checks"][0]["checks"]
    )


def _wireguard_test_keypair(seed: int) -> tuple[str, str]:
    private_bytes = bytes([seed]) * 32
    private_key = base64.b64encode(private_bytes).decode("ascii")
    public_bytes = (
        X25519PrivateKey.from_private_bytes(private_bytes)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    public_key = base64.b64encode(public_bytes).decode("ascii")
    return private_key, public_key


def make_ping_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    return {
        "client_config": {
            "name": "ping-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "raw-out",
                    "type": "RawSocket",
                    "settings": {},
                    "next": "ping-out",
                },
                {
                    "name": "ping-out",
                    "type": "PingClient",
                    "settings": client_settings or {},
                    "next": "ping-sink",
                },
                {
                    "name": "ping-sink",
                    "type": "BlackHole",
                    "settings": {"mode": "passive"},
                },
            ],
        },
        "server_config": {
            "name": "ping-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "raw-in",
                    "type": "RawSocket",
                    "settings": {},
                    "next": "ping-in",
                },
                {
                    "name": "ping-in",
                    "type": "PingServer",
                    "settings": server_settings or {},
                    "next": "ping-sink",
                },
                {
                    "name": "ping-sink",
                    "type": "BlackHole",
                    "settings": {"mode": "passive"},
                },
            ],
        },
        "pairs": [{"client_node": "ping-out", "server_node": "ping-in"}],
    }


def make_enet_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    return {
        "client_config": {
            "name": "enet-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "app-in",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 8080},
                    "next": "enet-out",
                },
                {
                    "name": "enet-out",
                    "type": "EnetClient",
                    "settings": client_settings or {},
                    "next": "udp-out",
                },
                {
                    "name": "udp-out",
                    "type": "UdpConnector",
                    "settings": {"address": "203.0.113.20", "port": 9000},
                },
            ],
        },
        "server_config": {
            "name": "enet-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "udp-in",
                    "type": "UdpListener",
                    "settings": {"address": "0.0.0.0", "port": 9000},
                    "next": "enet-in",
                },
                {
                    "name": "enet-in",
                    "type": "EnetServer",
                    "settings": server_settings or {},
                    "next": "app-out",
                },
                {
                    "name": "app-out",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 8080},
                },
            ],
        },
        "pairs": [{"client_node": "enet-out", "server_node": "enet-in"}],
    }


def make_rtmp_pair_request(
    *,
    secure: bool = True,
    client_app: str = "waterwall",
    server_app: str = "waterwall",
    client_stream: str = "tunnel",
    server_stream: str = "tunnel",
) -> dict:
    client_nodes = [
        {
            "name": "app-in",
            "type": "TcpListener",
            "settings": {"address": "127.0.0.1", "port": 8080},
            "next": "rtmp",
        },
        {
            "name": "rtmp",
            "type": "RtmpClient",
            "settings": {
                "tc-url": (
                    "rtmps://tunnel.example.test:443/waterwall"
                    if secure
                    else "rtmp://tunnel.example.test:1935/waterwall"
                ),
                "app": client_app,
                "stream": client_stream,
            },
            "next": "tls" if secure else "carrier",
        },
    ]
    if secure:
        client_nodes.append({
            "name": "tls",
            "type": "TlsClient",
            "settings": {"sni": "tunnel.example.test", "verify": True, "alpns": []},
            "next": "carrier",
        })
    client_nodes.append({
        "name": "carrier",
        "type": "TcpConnector",
        "settings": {"address": "203.0.113.20", "port": 443 if secure else 1935},
    })

    server_nodes = [{
        "name": "carrier",
        "type": "TcpListener",
        "settings": {"address": "0.0.0.0", "port": 443 if secure else 1935},
        "next": "tls" if secure else "rtmp",
    }]
    if secure:
        server_nodes.append({
            "name": "tls",
            "type": "TlsServer",
            "settings": {
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/privkey.pem",
                "select-alpns": [],
            },
            "next": "rtmp",
        })
    server_nodes.extend([
        {
            "name": "rtmp",
            "type": "RtmpServer",
            "settings": {"app": server_app, "stream": server_stream},
            "next": "service",
        },
        {
            "name": "service",
            "type": "TcpConnector",
            "settings": {"address": "127.0.0.1", "port": 8080},
        },
    ])
    pairs = [{"client_node": "rtmp", "server_node": "rtmp"}]
    if secure:
        pairs.append({"client_node": "tls", "server_node": "tls"})
    return {
        "client_config": {"name": "rtmp-client-config", "config-version": 1, "nodes": client_nodes},
        "server_config": {"name": "rtmp-server-config", "config-version": 1, "nodes": server_nodes},
        "pairs": pairs,
    }


def make_gns_pair_request(
    *,
    client_settings: dict | None = None,
    server_settings: dict | None = None,
) -> dict:
    return {
        "client_config": {
            "name": "gns-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "app-in",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 8081},
                    "next": "gns-out",
                },
                {
                    "name": "gns-out",
                    "type": "GnsClient",
                    "settings": client_settings or {},
                    "next": "udp-out",
                },
                {
                    "name": "udp-out",
                    "type": "UdpConnector",
                    "settings": {"address": "203.0.113.20", "port": 9001},
                },
            ],
        },
        "server_config": {
            "name": "gns-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "udp-in",
                    "type": "UdpListener",
                    "settings": {"address": "0.0.0.0", "port": 9001},
                    "next": "gns-in",
                },
                {
                    "name": "gns-in",
                    "type": "GnsServer",
                    "settings": server_settings or {},
                    "next": "app-out",
                },
                {
                    "name": "app-out",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 8081},
                },
            ],
        },
        "pairs": [{"client_node": "gns-out", "server_node": "gns-in"}],
    }


def make_wireguard_pair_request(
    *,
    mode: str = "packet",
    client_psk: str | None = None,
    server_psk: str | None = None,
) -> dict:
    client_private, client_public = _wireguard_test_keypair(1)
    server_private, server_public = _wireguard_test_keypair(2)
    client_peer = {
        "publickey": server_public,
        "allowedips": "0.0.0.0/0",
        "endpoint": "203.0.113.20:51820",
    }
    if client_psk is not None:
        client_peer["presharedkey"] = client_psk

    server_settings = {
        "mode": mode,
        "privatekey": server_private,
        "mtu": 1380,
    }
    if mode == "packet":
        server_peer = {
            "publickey": client_public,
            "allowedips": "10.40.0.2/32",
        }
        if server_psk is not None:
            server_peer["presharedkey"] = server_psk
        server_settings["peers"] = [server_peer]
        server_next = "tun-out"
        server_tail = [
            {
                "name": "tun-out",
                "type": "TunDevice",
                "settings": {
                    "device-name": "ww-wg-server",
                    "device-ip": "10.40.0.1/24",
                },
                "next": "packet-sink",
            },
            {
                "name": "packet-sink",
                "type": "BlackHole",
                "settings": {"mode": "passive"},
            },
        ]
    else:
        server_settings["auth-client-node-name"] = "accounts"
        server_next = "tcpudp-out"
        server_tail = [
            {
                "name": "tcpudp-out",
                "type": "TcpUdpConnector",
                "settings": {"address": "dest_context->address", "port": "dest_context->port"},
            },
            {
                "name": "accounts",
                "type": "AuthenticationClient",
                "settings": {"name": "wg-manager-test", "secret": "auth-control-secret"},
                "next": "auth-relay",
            },
            {
                "name": "auth-relay",
                "type": "TcpConnector",
                "settings": {"address": "auth.example.net", "port": 9443},
            },
        ]

    return {
        "client_config": {
            "name": "wireguard-client-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "tun-in",
                    "type": "TunDevice",
                    "settings": {
                        "device-name": "ww-wg-client",
                        "device-ip": "10.40.0.2/24",
                    },
                    "next": "wg-client",
                },
                {
                    "name": "wg-client",
                    "type": "WireGuardClient",
                    "settings": {
                        "privatekey": client_private,
                        "mtu": 1280,
                        "peers": [client_peer],
                    },
                    "next": "udp-out",
                },
                {
                    "name": "udp-out",
                    "type": "UdpConnector",
                    "settings": {"address": "203.0.113.20", "port": 51820},
                },
            ],
        },
        "server_config": {
            "name": "wireguard-server-config",
            "config-version": 1,
            "nodes": [
                {
                    "name": "udp-in",
                    "type": "UdpListener",
                    "settings": {"address": "0.0.0.0", "port": 51820},
                    "next": "wg-server",
                },
                {
                    "name": "wg-server",
                    "type": "WireGuardServer",
                    "settings": server_settings,
                    "next": server_next,
                },
                *server_tail,
            ],
        },
        "pairs": [{"client_node": "wg-client", "server_node": "wg-server"}],
    }


def test_ping_pair_documents_shared_frame_without_comparing_independent_icmp_controls() -> None:
    result = validate_config_pair(
        make_ping_pair_request(
            client_settings={
                "icmp-type": 8,
                "icmp-code": 0,
                "identifier": 1234,
                "sequence-start": 9,
                "send-replies": False,
            },
            server_settings={
                "icmp-type": 0,
                "icmp-code": 0,
                "identifier": 4321,
                "sequence-start": 31,
                "send-replies": True,
            },
        )
    )

    assert result["valid"] is True
    checks = result["pair_checks"][0]["checks"]
    assert any("share the documented ICMPv4 frame layout" in check for check in checks)
    assert not any("icmp-type" in item["path"] for item in result["errors"])


def test_guided_enet_over_udp_template_validates_both_endpoint_graphs() -> None:
    result = validate_config_pair(make_enet_pair_request())

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert result["pair_checks"][0]["client_type"] == "EnetClient"
    assert result["pair_checks"][0]["server_type"] == "EnetServer"
    checks = result["pair_checks"][0]["checks"]
    assert any("reliable ordered channel-0 protocol" in check for check in checks)
    assert any("one ENet connection over a datagram-preserving carrier" in check for check in checks)


def test_enet_pair_keeps_endpoint_settings_independent() -> None:
    result = validate_config_pair(
        make_enet_pair_request(
            client_settings={
                "send-mtu": 1400,
                "no-recv-timeout-ms": 6000,
                "ping-interval-ms": 3000,
                "outgoing-bandwidth": 1000000,
            },
            server_settings={
                "send-mtu": 1280,
                "no-recv-timeout-ms": 10000,
                "ping-interval-ms": 5000,
                "incoming-bandwidth": 2000000,
            },
        )
    )

    assert result["valid"] is True
    checks = result["pair_checks"][0]["checks"]
    assert any("smaller peer budget" in check for check in checks)
    assert any("remain endpoint-local" in check for check in checks)


def test_gns_pair_keeps_endpoint_settings_independent() -> None:
    result = validate_config_pair(
        make_gns_pair_request(
            client_settings={
                "send-mtu": 1200,
                "send-rate": 1048576,
                "timeout-initial-ms": 8000,
            },
            server_settings={
                "send-mtu": 1400,
                "send-rate": 4194304,
                "timeout-initial-ms": 12000,
            },
        )
    )

    assert result["valid"] is True
    checks = result["pair_checks"][0]["checks"]
    assert any("does not negotiate WaterWall node settings" in check for check in checks)


def test_guided_rtmp_over_tcp_template_validates_plain_and_rtmps_graphs() -> None:
    plain = validate_config_pair(make_rtmp_pair_request(secure=False))
    assert plain["valid"] is True, (plain["errors"], plain["warnings"])
    assert plain["client_graph"]["valid"] is True
    assert plain["server_graph"]["valid"] is True
    assert plain["pair_checks"][0]["client_type"] == "RtmpClient"
    assert plain["pair_checks"][0]["server_type"] == "RtmpServer"
    assert plain["pair_count"] == 1

    secure_request = make_rtmp_pair_request(secure=True)
    secure = validate_config_pair(secure_request)
    assert secure["valid"] is True, (secure["errors"], secure["warnings"])
    assert secure["client_graph"]["valid"] is True
    assert secure["server_graph"]["valid"] is True
    assert [item["client_type"] for item in secure["pair_checks"]] == ["RtmpClient", "TlsClient"]
    assert [item["server_type"] for item in secure["pair_checks"]] == ["RtmpServer", "TlsServer"]
    client_tls = secure_request["client_config"]["nodes"][2]["settings"]
    assert client_tls["verify"] is True
    assert client_tls["alpns"] == []
    server_tls = secure_request["server_config"]["nodes"][1]["settings"]
    assert server_tls["select-alpns"] == []


def test_rtmp_pair_rejects_mismatched_application_and_stream_names() -> None:
    app_result = validate_config_pair(make_rtmp_pair_request(server_app="other-app"))
    stream_result = validate_config_pair(make_rtmp_pair_request(server_stream="other-stream"))

    assert any("same app name" in item["message"] for item in app_result["errors"])
    assert any("same stream name" in item["message"] for item in stream_result["errors"])


def test_guided_gns_over_udp_template_validates_both_endpoint_graphs() -> None:
    request = make_gns_pair_request(
        client_settings={"send-mtu": 1360, "send-rate": 1048576},
        server_settings={"send-mtu": 1400, "send-rate": 4194304},
    )
    result = validate_config_pair(request)

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert result["pair_checks"][0]["client_type"] == "GnsClient"
    assert result["pair_checks"][0]["server_type"] == "GnsServer"
    assert request["client_config"]["nodes"][1]["settings"] == {"send-mtu": 1360, "send-rate": 1048576}
    assert request["server_config"]["nodes"][1]["settings"] == {"send-mtu": 1400, "send-rate": 4194304}
    checks = result["pair_checks"][0]["checks"]
    assert any("each application stream uses one GNS connection" in check for check in checks)
    assert any("does not negotiate WaterWall node settings" in check for check in checks)


def test_wireguard_packet_pair_matches_derived_static_peer_keys_and_optional_psk() -> None:
    psk = base64.b64encode(bytes([7]) * 32).decode("ascii")
    request = make_wireguard_pair_request(
        client_psk=psk,
        server_psk=psk,
    )
    result = validate_config_pair(request)

    assert result["valid"] is True
    checks = result["pair_checks"][0]["checks"]
    assert any("exactly one static server peer" in check for check in checks)
    assert psk not in str(result)
    assert request["client_config"]["nodes"][1]["settings"]["privatekey"] not in str(result)
    assert request["server_config"]["nodes"][1]["settings"]["privatekey"] not in str(result)


def test_wireguard_packet_pair_rejects_static_peer_identity_mismatch_without_echoing_keys() -> None:
    request = make_wireguard_pair_request()
    _, unrelated_public = _wireguard_test_keypair(3)
    request["server_config"]["nodes"][1]["settings"]["peers"][0]["publickey"] = unrelated_public
    result = validate_config_pair(request)

    assert any(
        "must contain exactly one entry for the public key derived" in item["message"]
        for item in result["errors"]
    )
    assert unrelated_public not in str(result)


def test_wireguard_packet_pair_rejects_psk_mismatch_without_echoing_secret() -> None:
    client_psk = base64.b64encode(bytes([4]) * 32).decode("ascii")
    server_psk = base64.b64encode(bytes([5]) * 32).decode("ascii")
    result = validate_config_pair(
        make_wireguard_pair_request(
            client_psk=client_psk,
            server_psk=server_psk,
        )
    )

    assert any("must use the same presharedkey" in item["message"] for item in result["errors"])
    assert client_psk not in str(result)
    assert server_psk not in str(result)


def test_wireguard_connection_pair_checks_auth_reference_and_warns_about_dynamic_accounts() -> None:
    result = validate_config_pair(make_wireguard_pair_request(mode="connection"))

    assert result["valid"] is True
    assert any(
        "Dynamic WireGuard account public keys" in item["message"]
        for item in result["warnings"]
    )


def test_wireguard_connection_pair_rejects_static_psk_and_invalid_auth_reference() -> None:
    request = make_wireguard_pair_request(
        mode="connection",
        client_psk=base64.b64encode(bytes([8]) * 32).decode("ascii"),
    )
    request["server_config"]["nodes"][1]["settings"]["auth-client-node-name"] = "missing-auth"
    result = validate_config_pair(request)

    assert any("must omit presharedkey" in item["message"] for item in result["errors"])
    assert any(
        "must reference an AuthenticationClient node" in item["message"]
        for item in result["errors"]
    )

VMESS_WEBSOCKET_REMOTE_EXIT_TEST_UUID = "11111111-2222-4333-8444-555555555555"


def vmess_websocket_socks5_pair_request(
    *,
    client_uuid: str = VMESS_WEBSOCKET_REMOTE_EXIT_TEST_UUID,
    server_uuid: str = VMESS_WEBSOCKET_REMOTE_EXIT_TEST_UUID,
    host: str = "tunnel.example.test",
    path: str = "/vmess",
) -> dict:
    return {
        "client_config": {
            "name": "vmess-websocket-socks5-client",
            "config-version": 1,
            "nodes": [
                {
                    "name": "local-socks",
                    "type": "TcpUdpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "socks",
                },
                {
                    "name": "socks",
                    "type": "Socks5Server",
                    "settings": {
                        "no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"
                    },
                    "next": "vmess",
                },
                {
                    "name": "vmess",
                    "type": "VmessClient",
                    "settings": {
                        "uuid": client_uuid,
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                        "protocol": "dest_context->protocol",
                        "security": "aes-128-gcm",
                        "dns-behaviour": {"resolve": False},
                    },
                    "next": "websocket",
                },
                {
                    "name": "websocket",
                    "type": "HttpClient",
                    "settings": {
                        "http-version": 1, "websocket": True, "host": host, "path": path
                    },
                    "next": "tls",
                },
                {
                    "name": "tls",
                    "type": "TlsClient",
                    "settings": {"sni": host, "verify": True, "alpns": ["http/1.1"]},
                    "next": "server",
                },
                {
                    "name": "server",
                    "type": "TcpConnector",
                    "settings": {"address": "198.51.100.20", "port": 443, "nodelay": True},
                },
            ],
        },
        "server_config": {
            "name": "vmess-websocket-socks5-server",
            "config-version": 1,
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443, "nodelay": True},
                    "next": "tls",
                },
                {
                    "name": "tls",
                    "type": "TlsServer",
                    "settings": {
                        "cert-file": "/etc/waterwall/fullchain.pem",
                        "key-file": "/etc/waterwall/privkey.pem",
                        "select-alpns": ["http/1.1"],
                    },
                    "next": "websocket",
                },
                {
                    "name": "websocket",
                    "type": "HttpServer",
                    "settings": {
                        "http-version": 1, "websocket": True, "host": host, "path": path
                    },
                    "next": "vmess",
                },
                {
                    "name": "vmess",
                    "type": "VmessServer",
                    "settings": {"uuid": server_uuid, "connect": True, "udp": True},
                    "next": "outbound",
                },
                {
                    "name": "outbound",
                    "type": "TcpUdpConnector",
                    "settings": {
                        "address": "dest_context->address",
                        "port": "dest_context->port",
                        "nodelay": True,
                    },
                },
            ],
        },
        "pairs": [
            {"client_node": "vmess", "server_node": "vmess"},
            {"client_node": "websocket", "server_node": "websocket"},
            {"client_node": "tls", "server_node": "tls"},
        ],
    }


def test_guided_vmess_over_websocket_tls_remote_socks5_pair_validates_all_layers() -> None:
    request = vmess_websocket_socks5_pair_request()
    result = validate_config_pair(request)

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert result["pair_count"] == 3
    assert [item["client_type"] for item in result["pair_checks"]] == [
        "VmessClient", "HttpClient", "TlsClient"
    ]
    assert [item["server_type"] for item in result["pair_checks"]] == [
        "VmessServer", "HttpServer", "TlsServer"
    ]
    assert any("UUIDv5/UUID identity is present" in check for check in result["pair_checks"][0]["checks"])
    assert any("TCP/UDP command selection" in check for check in result["pair_checks"][0]["checks"])
    assert any("HTTP Host/authority match" in check for check in result["pair_checks"][1]["checks"])
    assert any("HTTP request path match" in check for check in result["pair_checks"][1]["checks"])
    assert any("WebSocket mode and handshake expectations" in check for check in result["pair_checks"][1]["checks"])
    assert any("TLS ALPN intersection includes http/1.1" in check for check in result["pair_checks"][2]["checks"])

    client_nodes = request["client_config"]["nodes"]
    server_nodes = request["server_config"]["nodes"]
    assert [node["type"] for node in client_nodes] == [
        "TcpUdpListener", "Socks5Server", "VmessClient", "HttpClient", "TlsClient", "TcpConnector"
    ]
    assert [node["type"] for node in server_nodes] == [
        "TcpListener", "TlsServer", "HttpServer", "VmessServer", "TcpUdpConnector"
    ]
    assert client_nodes[0]["settings"] == {"address": "127.0.0.1", "port": 1080}
    assert client_nodes[1]["settings"] == {
        "no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"
    }
    assert client_nodes[2]["settings"]["uuid"] == server_nodes[3]["settings"]["uuid"]
    assert client_nodes[2]["settings"]["protocol"] == "dest_context->protocol"
    assert client_nodes[2]["settings"]["security"] == "aes-128-gcm"
    assert client_nodes[2]["settings"]["dns-behaviour"] == {"resolve": False}
    assert client_nodes[3]["settings"] == {
        "http-version": 1, "websocket": True, "host": "tunnel.example.test", "path": "/vmess"
    }
    assert server_nodes[2]["settings"] == {
        "http-version": 1, "websocket": True, "host": "tunnel.example.test", "path": "/vmess"
    }
    assert client_nodes[4]["settings"] == {
        "sni": "tunnel.example.test", "verify": True, "alpns": ["http/1.1"]
    }
    assert server_nodes[1]["settings"]["select-alpns"] == ["http/1.1"]
    assert server_nodes[1]["settings"]["cert-file"] == "/etc/waterwall/fullchain.pem"
    assert server_nodes[1]["settings"]["key-file"] == "/etc/waterwall/privkey.pem"
    assert "key-file" not in client_nodes[4]["settings"]


def test_guided_vmess_over_websocket_pair_rejects_mismatched_http_path() -> None:
    request = vmess_websocket_socks5_pair_request()
    request["server_config"]["nodes"][2]["settings"]["path"] = "/wrong-path"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("HttpClient request path must match" in item["message"] for item in result["errors"])


def test_guided_vmess_over_websocket_pair_rejects_mismatched_uuid_without_echoing_it() -> None:
    private_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    result = validate_config_pair(
        vmess_websocket_socks5_pair_request(client_uuid=private_uuid)
    )

    assert result["valid"] is False
    assert any("not present" in item["message"] for item in result["errors"])
    assert private_uuid not in str(result)
