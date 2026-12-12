from __future__ import annotations

from waterwall_manager.pair_validator import validate_config_pair


def tls_reverse_pair_request() -> dict:
    reverse_secret = "test-only-reverse-handshake-secret"
    return {
        "client_config": {
            "name": "tls-reverse-client",
            "config-version": 1,
            "nodes": [
                {
                    "name": "bridge-local",
                    "type": "Bridge",
                    "settings": {"pair": "bridge-reverse"},
                    "next": "local-service",
                },
                {
                    "name": "local-service",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 3000},
                },
                {
                    "name": "bridge-reverse",
                    "type": "Bridge",
                    "settings": {"pair": "bridge-local"},
                    "next": "reverse-client",
                },
                {
                    "name": "reverse-client",
                    "type": "ReverseClient",
                    "settings": {
                        "reverse-secret-length": 640,
                        "reverse-secret": reverse_secret,
                    },
                    "next": "tls-peer-client",
                },
                {
                    "name": "tls-peer-client",
                    "type": "TlsClient",
                    "settings": {
                        "sni": "gateway.example.net",
                        "verify": True,
                        "alpns": ["http/1.1"],
                    },
                    "next": "peer-carrier",
                },
                {
                    "name": "peer-carrier",
                    "type": "TcpConnector",
                    "settings": {
                        "address": "gateway.example.net",
                        "port": 8443,
                    },
                },
            ],
        },
        "server_config": {
            "name": "tls-reverse-server",
            "config-version": 1,
            "nodes": [
                {
                    "name": "users-inbound",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 18080},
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
                    "name": "tls-peer-server",
                    "type": "TlsServer",
                    "settings": {
                        "cert-file": "/etc/waterwall/fullchain.pem",
                        "key-file": "/etc/waterwall/privkey.pem",
                        "sni": "gateway.example.net",
                        "select-alpns": ["http/1.1"],
                    },
                    "next": "reverse-server",
                },
                {
                    "name": "reverse-server",
                    "type": "ReverseServer",
                    "settings": {
                        "reverse-secret-length": 640,
                        "reverse-secret": reverse_secret,
                    },
                    "next": "bridge-reverse",
                },
                {
                    "name": "reverse-peer-inbound",
                    "type": "TcpListener",
                    "settings": {
                        "address": "0.0.0.0",
                        "port": 8443,
                        "whitelist": ["198.51.100.20/32"],
                    },
                    "next": "tls-peer-server",
                },
            ],
        },
        "pairs": [
            {"client_node": "reverse-client", "server_node": "reverse-server"},
            {"client_node": "tls-peer-client", "server_node": "tls-peer-server"},
            {"client_node": "peer-carrier", "server_node": "reverse-peer-inbound"},
        ],
    }


def test_guided_reverse_tls_carrier_validates_both_graphs_and_preserves_bridge_adjacency() -> None:
    request = tls_reverse_pair_request()
    result = validate_config_pair(request)

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    client_nodes = {node["name"]: node for node in request["client_config"]["nodes"]}
    server_nodes = {node["name"]: node for node in request["server_config"]["nodes"]}
    assert client_nodes["bridge-reverse"]["next"] == "reverse-client"
    assert client_nodes["reverse-client"]["next"] == "tls-peer-client"
    assert client_nodes["tls-peer-client"]["next"] == "peer-carrier"
    assert server_nodes["reverse-peer-inbound"]["next"] == "tls-peer-server"
    assert server_nodes["tls-peer-server"]["next"] == "reverse-server"
    assert server_nodes["reverse-server"]["next"] == "bridge-reverse"
    assert [item["client_type"] for item in result["pair_checks"]] == [
        "ReverseClient", "TlsClient", "TcpConnector"
    ]
    tls_checks = result["pair_checks"][1]["checks"]
    assert any("TlsClient SNI matches TlsServer SNI filter" in item for item in tls_checks)
    assert any("TLS ALPN intersection includes http/1.1" in item for item in tls_checks)
    assert any("shared reverse-secret-length" in item for item in result["pair_checks"][0]["checks"])
    assert any("certificate/key file existence" in item["message"] for item in result["warnings"])
    assert any("CA bundle" in item["message"] for item in result["warnings"])


def test_guided_reverse_tls_carrier_rejects_mismatched_server_name() -> None:
    request = tls_reverse_pair_request()
    request["server_config"]["nodes"][3]["settings"]["sni"] = "other.example.net"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(
        item["path"].endswith(".sni")
        and "does not match the TlsServer SNI filter" in item["message"]
        for item in result["errors"]
    )


def test_guided_reverse_tls_carrier_requires_server_certificate_and_key_paths() -> None:
    request = tls_reverse_pair_request()
    request["server_config"]["nodes"][3]["settings"]["cert-file"] = ""
    request["server_config"]["nodes"][3]["settings"]["key-file"] = ""

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("TlsServer cert-file must be a non-empty file path" in item["message"] for item in result["errors"])
    assert any("TlsServer key-file must be a non-empty file path" in item["message"] for item in result["errors"])
