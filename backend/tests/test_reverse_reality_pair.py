from __future__ import annotations

from waterwall_manager.pair_validator import validate_config_pair


def reality_reverse_pair_request() -> dict:
    reality_password = "QmFzZTY0VVJMRm9yV2F0ZXJXYWxs"
    reverse_secret = "a" * 64
    cover_site = "www.example.net"
    return {
        "client_config": {
            "name": "reality-reverse-client",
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
                    "next": "reality-peer-client",
                },
                {
                    "name": "reality-peer-client",
                    "type": "RealityClient",
                    "settings": {
                        "sni": cover_site,
                        "verify": True,
                        "password": reality_password,
                        "algorithm": "chacha20-poly1305",
                        "salt": "waterwall-reality",
                        "kdf-iterations": 12000,
                    },
                    "next": "peer-carrier",
                },
                {
                    "name": "peer-carrier",
                    "type": "TcpConnector",
                    "settings": {"address": "server.example.net", "port": 8443},
                },
            ],
        },
        "server_config": {
            "name": "reality-reverse-server",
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
                    "name": "reality-peer-server",
                    "type": "RealityServer",
                    "settings": {
                        "destination": "reality-visitor-site",
                        "password": reality_password,
                        "algorithm": "chacha20-poly1305",
                        "salt": "waterwall-reality",
                        "kdf-iterations": 12000,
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
                    "next": "reality-peer-server",
                },
                {
                    "name": "reality-visitor-site",
                    "type": "TcpConnector",
                    "settings": {"address": cover_site, "port": 443},
                },
            ],
        },
        "pairs": [
            {"client_node": "reverse-client", "server_node": "reverse-server"},
            {"client_node": "peer-carrier", "server_node": "reverse-peer-inbound"},
            {"client_node": "reality-peer-client", "server_node": "reality-peer-server"},
        ],
    }


def test_guided_reverse_reality_preserves_reverse_bridge_adjacency_and_visitor_branch() -> None:
    request = reality_reverse_pair_request()
    result = validate_config_pair(request)

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    client_nodes = {node["name"]: node for node in request["client_config"]["nodes"]}
    server_nodes = {node["name"]: node for node in request["server_config"]["nodes"]}

    assert client_nodes["bridge-reverse"]["next"] == "reverse-client"
    assert client_nodes["reverse-client"]["next"] == "reality-peer-client"
    assert client_nodes["reality-peer-client"]["next"] == "peer-carrier"
    assert server_nodes["reverse-peer-inbound"]["next"] == "reality-peer-server"
    assert server_nodes["reality-peer-server"]["next"] == "reverse-server"
    assert server_nodes["reverse-server"]["next"] == "bridge-reverse"

    reality_checks = next(
        item["checks"]
        for item in result["pair_checks"]
        if item["client_type"] == "RealityClient"
    )
    assert "shared Reality password matches" in reality_checks
    assert "shared Reality algorithm matches" in reality_checks
    assert "shared Reality salt matches" in reality_checks
    assert "shared Reality KDF iteration count matches" in reality_checks
    assert "RealityServer visitor destination reference exists" in reality_checks
    assert "Reality visitor TCP target host matches Client SNI" in reality_checks
    assert server_nodes["reality-peer-server"]["settings"]["destination"] != "reverse-server"


def test_guided_reverse_reality_rejects_visitor_host_that_does_not_match_client_sni() -> None:
    request = reality_reverse_pair_request()
    request["server_config"]["nodes"][-1]["settings"]["address"] = "other.example.net"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(
        item["path"].endswith(".server.destination.address")
        and "must match RealityClient SNI" in item["message"]
        for item in result["errors"]
    )


def test_reality_pair_rejects_destination_that_is_the_protected_next_branch() -> None:
    request = reality_reverse_pair_request()
    request["server_config"]["nodes"][3]["settings"]["destination"] = "reverse-server"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(
        "separate from its authorized next branch" in item["message"]
        for item in result["errors"]
    )


def test_reality_pair_enforces_utf8_byte_limit_without_echoing_password() -> None:
    request = reality_reverse_pair_request()
    private_password = "é" * 17  # 17 code points, but 34 UTF-8 bytes.
    request["client_config"]["nodes"][4]["settings"]["password"] = private_password
    request["server_config"]["nodes"][3]["settings"]["password"] = private_password

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("1..32 UTF-8 bytes" in item["message"] for item in result["errors"])
    assert private_password not in str(result)

def test_reality_pair_rejects_destination_that_references_itself() -> None:
    request = reality_reverse_pair_request()
    request["server_config"]["nodes"][3]["settings"]["destination"] = "reality-peer-server"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any(
        "separate from the RealityServer node" in item["message"]
        for item in result["errors"]
    )
