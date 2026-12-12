from __future__ import annotations

from waterwall_manager.pair_validator import validate_config_pair


def reverse_mux_pair_request(carrier: str = "tls") -> dict:
    if carrier not in {"plain", "tls", "reality"}:
        raise ValueError("unsupported test carrier")

    cover_name = "www.example.net"
    reality_password = "shared-reality-test-secret"

    if carrier == "tls":
        client_mux_next = "tls-peer-client"
        server_listener_next = "tls-peer-server"
        client_carrier = [
            {
                "name": "tls-peer-client",
                "type": "TlsClient",
                "settings": {
                    "sni": "tunnel.example.net",
                    "verify": True,
                    "alpns": ["http/1.1"],
                },
                "next": "peer-carrier",
            },
        ]
        server_carrier = [
            {
                "name": "tls-peer-server",
                "type": "TlsServer",
                "settings": {
                    "cert-file": "/etc/waterwall/fullchain.pem",
                    "key-file": "/etc/waterwall/privkey.pem",
                    "sni": "tunnel.example.net",
                    "select-alpns": ["http/1.1"],
                },
                "next": "mux-peer-server",
            },
        ]
    elif carrier == "reality":
        client_mux_next = "reality-peer-client"
        server_listener_next = "reality-peer-server"
        client_carrier = [
            {
                "name": "reality-peer-client",
                "type": "RealityClient",
                "settings": {
                    "sni": cover_name,
                    "verify": True,
                    "password": reality_password,
                    "algorithm": "chacha20-poly1305",
                    "salt": "waterwall-reality",
                    "kdf-iterations": 12000,
                },
                "next": "peer-carrier",
            },
        ]
        server_carrier = [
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
                "next": "mux-peer-server",
            },
        ]
    else:
        client_mux_next = "peer-carrier"
        server_listener_next = "mux-peer-server"
        client_carrier = []
        server_carrier = []

    client_nodes = [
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
                "reverse-secret": "a" * 64,
            },
            "next": "mux-peer-client",
        },
        {
            "name": "mux-peer-client",
            "type": "MuxClient",
            "settings": {
                "mode": "counter",
                "connection-capacity": 128,
                "keepalive": True,
                "max-children": 10000,
            },
            "next": client_mux_next,
        },
        *client_carrier,
        {
            "name": "peer-carrier",
            "type": "TcpConnector",
            "settings": {"address": "server.example.net", "port": 8443},
        },
    ]

    server_nodes = [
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
        *server_carrier,
        {
            "name": "mux-peer-server",
            "type": "MuxServer",
            "settings": {"keepalive": True, "max-children": 10000},
            "next": "reverse-server",
        },
        {
            "name": "reverse-server",
            "type": "ReverseServer",
            "settings": {
                "activation-min-size": 64,
                "activation-max-size": 1024,
                "reverse-secret-length": 640,
                "reverse-secret": "a" * 64,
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
            "next": server_listener_next,
        },
    ]
    if carrier == "reality":
        server_nodes.append({
            "name": "reality-visitor-site",
            "type": "TcpConnector",
            "settings": {"address": cover_name, "port": 443},
        })

    pairs = [
        {"client_node": "reverse-client", "server_node": "reverse-server"},
        {"client_node": "peer-carrier", "server_node": "reverse-peer-inbound"},
        {"client_node": "mux-peer-client", "server_node": "mux-peer-server"},
    ]
    if carrier == "tls":
        pairs.append({"client_node": "tls-peer-client", "server_node": "tls-peer-server"})
    elif carrier == "reality":
        pairs.append({"client_node": "reality-peer-client", "server_node": "reality-peer-server"})

    return {
        "client_config": {
            "name": "reverse-mux-client",
            "config-version": 1,
            "nodes": client_nodes,
        },
        "server_config": {
            "name": "reverse-mux-server",
            "config-version": 1,
            "nodes": server_nodes,
        },
        "pairs": pairs,
    }


def test_guided_reverse_mux_accepts_plain_tcp_parent_stream() -> None:
    result = validate_config_pair(reverse_mux_pair_request("plain"))

    assert result["valid"] is True, (result["errors"], result["warnings"])
    mux_checks = next(
        item["checks"] for item in result["pair_checks"]
        if item["client_type"] == "MuxClient"
    )
    assert "ReverseClient feeds MuxClient directly" in mux_checks
    assert "MuxServer feeds ReverseServer directly and ReverseServer retains direct Bridge adjacency" in mux_checks
    assert "Mux parent transport is a paired ordered TCP/TLS/Reality byte stream" in mux_checks
    assert not any("complete parent transport path is a reliable stream transport" in item["message"] for item in result["warnings"])


def test_guided_reverse_mux_accepts_tls_parent_stream() -> None:
    result = validate_config_pair(reverse_mux_pair_request("tls"))

    assert result["valid"] is True, (result["errors"], result["warnings"])
    mux_checks = next(
        item["checks"] for item in result["pair_checks"]
        if item["client_type"] == "MuxClient"
    )
    assert "Mux parent transport is a paired ordered TCP/TLS/Reality byte stream" in mux_checks
    tls_checks = next(item["checks"] for item in result["pair_checks"] if item["client_type"] == "TlsClient")
    assert "TlsClient SNI matches TlsServer SNI filter" in tls_checks
    assert "TLS ALPN intersection includes http/1.1" in tls_checks
    assert any("Validate the real certificate with the exact installed client binary" in item["message"] for item in result["warnings"])


def test_guided_reverse_mux_accepts_reality_parent_stream_and_visitor_branch() -> None:
    result = validate_config_pair(reverse_mux_pair_request("reality"))

    assert result["valid"] is True, (result["errors"], result["warnings"])
    mux_checks = next(
        item["checks"] for item in result["pair_checks"]
        if item["client_type"] == "MuxClient"
    )
    reality_checks = next(
        item["checks"] for item in result["pair_checks"]
        if item["client_type"] == "RealityClient"
    )
    assert "Mux parent transport is a paired ordered TCP/TLS/Reality byte stream" in mux_checks
    assert "RealityServer visitor destination reference exists" in reality_checks
    assert "Reality visitor TCP target host matches Client SNI" in reality_checks


def test_guided_reverse_mux_rejects_bypassing_mux_client_after_reverse_client() -> None:
    request = reverse_mux_pair_request("tls")
    nodes = request["client_config"]["nodes"]
    reverse_client = next(node for node in nodes if node["type"] == "ReverseClient")
    reverse_client["next"] = "tls-peer-client"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("ReverseClient.next must point directly to the paired MuxClient" in item["message"] for item in result["errors"])


def test_guided_reverse_mux_rejects_bypassing_mux_server_before_reverse_server() -> None:
    request = reverse_mux_pair_request("tls")
    server_nodes = request["server_config"]["nodes"]
    tls_server = next(node for node in server_nodes if node["type"] == "TlsServer")
    tls_server["next"] = "reverse-server"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("TLS/Reality Server node must feed MuxServer directly" in item["message"] for item in result["errors"])


def test_guided_reverse_mux_rejects_mux_server_that_does_not_feed_reverse_server() -> None:
    request = reverse_mux_pair_request("plain")
    mux_server = next(
        node for node in request["server_config"]["nodes"]
        if node["type"] == "MuxServer"
    )
    mux_server["next"] = "bridge-reverse"

    result = validate_config_pair(request)

    assert result["valid"] is False
    assert any("MuxServer.next must point directly to the paired ReverseServer" in item["message"] for item in result["errors"])
