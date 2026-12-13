from waterwall_manager.pair_validator import validate_config_pair


def test_guided_half_duplex_tls_template_validates_complete_endpoint_graphs() -> None:
    request = {
        "client_config": {
            "name": "waterwall-halfduplex-client",
            "config-version": 1,
            "nodes": [
                {
                    "name": "client-inbound",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080, "nodelay": True},
                    "next": "halfduplex-client",
                },
                {
                    "name": "halfduplex-client",
                    "type": "HalfDuplexClient",
                    "settings": {},
                    "next": "tls-client",
                },
                {
                    "name": "tls-client",
                    "type": "TlsClient",
                    "settings": {
                        "sni": "tunnel.example.net",
                        "verify": True,
                        "alpns": ["http/1.1"],
                    },
                    "next": "peer-carrier",
                },
                {
                    "name": "peer-carrier",
                    "type": "TcpConnector",
                    "settings": {
                        "address": "server.example.net",
                        "port": 9443,
                        "nodelay": True,
                        "dns-behaviour": {"resolve": True, "strategy": "only-ipv4"},
                    },
                },
            ],
        },
        "server_config": {
            "name": "waterwall-halfduplex-server",
            "config-version": 1,
            "nodes": [
                {
                    "name": "peer-listener",
                    "type": "TcpListener",
                    "settings": {
                        "address": "0.0.0.0",
                        "port": 9443,
                        "nodelay": True,
                        "whitelist": ["198.51.100.20/32"],
                    },
                    "next": "tls-server",
                },
                {
                    "name": "tls-server",
                    "type": "TlsServer",
                    "settings": {
                        "cert-file": "/etc/waterwall/fullchain.pem",
                        "key-file": "/etc/waterwall/privkey.pem",
                        "sni": "tunnel.example.net",
                        "select-alpns": ["http/1.1"],
                    },
                    "next": "halfduplex-server",
                },
                {
                    "name": "halfduplex-server",
                    "type": "HalfDuplexServer",
                    "settings": {},
                    "next": "local-service",
                },
                {
                    "name": "local-service",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 8080, "nodelay": True},
                },
            ],
        },
        "pairs": [
            {"client_node": "halfduplex-client", "server_node": "halfduplex-server"},
            {"client_node": "tls-client", "server_node": "tls-server"},
            {"client_node": "peer-carrier", "server_node": "peer-listener"},
        ],
    }

    result = validate_config_pair(request)

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert result["pair_count"] == 3
    assert any(
        "generated 17-byte intro" in check
        for item in result["pair_checks"]
        for check in item["checks"]
    )
    assert any(
        "TlsClient SNI matches TlsServer SNI filter" in check
        for item in result["pair_checks"]
        for check in item["checks"]
    )
    assert any(
        "TLS ALPN intersection includes http/1.1" in check
        for item in result["pair_checks"]
        for check in item["checks"]
    )
    assert any(
        "certificate chain or SAN" in warning["message"]
        for warning in result["warnings"]
    )
