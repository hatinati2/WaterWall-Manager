from waterwall_manager.pair_validator import CLIENT_SERVER_PAIRS, validate_config_pair


def _stripe_pair_request(connections: int, server_settings: dict | None) -> dict:
    server = {
        "name": "stripe-server",
        "type": "ConnectionStripeServer",
        "next": "service",
    }
    if server_settings is not None:
        server["settings"] = server_settings
    return {
        "client_config": {
            "name": "client",
            "nodes": [
                {
                    "name": "listen",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "stripe-client",
                },
                {
                    "name": "stripe-client",
                    "type": "ConnectionStripeClient",
                    "settings": {"connections": connections},
                    "next": "transport-out",
                },
                {
                    "name": "transport-out",
                    "type": "TcpConnector",
                    "settings": {"address": "server.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "server",
            "nodes": [
                {
                    "name": "listen",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "stripe-server",
                },
                server,
                {
                    "name": "service",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 8080},
                },
            ],
        },
        "pairs": [{"client_node": "stripe-client", "server_node": "stripe-server"}],
    }


def _bgp_pair_request(client_password: str | None, server_password: str | None) -> dict:
    client_settings = {}
    server_settings = {}
    if client_password is not None:
        client_settings["password"] = client_password
    if server_password is not None:
        server_settings["password"] = server_password
    return {
        "client_config": {
            "name": "client",
            "nodes": [
                {
                    "name": "listen",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "bgp-client",
                },
                {
                    "name": "bgp-client",
                    "type": "Bgp4Client",
                    "settings": client_settings,
                    "next": "transport-out",
                },
                {
                    "name": "transport-out",
                    "type": "TcpConnector",
                    "settings": {"address": "server.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "server",
            "nodes": [
                {
                    "name": "listen",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "bgp-server",
                },
                {
                    "name": "bgp-server",
                    "type": "Bgp4Server",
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
        "pairs": [{"client_node": "bgp-client", "server_node": "bgp-server"}],
    }


def test_connection_stripe_pair_is_registered_and_accepts_client_count_within_server_cap() -> None:
    assert CLIENT_SERVER_PAIRS["ConnectionStripeClient"] == "ConnectionStripeServer"
    equal_to_cap = validate_config_pair(_stripe_pair_request(4, {"max-connections": 4}))
    default_server_cap = validate_config_pair(_stripe_pair_request(4, None))

    assert equal_to_cap["valid"] is True
    assert default_server_cap["valid"] is True
    assert "client connection count does not exceed server max-connections" in equal_to_cap["pair_checks"][0]["checks"]


def test_connection_stripe_pair_rejects_client_count_above_server_cap() -> None:
    result = validate_config_pair(_stripe_pair_request(8, {"max-connections": 4}))

    assert result["valid"] is False
    assert any("must not exceed" in item["message"] for item in result["errors"])


def test_bgp4_client_server_pair_discloses_password_is_inert() -> None:
    assert CLIENT_SERVER_PAIRS["Bgp4Client"] == "Bgp4Server"
    result = validate_config_pair(_bgp_pair_request("client-legacy", "different-server-value"))

    assert result["valid"] is True
    assert any("ignored" in item["message"] and "authentication" in item["message"] for item in result["warnings"])
