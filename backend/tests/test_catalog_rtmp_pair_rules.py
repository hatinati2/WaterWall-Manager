from waterwall_manager.pair_validator import CLIENT_SERVER_PAIRS, validate_config_pair


def _rtmp_pair_request(client_app: str = "waterwall", server_app: str = "waterwall",
                       client_stream: str = "tunnel", server_stream: str = "tunnel") -> dict:
    return {
        "client_config": {
            "name": "client",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1935},
                    "next": "rtmp-out",
                },
                {
                    "name": "rtmp-out",
                    "type": "RtmpClient",
                    "settings": {
                        "tc-url": "rtmps://tunnel.example.net:443/waterwall",
                        "app": client_app,
                        "stream": client_stream,
                    },
                    "next": "relay",
                },
                {
                    "name": "relay",
                    "type": "TcpConnector",
                    "settings": {"address": "tunnel.example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "server",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 1935},
                    "next": "rtmp-in",
                },
                {
                    "name": "rtmp-in",
                    "type": "RtmpServer",
                    "settings": {"app": server_app, "stream": server_stream},
                    "next": "service",
                },
                {
                    "name": "service",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 8080},
                },
            ],
        },
        "pairs": [{"client_node": "rtmp-out", "server_node": "rtmp-in"}],
    }


def test_rtmp_client_server_pair_is_registered_and_accepts_shared_defaults() -> None:
    assert CLIENT_SERVER_PAIRS["RtmpClient"] == "RtmpServer"
    result = validate_config_pair(_rtmp_pair_request())

    assert result["valid"] is True
    assert "shared RTMP application name" in result["pair_checks"][0]["checks"]
    assert "shared RTMP stream name" in result["pair_checks"][0]["checks"]


def test_rtmp_pair_rejects_mismatched_application_or_stream_names() -> None:
    result = validate_config_pair(
        _rtmp_pair_request(
            client_app="waterwall-client",
            server_app="waterwall-server",
            client_stream="live-a",
            server_stream="live-b",
        )
    )

    assert result["valid"] is False
    paths = {item["path"] for item in result["errors"]}
    assert any(path.endswith(".app") for path in paths)
    assert any(path.endswith(".stream") for path in paths)
