from waterwall_manager.pair_validator import CLIENT_SERVER_PAIRS, validate_config_pair


def _packet_stream_pair(packet_sensitive: bool, stream_sensitive: bool) -> dict:
    return {
        "client_config": {
            "name": "packet-client",
            "nodes": [
                {
                    "name": "generator",
                    "type": "PacketGenerator",
                    "settings": {
                        "source-ipv4-range": "192.0.2.0/24",
                        "dest-ipv4": "198.51.100.10",
                        "protocol-number": "ICMP",
                        "duration-ms": 1000,
                    },
                    "next": "packets-out",
                },
                {
                    "name": "packets-out",
                    "type": "PacketsToStream",
                    "settings": {"sensitive-mode": packet_sensitive},
                    "next": "tcp-out",
                },
                {
                    "name": "tcp-out",
                    "type": "TcpConnector",
                    "settings": {"address": "example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "stream-server",
            "nodes": [
                {
                    "name": "tcp-in",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "packets-in",
                },
                {
                    "name": "packets-in",
                    "type": "StreamToPackets",
                    "settings": {"sensitive-mode": stream_sensitive},
                    "next": "sink",
                },
                {
                    "name": "sink",
                    "type": "BlackHole",
                    "settings": {"mode": "passive"},
                },
            ],
        },
        "pairs": [{"client_node": "packets-out", "server_node": "packets-in"}],
    }


def test_packet_stream_pair_is_registered_and_accepts_matching_heartbeat_mode() -> None:
    assert CLIENT_SERVER_PAIRS["PacketsToStream"] == "StreamToPackets"
    result = validate_config_pair(_packet_stream_pair(False, False))

    assert result["valid"] is True
    assert "shared sensitive-mode heartbeat enablement" in result["pair_checks"][0]["checks"]


def test_packet_stream_pair_rejects_mismatched_heartbeat_mode() -> None:
    result = validate_config_pair(_packet_stream_pair(True, False))

    assert result["valid"] is False
    assert any("must agree on sensitive-mode" in item["message"] for item in result["errors"])
