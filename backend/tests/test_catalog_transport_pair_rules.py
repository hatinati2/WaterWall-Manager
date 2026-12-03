from waterwall_manager.pair_validator import CLIENT_SERVER_PAIRS, validate_config_pair


def _obfuscator_pair_request(client_settings: dict, server_settings: dict) -> dict:
    return {
        "client_config": {
            "name": "client",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "obfuscator-out",
                },
                {
                    "name": "obfuscator-out",
                    "type": "ObfuscatorClient",
                    "settings": client_settings,
                    "next": "relay",
                },
                {
                    "name": "relay",
                    "type": "TcpConnector",
                    "settings": {"address": "example.net", "port": 443},
                },
            ],
        },
        "server_config": {
            "name": "server",
            "nodes": [
                {
                    "name": "entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 443},
                    "next": "obfuscator-in",
                },
                {
                    "name": "obfuscator-in",
                    "type": "ObfuscatorServer",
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
        "pairs": [{"client_node": "obfuscator-out", "server_node": "obfuscator-in"}],
    }


def test_catalog_transport_pairs_are_registered() -> None:
    assert CLIENT_SERVER_PAIRS["EnetClient"] == "EnetServer"
    assert CLIENT_SERVER_PAIRS["GnsClient"] == "GnsServer"
    assert CLIENT_SERVER_PAIRS["ObfuscatorClient"] == "ObfuscatorServer"


def test_obfuscator_pair_compares_effective_xor_byte_and_defaults() -> None:
    result = validate_config_pair(
        _obfuscator_pair_request(
            {"method": "xor", "xor_key": 90, "skip": "ipv4", "tls_record_header": True},
            {"method": "xor", "xor_key": 346, "skip": "ipv4", "tls_header": True},
        )
    )

    assert result["valid"] is True
    assert "byte-normalized XOR key" in result["pair_checks"][0]["checks"]


def test_obfuscator_pair_rejects_mismatched_shared_transform_settings() -> None:
    result = validate_config_pair(
        _obfuscator_pair_request(
            {"method": "xor", "xor_key": 90, "skip": "ipv4", "tls_record_header": True},
            {"method": "xor", "xor_key": 91, "skip": "transport", "tls_record_header": False},
        )
    )

    assert result["valid"] is False
    paths = {item["path"] for item in result["errors"]}
    assert any(path.endswith(".xor_key") for path in paths)
    assert any(path.endswith(".skip") for path in paths)
    assert any(path.endswith(".tls_record_header") for path in paths)
