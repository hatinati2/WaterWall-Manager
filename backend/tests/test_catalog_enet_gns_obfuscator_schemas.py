from waterwall_manager.node_schema_service import get_node_schema, validate_node_config


def _node(node_type: str, *, settings: dict | None = None) -> dict:
    item = {
        "name": node_type.lower(),
        "type": node_type,
        "next": "next",
    }
    if settings is not None:
        item["settings"] = settings
    return item


def test_enet_client_and_server_schemas_accept_documented_ranges() -> None:
    for node_type in ("EnetClient", "EnetServer"):
        result = validate_node_config(
            node_type,
            _node(
                node_type,
                settings={
                    "send-mtu": 1500,
                    "no-recv-timeout-ms": 30000,
                    "ping-interval-ms": 10000,
                    "send-buffer-limit": 524288,
                    "receive-buffer-limit": 1048576,
                    "carrier-queue-limit": 256,
                    "close-drain-timeout-ms": 30000,
                    "incoming-bandwidth": 0,
                    "outgoing-bandwidth": 1000000,
                },
            ),
        )
        assert result["valid"] is True
        assert result["runtime_validation_required"] is True
        assert "documentation_version" not in get_node_schema(node_type)["x-waterwall"]


def test_enet_schemas_reject_unknown_settings_and_invalid_ping_timeout_relation() -> None:
    unknown = validate_node_config(
        "EnetClient",
        _node("EnetClient", settings={"unlisted-setting": 1}),
    )
    too_slow_ping = validate_node_config(
        "EnetServer",
        _node(
            "EnetServer",
            settings={"no-recv-timeout-ms": 10000, "ping-interval-ms": 10000},
        ),
    )
    default_ping_with_short_timeout = validate_node_config(
        "EnetClient",
        _node("EnetClient", settings={"no-recv-timeout-ms": 9000}),
    )

    assert unknown["valid"] is False
    assert too_slow_ping["valid"] is False
    assert default_ping_with_short_timeout["valid"] is False
    assert any(item["path"] == "settings.ping-interval-ms" for item in too_slow_ping["errors"])


def test_gns_client_and_server_schemas_accept_documented_ranges() -> None:
    for node_type in ("GnsClient", "GnsServer"):
        minimal = validate_node_config(node_type, _node(node_type))
        configured = validate_node_config(
            node_type,
            _node(
                node_type,
                settings={
                    "send-mtu": 1400,
                    "send-rate": 4194304,
                    "no-recv-timeout-ms": 30000,
                    "timeout-initial-ms": 10000,
                    "send-buffer-limit": 524288,
                    "receive-buffer-limit": 1048576,
                    "carrier-queue-limit": 256,
                    "close-drain-timeout-ms": 30000,
                },
            ),
        )
        assert minimal["valid"] is True
        assert configured["valid"] is True
        assert "documentation_version" not in get_node_schema(node_type)["x-waterwall"]


def test_gns_schemas_enforce_integer_types_and_documented_bounds() -> None:
    invalid_rate = validate_node_config(
        "GnsClient",
        _node("GnsClient", settings={"send-rate": 1000}),
    )
    boolean_mtu = validate_node_config(
        "GnsServer",
        _node("GnsServer", settings={"send-mtu": True}),
    )
    invalid_timeout = validate_node_config(
        "GnsClient",
        _node("GnsClient", settings={"timeout-initial-ms": 0}),
    )

    assert invalid_rate["valid"] is False
    assert boolean_mtu["valid"] is False
    assert invalid_timeout["valid"] is False


def test_obfuscator_schemas_require_xor_settings_and_document_compatibility_alias() -> None:
    for node_type in ("ObfuscatorClient", "ObfuscatorServer"):
        valid = validate_node_config(
            node_type,
            _node(
                node_type,
                settings={
                    "method": "xor",
                    "xor_key": 346,
                    "skip": "transport",
                    "tls_header": True,
                },
            ),
        )
        missing_key = validate_node_config(
            node_type,
            _node(node_type, settings={"method": "xor"}),
        )
        wrong_method = validate_node_config(
            node_type,
            _node(node_type, settings={"method": "aes", "xor_key": 90}),
        )

        assert valid["valid"] is True
        assert missing_key["valid"] is False
        assert wrong_method["valid"] is False
        assert get_node_schema(node_type)["x-waterwall"]["documentation_version"] == 155


def test_obfuscator_schemas_validate_skip_modes_and_header_types() -> None:
    bad_skip = validate_node_config(
        "ObfuscatorClient",
        _node("ObfuscatorClient", settings={"method": "xor", "xor_key": 90, "skip": "udp"}),
    )
    bad_header = validate_node_config(
        "ObfuscatorServer",
        _node("ObfuscatorServer", settings={"method": "xor", "xor_key": 90, "tls_record_header": "true"}),
    )

    assert bad_skip["valid"] is False
    assert bad_header["valid"] is False
