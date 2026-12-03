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


def test_connection_stripe_client_requires_connection_count_and_accepts_defaults() -> None:
    valid = validate_node_config(
        "ConnectionStripeClient",
        _node("ConnectionStripeClient", settings={"connections": 4}),
    )
    missing = validate_node_config("ConnectionStripeClient", _node("ConnectionStripeClient", settings={}))
    bool_value = validate_node_config(
        "ConnectionStripeClient",
        _node("ConnectionStripeClient", settings={"connections": True}),
    )
    over_limit = validate_node_config(
        "ConnectionStripeClient",
        _node("ConnectionStripeClient", settings={"connections": 33}),
    )

    assert valid["valid"] is True
    assert missing["valid"] is False
    assert bool_value["valid"] is False
    assert over_limit["valid"] is False
    assert "documentation_version" not in get_node_schema("ConnectionStripeClient")["x-waterwall"]


def test_connection_stripe_server_allows_omitted_settings_and_checks_bounds() -> None:
    omitted = validate_node_config("ConnectionStripeServer", _node("ConnectionStripeServer"))
    empty = validate_node_config("ConnectionStripeServer", _node("ConnectionStripeServer", settings={}))
    configured = validate_node_config(
        "ConnectionStripeServer",
        _node(
            "ConnectionStripeServer",
            settings={
                "max-connections": 16,
                "receive-window-bytes": 16777216,
                "max-buffered-bytes": 67108864,
                "setup-timeout-ms": 600000,
                "drain-timeout-ms": 1,
                "max-sessions": 65536,
                "max-pending-connections": 65536,
            },
        ),
    )
    invalid = validate_node_config(
        "ConnectionStripeServer",
        _node("ConnectionStripeServer", settings={"max-connections": 0}),
    )

    assert omitted["valid"] is True
    assert empty["valid"] is True
    assert configured["valid"] is True
    assert invalid["valid"] is False
    assert "documentation_version" not in get_node_schema("ConnectionStripeServer")["x-waterwall"]


def test_connection_stripe_schemas_reject_unknown_settings_and_non_integer_values() -> None:
    unknown_client = validate_node_config(
        "ConnectionStripeClient",
        _node("ConnectionStripeClient", settings={"connections": 2, "unknown": 1}),
    )
    string_timeout = validate_node_config(
        "ConnectionStripeServer",
        _node("ConnectionStripeServer", settings={"setup-timeout-ms": "1000"}),
    )
    fraction_window = validate_node_config(
        "ConnectionStripeClient",
        _node("ConnectionStripeClient", settings={"connections": 2, "receive-window-bytes": 1.5}),
    )

    assert unknown_client["valid"] is False
    assert string_timeout["valid"] is False
    assert fraction_window["valid"] is False


def test_bgp4_server_schema_models_ignored_compatibility_password() -> None:
    empty = validate_node_config("Bgp4Server", _node("Bgp4Server", settings={}))
    password = validate_node_config(
        "Bgp4Server",
        _node("Bgp4Server", settings={"password": "legacy-compatible-value"}),
    )
    invalid_password = validate_node_config(
        "Bgp4Server",
        _node("Bgp4Server", settings={"password": 123}),
    )

    assert empty["valid"] is True
    assert password["valid"] is True
    assert invalid_password["valid"] is False
    assert get_node_schema("Bgp4Server")["x-waterwall"]["documentation_version"] == 154
    assert "ignored" in get_node_schema("Bgp4Server")["properties"]["settings"]["properties"]["password"]["description"]
