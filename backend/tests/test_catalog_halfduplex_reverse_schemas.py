from waterwall_manager.node_schema_service import get_node_schema, validate_node_config


def _node(node_type: str, *, next_name: str | None = "next", settings: dict | None = None) -> dict:
    item = {"name": node_type.lower(), "type": node_type}
    if settings is not None:
        item["settings"] = settings
    if next_name is not None:
        item["next"] = next_name
    return item


def test_halfduplex_client_shared_next_and_named_path_modes() -> None:
    shared = validate_node_config("HalfDuplexClient", _node("HalfDuplexClient"))
    named = validate_node_config(
        "HalfDuplexClient",
        _node("HalfDuplexClient", next_name=None, settings={"upload": "up-entry", "download": "down-entry"}),
    )
    missing_download = validate_node_config(
        "HalfDuplexClient",
        _node("HalfDuplexClient", next_name=None, settings={"upload": "up-entry"}),
    )
    mixed_modes = validate_node_config(
        "HalfDuplexClient",
        _node("HalfDuplexClient", settings={"upload": "up-entry", "download": "down-entry"}),
    )
    missing_next = validate_node_config(
        "HalfDuplexClient",
        _node("HalfDuplexClient", next_name=None),
    )

    assert shared["valid"] is True
    assert named["valid"] is True
    assert missing_download["valid"] is False
    assert mixed_modes["valid"] is False
    assert missing_next["valid"] is False


def test_halfduplex_server_primary_and_secondary_modes() -> None:
    primary = validate_node_config("HalfDuplexServer", _node("HalfDuplexServer"))
    secondary = validate_node_config(
        "HalfDuplexServer",
        _node("HalfDuplexServer", next_name=None, settings={"pair": "primary"}),
    )
    secondary_with_next = validate_node_config(
        "HalfDuplexServer",
        _node("HalfDuplexServer", settings={"pair": "primary"}),
    )
    missing_primary_next = validate_node_config(
        "HalfDuplexServer",
        _node("HalfDuplexServer", next_name=None),
    )

    assert primary["valid"] is True
    assert secondary["valid"] is True
    assert secondary_with_next["valid"] is False
    assert missing_primary_next["valid"] is False


def test_halfduplex_schemas_preserve_documented_pair_metadata() -> None:
    client = get_node_schema("HalfDuplexClient")
    server = get_node_schema("HalfDuplexServer")

    assert client["x-waterwall"]["documentation_version"] == 163
    assert client["x-waterwall"]["paired_node"] == "HalfDuplexServer"
    assert client["x-waterwall"]["required_padding_left"] == 17
    assert server["x-waterwall"]["documentation_version"] == 156
    assert server["x-waterwall"]["paired_node"] == "HalfDuplexClient"


def test_bridge_supports_terminal_and_continuing_reverse_branches() -> None:
    terminal = validate_node_config(
        "Bridge",
        {"name": "bridge-users", "type": "Bridge", "settings": {"pair": "bridge-reverse"}},
    )
    continuing = validate_node_config(
        "Bridge",
        {
            "name": "bridge-reverse",
            "type": "Bridge",
            "settings": {"pair": "bridge-users"},
            "next": "reverse-client",
        },
    )

    assert terminal["valid"] is True
    assert continuing["valid"] is True


def test_reverse_client_optional_settings_and_bounds() -> None:
    minimal = validate_node_config("ReverseClient", _node("ReverseClient"))
    configured = validate_node_config(
        "ReverseClient",
        _node(
            "ReverseClient",
            settings={
                "minimum-unused": 8,
                "reverse-secret-length": 1024,
                "reverse-secret": "shared-secret",
            },
        ),
    )
    zero_pool = validate_node_config(
        "ReverseClient",
        _node("ReverseClient", settings={"minimum-unused": 0}),
    )
    non_ascii_secret = validate_node_config(
        "ReverseClient",
        _node("ReverseClient", settings={"reverse-secret": "secret-ä"}),
    )

    assert minimal["valid"] is True
    assert configured["valid"] is True
    assert zero_pool["valid"] is False
    assert non_ascii_secret["valid"] is False
    assert get_node_schema("ReverseClient")["x-waterwall"]["documentation_version"] == 156


def test_reverse_server_activation_settings_and_minimum_maximum_semantics() -> None:
    minimal = validate_node_config("ReverseServer", _node("ReverseServer"))
    configured = validate_node_config(
        "ReverseServer",
        _node(
            "ReverseServer",
            settings={
                "activation-min-size": 128,
                "activation-max-size": 2048,
                "reverse-secret-length": 640,
                "reverse-secret": "shared-secret",
            },
        ),
    )
    reversed_bounds = validate_node_config(
        "ReverseServer",
        _node(
            "ReverseServer",
            settings={"activation-min-size": 2048, "activation-max-size": 128},
        ),
    )
    out_of_range = validate_node_config(
        "ReverseServer",
        _node("ReverseServer", settings={"activation-min-size": 3}),
    )
    non_ascii_secret = validate_node_config(
        "ReverseServer",
        _node("ReverseServer", settings={"reverse-secret": "secret-ä"}),
    )

    assert minimal["valid"] is True
    assert configured["valid"] is True
    assert reversed_bounds["valid"] is False
    assert out_of_range["valid"] is False
    assert non_ascii_secret["valid"] is False
    assert get_node_schema("ReverseServer")["x-waterwall"]["documentation_version"] == 158
