from __future__ import annotations

from waterwall_manager.node_schema_service import get_node_schema, validate_node_config


def _node(node_type: str, *, next_name: str | None = "next", settings: dict | None = None) -> dict:
    node = {"name": node_type.lower(), "type": node_type}
    if settings is not None:
        node["settings"] = settings
    if next_name is not None:
        node["next"] = next_name
    return node


def test_ping_v4_pair_schemas_accept_documented_symbolic_and_numeric_fields() -> None:
    for node_type in ("PingClient", "PingServer"):
        result = validate_node_config(
            node_type,
            _node(
                node_type,
                settings={
                    "icmp-type": "echo-request",
                    "icmp-code": "no-code",
                    "identifier": "random",
                    "sequence-start": 65535,
                    "send-replies": True,
                },
            ),
        )
        assert result["valid"] is True
        assert result["documentation_version"] == 161
        assert result["runtime_validation_required"] is True


def test_ping_v4_schemas_enforce_strict_allowlist_and_numeric_bounds() -> None:
    invalid_type = validate_node_config(
        "PingClient",
        _node("PingClient", settings={"icmp-type": 256}),
    )
    unknown_setting = validate_node_config(
        "PingServer",
        _node("PingServer", settings={"local-ipv4": "192.0.2.1"}),
    )

    assert invalid_type["valid"] is False
    assert unknown_setting["valid"] is False


def test_ping6_direct_mode_defaults_and_ipv6_in_ipv4_requirements() -> None:
    for node_type in ("Ping6Client", "Ping6Server"):
        direct = validate_node_config(node_type, _node(node_type))
        encapsulated = validate_node_config(
            node_type,
            _node(
                node_type,
                settings={
                    "mode": "ipv6-in-ipv4",
                    "local-ipv6": "2001:db8::1",
                    "peer-ipv6": "2001:db8::2",
                },
            ),
        )
        missing_endpoint = validate_node_config(
            node_type,
            _node(node_type, settings={"mode": "ipv6-in-ipv4", "local-ipv6": "2001:db8::1"}),
        )

        assert direct["valid"] is True
        assert encapsulated["valid"] is True
        assert missing_endpoint["valid"] is False
        assert get_node_schema(node_type)["x-waterwall"]["documentation_version"] == 4


def test_ping6_direct_mode_forbids_inner_addresses_and_checks_ipv6_format() -> None:
    direct_with_inner = validate_node_config(
        "Ping6Client",
        _node("Ping6Client", settings={"local-ipv6": "2001:db8::1"}),
    )
    invalid_literal = validate_node_config(
        "Ping6Server",
        _node(
            "Ping6Server",
            settings={
                "mode": "ipv6-in-ipv4",
                "local-ipv6": "not-an-ip",
                "peer-ipv6": "2001:db8::2",
            },
        ),
    )
    bracketed_literal = validate_node_config(
        "Ping6Client",
        _node(
            "Ping6Client",
            settings={
                "mode": "ipv6-in-ipv4",
                "local-ipv6": "[2001:db8::1]",
                "peer-ipv6": "2001:db8::2",
            },
        ),
    )

    assert direct_with_inner["valid"] is False
    assert invalid_literal["valid"] is False
    assert bracketed_literal["valid"] is False


def test_tester_client_stream_and_packet_mode_schemas() -> None:
    stream = validate_node_config("TesterClient", _node("TesterClient"))
    packet = validate_node_config(
        "TesterClient",
        _node(
            "TesterClient",
            settings={
                "packet-mode": True,
                "packet-start-immediately": True,
                "packet-start-delay-ms": 25,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                    "protocol": 17,
                    "ttl": 64,
                    "worker-affine-flow": True,
                },
            },
        ),
    )

    assert stream["valid"] is True
    assert packet["valid"] is True


def test_tester_client_mode_constraints_follow_create_parser_guards() -> None:
    stateless_without_packet_mode = validate_node_config(
        "TesterClient",
        _node("TesterClient", settings={"packet-stateless": True}),
    )
    stateless_with_zero_cap = validate_node_config(
        "TesterClient",
        _node("TesterClient", settings={"packet-mode": True, "packet-stateless": True, "max-payload-size": 0}),
    )
    stateless_with_positive_cap = validate_node_config(
        "TesterClient",
        _node("TesterClient", settings={"packet-mode": True, "packet-stateless": True, "max-payload-size": 1}),
    )
    bad_worker_affinity = validate_node_config(
        "TesterClient",
        _node(
            "TesterClient",
            settings={
                "packet-mode": True,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "raw",
                    "worker-affine-flow": True,
                },
            },
        ),
    )

    assert stateless_without_packet_mode["valid"] is False
    assert stateless_with_zero_cap["valid"] is True
    assert stateless_with_positive_cap["valid"] is False
    assert bad_worker_affinity["valid"] is False


def test_tester_server_next_is_only_valid_in_packet_mode() -> None:
    stream_without_next = validate_node_config("TesterServer", _node("TesterServer", next_name=None))
    stream_with_next = validate_node_config("TesterServer", _node("TesterServer"))
    packet_with_next = validate_node_config(
        "TesterServer",
        _node("TesterServer", settings={"packet-mode": True}),
    )
    next_without_settings = validate_node_config(
        "TesterServer",
        {"name": "tester-server", "type": "TesterServer", "next": "branch"},
    )

    assert stream_without_next["valid"] is True
    assert stream_with_next["valid"] is False
    assert packet_with_next["valid"] is True
    assert next_without_settings["valid"] is False
