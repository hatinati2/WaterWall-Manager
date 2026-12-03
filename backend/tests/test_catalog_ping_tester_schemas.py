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



def test_tester_client_accepts_explicit_false_and_zero_values_and_stream_options() -> None:
    explicit_defaults = validate_node_config(
        "TesterClient",
        _node(
            "TesterClient",
            settings={
                "packet-start-immediately": False,
                "packet-start-delay-ms": 0,
                "packet-stateless": False,
            },
        ),
    )
    packet_options = validate_node_config(
        "TesterClient",
        _node(
            "TesterClient",
            settings={
                "packet-mode": True,
                "allow-early-response": True,
                "split-payload-delay-ms": 0,
                "split-payload-burst": 2,
            },
        ),
    )
    assert explicit_defaults["valid"] is True
    assert packet_options["valid"] is True


def test_tester_packet_ipv4_transport_derives_protocol_when_omitted() -> None:
    valid_derived = validate_node_config(
        "TesterClient",
        _node(
            "TesterClient",
            settings={
                "packet-mode": True,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                },
            },
        ),
    )
    invalid_explicit = validate_node_config(
        "TesterServer",
        _node(
            "TesterServer",
            settings={
                "packet-mode": True,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                    "protocol": 6,
                },
            },
        ),
    )
    assert valid_derived["valid"] is True
    assert invalid_explicit["valid"] is False


def test_tester_ipv4_minimum_size_and_destination_domain_byte_limit() -> None:
    too_small_udp = validate_node_config(
        "TesterClient",
        _node(
            "TesterClient",
            settings={
                "packet-mode": True,
                "max-payload-size": 28,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                },
            },
        ),
    )
    sufficient_udp = validate_node_config(
        "TesterServer",
        _node(
            "TesterServer",
            settings={
                "packet-mode": True,
                "max-payload-size": 29,
                "packet-ipv4": {
                    "source-ip": "198.51.100.10",
                    "dest-ip": "203.0.113.20",
                    "transport": "udp",
                },
            },
        ),
    )
    too_long_domain = validate_node_config(
        "TesterClient",
        _node("TesterClient", settings={"dest-context": {"address": "é" * 128}}),
    )
    assert too_small_udp["valid"] is False
    assert sufficient_udp["valid"] is True
    assert too_long_domain["valid"] is False


def test_ping_code_symbolic_name_must_belong_to_selected_icmp_type() -> None:
    type_specific_valid = validate_node_config(
        "PingClient",
        _node("PingClient", settings={"icmp-type": "destination-unreachable", "icmp-code": "port-unreachable"}),
    )
    code_from_other_type = validate_node_config(
        "PingServer",
        _node("PingServer", settings={"icmp-type": "destination-unreachable", "icmp-code": "no-code"}),
    )
    numeric_code_remains_available = validate_node_config(
        "PingClient",
        _node("PingClient", settings={"icmp-type": "destination-unreachable", "icmp-code": 42}),
    )
    assert type_specific_valid["valid"] is True
    assert code_from_other_type["valid"] is False
    assert numeric_code_remains_available["valid"] is True


def test_disturber_integer_chances_keep_source_semantics_outside_percent_interval() -> None:
    result = validate_node_config(
        "Disturber",
        _node(
            "Disturber",
            settings={
                "chance_payload_loss": -1,
                "chance_payload_duplication": 101,
                "delay_min_ms": -50,
                "delay_max_ms": -100,
            },
        ),
    )
    assert result["valid"] is True


def test_logger_only_validates_settings_relevant_to_selected_mode() -> None:
    log_ignores_file_output_mode = validate_node_config(
        "LoggerTunnel",
        _node("LoggerTunnel", settings={"mode": "log", "output-mode": "not-used-in-log-mode"}),
    )
    file_ignores_log_level = validate_node_config(
        "LoggerTunnel",
        _node("LoggerTunnel", settings={"mode": "file", "level": 99}),
    )
    invalid_active_level = validate_node_config(
        "LoggerTunnel",
        _node("LoggerTunnel", settings={"mode": "log", "level": "verbose"}),
    )
    invalid_active_output = validate_node_config(
        "LoggerTunnel",
        _node("LoggerTunnel", settings={"mode": "file", "output-mode": "append-everything"}),
    )
    assert log_ignores_file_output_mode["valid"] is True
    assert file_ignores_log_level["valid"] is True
    assert invalid_active_level["valid"] is False
    assert invalid_active_output["valid"] is False


def test_keepalive_client_bounds_and_server_no_settings_are_source_aligned() -> None:
    client_at_lower_bounds = validate_node_config(
        "KeepAliveClient",
        _node("KeepAliveClient", settings={"ping-interval": 1, "sensitive-mode": True, "tolerance-ms": 1}),
    )
    invalid_client_interval = validate_node_config(
        "KeepAliveClient",
        _node("KeepAliveClient", settings={"ping-interval": 0}),
    )
    server_with_ignored_extension = validate_node_config(
        "KeepAliveServer",
        _node("KeepAliveServer", settings={"future-ignored-setting": "ignored"}),
    )
    assert client_at_lower_bounds["valid"] is True
    assert invalid_client_interval["valid"] is False
    assert server_with_ignored_extension["valid"] is True
