from waterwall_manager.node_schema_service import get_node_schema, validate_node_config


def _node(node_type: str, *, settings: dict | None = None, next_name: str | None = "next") -> dict:
    item = {"name": node_type.lower(), "type": node_type}
    if settings is not None:
        item["settings"] = settings
    if next_name is not None:
        item["next"] = next_name
    return item


def test_synreply_schema_defaults_and_ipv4_source_rules() -> None:
    minimal = validate_node_config("SynReply", _node("SynReply"))
    configured = validate_node_config(
        "SynReply",
        _node("SynReply", settings={"reply-source-ip": "192.0.2.20", "ttl": 48, "fake-checksum": True}),
    )
    multicast = validate_node_config(
        "SynReply",
        _node("SynReply", settings={"reply-source-ip": "203.0.113.20"}),
    )
    unknown = validate_node_config(
        "SynReply",
        _node("SynReply", settings={"payload-protocol": "tcp"}),
    )

    assert minimal["valid"] is True
    assert configured["valid"] is True
    assert multicast["valid"] is False
    assert unknown["valid"] is False
    assert any("unicast IPv4" in item["message"] for item in multicast["errors"])
    assert "documentation_version" not in get_node_schema("SynReply")["x-waterwall"]


def test_hint_input_schemas_accept_empty_settings_and_reject_fields() -> None:
    for node_type in ("HintConnectionIN", "HintPacketIN"):
        omitted = validate_node_config(node_type, _node(node_type, next_name="sink"))
        empty = validate_node_config(node_type, _node(node_type, settings={}, next_name="sink"))
        with_setting = validate_node_config(
            node_type,
            _node(node_type, settings={"mode": "packet"}, next_name="sink"),
        )

        assert omitted["valid"] is True
        assert empty["valid"] is True
        assert with_setting["valid"] is False
        assert get_node_schema(node_type)["x-waterwall"]["profile_hint"] is True


def test_logger_tunnel_requires_mode_and_accepts_documented_options() -> None:
    valid = validate_node_config(
        "LoggerTunnel",
        {
            "type": "LoggerTunnel",
            "settings": {"mode": "file", "output-mode": "per-payload"},
            "next": "sink",
        },
    )
    missing_mode = validate_node_config(
        "LoggerTunnel",
        {"type": "LoggerTunnel", "settings": {}, "next": "sink"},
    )
    bad_mode = validate_node_config(
        "LoggerTunnel",
        {"type": "LoggerTunnel", "settings": {"mode": "stdout"}, "next": "sink"},
    )

    assert valid["valid"] is True
    assert missing_mode["valid"] is False
    assert bad_mode["valid"] is False
    assert get_node_schema("LoggerTunnel")["x-waterwall"]["documentation_version"] == 153


def test_packet_generator_requires_ports_only_for_tcp_udp_or_all() -> None:
    base = {
        "source-ipv4-range": ["192.0.2.0/24", "198.51.100.0/25"],
        "dest-ipv4": "203.0.113.20",
        "duration-ms": 5000,
    }
    icmp = validate_node_config(
        "PacketGenerator",
        _node("PacketGenerator", settings={**base, "protocol-number": "ICMP"}),
    )
    tcp_without_ports = validate_node_config(
        "PacketGenerator",
        _node("PacketGenerator", settings={**base, "protocol-number": "TCP"}),
    )
    tcp_with_ports = validate_node_config(
        "PacketGenerator",
        _node(
            "PacketGenerator",
            settings={**base, "protocol-number": "TCP", "src-port": 40123, "dest-port": 40234},
        ),
    )
    assert icmp["valid"] is True
    assert tcp_without_ports["valid"] is False
    assert tcp_with_ports["valid"] is True


def test_packet_generator_ipv4_cidr_semantics_and_bounds() -> None:
    invalid_cidr = validate_node_config(
        "PacketGenerator",
        _node(
            "PacketGenerator",
            settings={
                "source-ipv4-range": ["2001:db8::/32"],
                "dest-ipv4": "203.0.113.20",
                "protocol-number": "ICMP",
                "duration-ms": 1000,
            },
        ),
    )
    invalid_destination = validate_node_config(
        "PacketGenerator",
        _node(
            "PacketGenerator",
            settings={
                "source-ipv4-range": "not-a-cidr",
                "dest-ipv4": "999.1.1.1",
                "protocol-number": "ICMP",
                "duration-ms": 0,
            },
        ),
    )

    bare_ipv4_not_cidr = validate_node_config(
        "PacketGenerator",
        _node(
            "PacketGenerator",
            settings={
                "source-ipv4-range": "192.0.2.10",
                "dest-ipv4": "203.0.113.20",
                "protocol-number": "ICMP",
                "duration-ms": 1000,
            },
        ),
    )
    assert invalid_cidr["valid"] is False
    assert invalid_destination["valid"] is False
    assert bare_ipv4_not_cidr["valid"] is False
    assert get_node_schema("PacketGenerator")["x-waterwall"]["documentation_version"] == 155


def test_packet_stream_bridge_schemas_accept_documented_options() -> None:
    packet_to_stream = validate_node_config(
        "PacketsToStream",
        _node(
            "PacketsToStream",
            settings={
                "protocol": "tcp",
                "sensitive-mode": True,
                "interval-ms": 50,
                "tolerance-ms": 150,
                "packet-validation-level": "hard",
            },
        ),
    )
    stream_to_packet = validate_node_config(
        "StreamToPackets",
        _node(
            "StreamToPackets",
            settings={"sensitive-mode": True, "packet-validation-level": "loose"},
        ),
    )

    assert packet_to_stream["valid"] is True
    assert stream_to_packet["valid"] is True
    assert get_node_schema("PacketsToStream")["x-waterwall"]["documentation_version"] == 153
    assert get_node_schema("StreamToPackets")["x-waterwall"]["documentation_version"] == 153


def test_packet_stream_bridge_schemas_reject_invalid_protocol_validation_and_timers() -> None:
    invalid_packet_to_stream = validate_node_config(
        "PacketsToStream",
        _node(
            "PacketsToStream",
            settings={"protocol": "icmp", "interval-ms": 0, "packet-validation-level": "strict"},
        ),
    )
    invalid_stream_to_packet = validate_node_config(
        "StreamToPackets",
        _node("StreamToPackets", settings={"packet-validation-level": "strict"}),
    )

    assert invalid_packet_to_stream["valid"] is False
    assert invalid_stream_to_packet["valid"] is False
