from waterwall_manager.node_schema_service import get_node_schema, validate_node_config


def _node(node_type: str, *, settings: dict | None = None, next_name: str | None = "next") -> dict:
    item = {"name": node_type.lower(), "type": node_type}
    if settings is not None:
        item["settings"] = settings
    if next_name is not None:
        item["next"] = next_name
    return item


def test_speedtest_client_defaults_and_documented_tcp_udp_modes() -> None:
    omitted = validate_node_config("SpeedTestClient", _node("SpeedTestClient"))
    empty = validate_node_config("SpeedTestClient", _node("SpeedTestClient", settings={}))
    tcp = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"mode": "TCP", "direction": "bidirectional", "payload-size": 16777216}),
    )
    udp = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"mode": "UDP", "direction": "receive", "payload-size": 64952}),
    )

    assert omitted["valid"] is True
    assert empty["valid"] is True
    assert tcp["valid"] is True
    assert udp["valid"] is True
    assert get_node_schema("SpeedTestClient")["x-waterwall"]["documentation_version"] == 153


def test_speedtest_client_rejects_bad_directions_and_udp_payload_over_maximum() -> None:
    bad_direction = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"direction": "duplex"}),
    )
    too_large_udp = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"mode": "udp", "payload-size": 64953}),
    )
    zero_duration = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"duration-ms": 0}),
    )

    assert bad_direction["valid"] is False
    assert too_large_udp["valid"] is False
    assert zero_duration["valid"] is False


def test_speedtest_client_timeout_must_exceed_warmup_and_duration() -> None:
    valid_explicit = validate_node_config(
        "SpeedTestClient",
        _node(
            "SpeedTestClient",
            settings={"duration-ms": 5000, "warmup-ms": 1000, "timeout-ms": 36001},
        ),
    )
    equal_sum = validate_node_config(
        "SpeedTestClient",
        _node(
            "SpeedTestClient",
            settings={"duration-ms": 5000, "warmup-ms": 1000, "timeout-ms": 6000},
        ),
    )
    default_overflow = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"duration-ms": 2147483647}),
    )

    assert valid_explicit["valid"] is True
    assert equal_sum["valid"] is False
    assert default_overflow["valid"] is False
    assert any("must be greater" in item["message"] for item in equal_sum["errors"])


def test_speedtest_client_allows_only_one_finite_uint64_pacing_rate() -> None:
    tcp_rate = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"target-bits-per-sec": 0}),
    )
    udp_rate = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"udp-target-bits-per-sec": 10000000}),
    )
    mbps = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"target-megabits-per-sec": 2.5}),
    )
    multiple = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"target-bits-per-sec": 1, "target-megabits-per-sec": 1}),
    )
    overflow = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"target-bits-per-sec": float(2**64)}),
    )
    negative = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"target-megabits-per-sec": -1}),
    )

    assert tcp_rate["valid"] is True
    assert udp_rate["valid"] is True
    assert mbps["valid"] is True
    assert multiple["valid"] is False
    assert overflow["valid"] is False
    assert negative["valid"] is False


def test_speedtest_server_is_terminal_and_accepts_documented_settings() -> None:
    omitted = validate_node_config("SpeedTestServer", _node("SpeedTestServer", next_name=None))
    configured = validate_node_config(
        "SpeedTestServer",
        _node(
            "SpeedTestServer",
            next_name=None,
            settings={"report-interval-ms": 100, "json-summary": True, "quiet": True},
        ),
    )
    with_next = validate_node_config("SpeedTestServer", _node("SpeedTestServer"))

    assert omitted["valid"] is True
    assert configured["valid"] is True
    assert with_next["valid"] is False
    assert get_node_schema("SpeedTestServer")["x-waterwall"]["documentation_version"] == 153


def test_tcp_udp_connector_requires_exactly_one_shared_destination_style() -> None:
    single = validate_node_config(
        "TcpUdpConnector",
        _node("TcpUdpConnector", settings={"address": "example.net", "port": 443}, next_name=None),
    )
    weighted = validate_node_config(
        "TcpUdpConnector",
        _node(
            "TcpUdpConnector",
            settings={"addresses": [{"address": "example.net", "port": 443, "weight": 2}]},
            next_name=None,
        ),
    )
    legacy_spelling = validate_node_config(
        "TcpUdpConnector",
        _node(
            "TcpUdpConnector",
            settings={"adresses": [{"address": "example.net", "port": 443, "weight": 1}]},
            next_name=None,
        ),
    )
    empty = validate_node_config("TcpUdpConnector", _node("TcpUdpConnector", settings={}, next_name=None))
    mixed = validate_node_config(
        "TcpUdpConnector",
        _node(
            "TcpUdpConnector",
            settings={"address": "example.net", "port": 443, "addresses": [{"address": "other.net", "port": 443, "weight": 1}]},
            next_name=None,
        ),
    )

    assert single["valid"] is True
    assert weighted["valid"] is True
    assert legacy_spelling["valid"] is True
    assert empty["valid"] is False
    assert mixed["valid"] is False


def test_tcp_udp_connector_rejects_udp_only_random_port_syntax() -> None:
    random_port = validate_node_config(
        "TcpUdpConnector",
        _node("TcpUdpConnector", settings={"address": "example.net", "port": "random(1000,2000)"}, next_name=None),
    )
    context_port = validate_node_config(
        "TcpUdpConnector",
        _node("TcpUdpConnector", settings={"address": "example.net", "port": "dest_context->port"}, next_name=None),
    )

    assert random_port["valid"] is False
    assert context_port["valid"] is True


def test_tcp_udp_connector_dns_policy_modes_and_numeric_servers() -> None:
    native = validate_node_config(
        "TcpUdpConnector",
        _node("TcpUdpConnector", settings={"address": "example.net", "port": 443, "dns-behaviour": {"resolve": True}}, next_name=None),
    )
    disabled = validate_node_config(
        "TcpUdpConnector",
        _node("TcpUdpConnector", settings={"address": "example.net", "port": 443, "dns-behaviour": {"resolve": False}}, next_name=None),
    )
    direct = validate_node_config(
        "TcpUdpConnector",
        _node(
            "TcpUdpConnector",
            settings={"address": "example.net", "port": 443, "dns-behaviour": {"resolve": True, "mode": "direct", "servers": ["192.0.2.53:53", "[2001:db8::53]:5353"]}},
            next_name=None,
        ),
    )
    chain = validate_node_config(
        "TcpUdpConnector",
        _node(
            "TcpUdpConnector",
            settings={"address": "example.net", "port": 443, "dns-behaviour": {"resolve": True, "mode": "chain", "servers": ["203.0.113.53"], "dns-next": "dns-branch"}},
            next_name=None,
        ),
    )
    no_chain_entry = validate_node_config(
        "TcpUdpConnector",
        _node(
            "TcpUdpConnector",
            settings={"address": "example.net", "port": 443, "dns-behaviour": {"resolve": True, "mode": "chain", "servers": ["203.0.113.53"]}},
            next_name=None,
        ),
    )
    hostname_dns = validate_node_config(
        "TcpUdpConnector",
        _node(
            "TcpUdpConnector",
            settings={"address": "example.net", "port": 443, "dns-behaviour": {"resolve": True, "mode": "direct", "servers": ["dns.example.net"]}},
            next_name=None,
        ),
    )
    self_dns = validate_node_config(
        "TcpUdpConnector",
        _node(
            "TcpUdpConnector",
            settings={"address": "example.net", "port": 443, "dns-behaviour": {"resolve": True, "mode": "chain", "servers": ["192.0.2.53"], "dns-next": "tcpudpconnector"}},
            next_name=None,
        ),
    )

    assert native["valid"] is True
    assert disabled["valid"] is True
    assert direct["valid"] is True
    assert chain["valid"] is True
    assert no_chain_entry["valid"] is False
    long_port_dns = validate_node_config(
        "TcpUdpConnector",
        _node(
            "TcpUdpConnector",
            settings={
                "address": "example.net",
                "port": 443,
                "dns-behaviour": {
                    "resolve": True,
                    "mode": "direct",
                    "servers": ["192.0.2.53:" + "9" * 100],
                },
            },
            next_name=None,
        ),
    )
    assert hostname_dns["valid"] is False
    assert self_dns["valid"] is False
    assert long_port_dns["valid"] is False


def test_tcp_udp_listener_requires_address_and_exact_port_definition() -> None:
    single = validate_node_config(
        "TcpUdpListener",
        _node("TcpUdpListener", settings={"address": "0.0.0.0", "port": 443}),
    )
    port_list = validate_node_config(
        "TcpUdpListener",
        _node("TcpUdpListener", settings={"address": "0.0.0.0", "port": [443, 8443]}),
    )
    port_range = validate_node_config(
        "TcpUdpListener",
        _node("TcpUdpListener", settings={"address": "0.0.0.0", "port-range": [40000, 40100]}),
    )
    no_port = validate_node_config(
        "TcpUdpListener",
        _node("TcpUdpListener", settings={"address": "0.0.0.0"}),
    )
    both = validate_node_config(
        "TcpUdpListener",
        _node("TcpUdpListener", settings={"address": "0.0.0.0", "port": 443, "port-range": [40000, 40100]}),
    )
    reversed_range = validate_node_config(
        "TcpUdpListener",
        _node("TcpUdpListener", settings={"address": "0.0.0.0", "port-range": [40100, 40000]}),
    )

    assert single["valid"] is True
    assert port_list["valid"] is True
    assert port_range["valid"] is True
    assert no_port["valid"] is False
    assert both["valid"] is False
    assert reversed_range["valid"] is False


def test_tcp_udp_wrapper_schemas_preserve_source_metadata_and_runtime_gate() -> None:
    assert get_node_schema("TcpUdpConnector")["x-waterwall"]["documentation_version"] == 157
    assert get_node_schema("TcpUdpListener")["x-waterwall"]["documentation_version"] == 157
    client_meta = get_node_schema("SpeedTestClient")["x-waterwall"]
    assert client_meta["layer_group_next_node"] == "kNodeLayer4Stream (TCP) or kNodeLayer4Datagram (UDP)"
    assert get_node_schema("SpeedTestClient")["properties"]["settings"]["properties"]["target-bits-per-sec"]["default"] == 0
    assert get_node_schema("SpeedTestClient")["properties"]["settings"]["properties"]["udp-target-bits-per-sec"]["default"] == 10000000
