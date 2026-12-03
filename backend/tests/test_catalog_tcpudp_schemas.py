from waterwall_manager.node_schema_service import get_node_schema, validate_node_config


def _node(node_type: str, *, settings: dict | None = None, next_name: str | None = "next") -> dict:
    item = {"name": node_type.lower(), "type": node_type}
    if settings is not None:
        item["settings"] = settings
    if next_name is not None:
        item["next"] = next_name
    return item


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


def test_tcp_udp_wrapper_schemas_pin_c_source_and_official_docs() -> None:
    connector_meta = get_node_schema("TcpUdpConnector")["x-waterwall"]
    listener_meta = get_node_schema("TcpUdpListener")["x-waterwall"]

    assert connector_meta["documentation_version"] == 157
    assert listener_meta["documentation_version"] == 157
    assert connector_meta["source_commit"] == "9ed31cd11554fdef73b4198413da3baebc951a83"
    assert listener_meta["source_commit"] == "9ed31cd11554fdef73b4198413da3baebc951a83"
    assert any("/TcpConnector/instance/create.c" in url for url in connector_meta["source_files"])
    assert any("/UdpConnector/instance/create.c" in url for url in connector_meta["source_files"])
    assert any("/TcpListener/instance/create.c" in url for url in listener_meta["source_files"])
    assert any("/UdpListener/instance/create.c" in url for url in listener_meta["source_files"])


def test_tcp_udp_connector_source_int_field_limits_are_enforced() -> None:
    too_large_weight = validate_node_config(
        "TcpUdpConnector",
        _node("TcpUdpConnector", settings={"addresses": [{"address": "example.net", "port": 443, "weight": 2147483648}]}, next_name=None),
    )
    too_large_fwmark = validate_node_config(
        "TcpUdpConnector",
        _node("TcpUdpConnector", settings={"address": "example.net", "port": 443, "fwmark": 2147483648}, next_name=None),
    )
    assert too_large_weight["valid"] is False
    assert too_large_fwmark["valid"] is False
