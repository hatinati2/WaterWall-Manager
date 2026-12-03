from waterwall_manager.node_schema_service import get_node_schema, validate_node_config


def _node(node_type: str, *, settings: dict | None = None, next_name: str | None = None) -> dict:
    item = {"name": node_type.lower(), "type": node_type}
    if settings is not None:
        item["settings"] = settings
    if next_name is not None:
        item["next"] = next_name
    return item


def test_apiserver_defaults_clients_and_coupled_resource_budgets() -> None:
    valid = validate_node_config(
        "APIServer",
        _node(
            "APIServer",
            settings={
                "clients": [
                    {
                        "name": "local-agent",
                        "token": "ab" * 32,
                        "allow": [{"config": "core", "node": "api", "operations": ["status.read"]}],
                    }
                ]
            },
        ),
    )
    invalid_memory = validate_node_config(
        "APIServer",
        _node(
            "APIServer",
            settings={
                "clients": [
                    {
                        "name": "local-agent",
                        "token": "ab" * 32,
                        "allow": [{"config": "core", "node": "api", "operations": ["status.read"]}],
                    }
                ],
                "max_line_memory": 1024 * 1024,
            },
        ),
    )
    assert valid["valid"] is True
    assert invalid_memory["valid"] is False
    assert any("max_line_memory" in item["message"] for item in invalid_memory["errors"])


def test_apiserver_rejects_duplicate_client_identity_and_wildcard_permission() -> None:
    duplicate = validate_node_config(
        "APIServer",
        _node(
            "APIServer",
            settings={
                "clients": [
                    {"name": "agent", "token": "aa" * 32, "allow": [{"config": "core", "node": "api", "operations": ["status.read"]}]},
                    {"name": "agent", "token": "bb" * 32, "allow": [{"config": "core", "node": "api", "operations": ["status.read"]}]},
                ]
            },
        ),
    )
    wildcard = validate_node_config(
        "APIServer",
        _node(
            "APIServer",
            settings={
                "clients": [
                    {"name": "agent", "token": "aa" * 32, "allow": [{"config": "*", "node": "api", "operations": ["status.read"]}]}
                ]
            },
        ),
    )
    assert duplicate["valid"] is False
    assert any("must be unique" in item["message"] for item in duplicate["errors"])
    assert wildcard["valid"] is False
    too_long_gateway_name = _node(
        "APIServer",
        settings={
            "clients": [
                {"name": "agent", "token": "cc" * 32, "allow": [{"config": "core", "node": "api", "operations": ["status.read"]}]}
            ]
        },
    )
    too_long_gateway_name["name"] = "g" * 257
    name_result = validate_node_config("APIServer", too_long_gateway_name)
    assert name_result["valid"] is False


def test_authenticationclient_defaults_and_escaped_credential_budget() -> None:
    valid = validate_node_config(
        "AuthenticationClient",
        _node(
            "AuthenticationClient",
            settings={"name": "manager", "secret": "s3cret", "traffic-multiplier": 1.125},
            next_name="tcp-out",
        ),
    )
    too_fine = validate_node_config(
        "AuthenticationClient",
        _node(
            "AuthenticationClient",
            settings={"name": "manager", "secret": "s3cret", "traffic-multiplier": 1.0001},
            next_name="tcp-out",
        ),
    )
    too_large_credentials = validate_node_config(
        "AuthenticationClient",
        _node(
            "AuthenticationClient",
            settings={"name": "n" * 8200, "secret": "s" * 8200},
            next_name="tcp-out",
        ),
    )
    assert valid["valid"] is True
    assert too_fine["valid"] is False
    assert too_large_credentials["valid"] is False
    assert get_node_schema("AuthenticationClient")["x-waterwall"]["documentation_version"] == 164


def test_authenticationserver_client_credentials_and_backup_dependencies() -> None:
    valid = validate_node_config(
        "AuthenticationServer",
        _node(
            "AuthenticationServer",
            settings={
                "db-path": "./users.db",
                "file-save-rate-ms": 1000,
                "auth-clients": [
                    {
                        "name": "manager",
                        "secret": "s3cret",
                        "allow-stats-push": True,
                        "allow-user-pull": True,
                    }
                ],
                "normal-backups": "daily",
                "normal-backups-path": "./backups",
                "normal-backups-count-limit": 7,
                "audit-log": {"path": "./audit.jsonl", "max-file-size": 32768, "max-files": 5},
            },
        ),
    )
    missing_path = validate_node_config(
        "AuthenticationServer",
        _node(
            "AuthenticationServer",
            settings={
                "db-path": "./users.db",
                "file-save-rate-ms": 1000,
                "auth-clients": [{"name": "manager", "secret": "s3cret"}],
                "normal-backups": "daily",
            },
        ),
    )
    duplicate_clients = validate_node_config(
        "AuthenticationServer",
        _node(
            "AuthenticationServer",
            settings={
                "db-path": "./users.db",
                "file-save-rate-ms": 1000,
                "auth-clients": [
                    {"name": "manager", "secret": "one"},
                    {"name": "manager", "secret": "two"},
                ],
            },
        ),
    )
    assert valid["valid"] is True
    assert missing_path["valid"] is False
    assert duplicate_clients["valid"] is False
    assert get_node_schema("AuthenticationServer")["x-waterwall"]["documentation_version"] == 168


def test_fake_tcp_header_defaults_port_ranges_and_peer_parser_schema() -> None:
    client_default = validate_node_config("FakeTcpHeaderClient", _node("FakeTcpHeaderClient"))
    server_default = validate_node_config("FakeTcpHeaderServer", _node("FakeTcpHeaderServer"))
    valid_range = validate_node_config(
        "FakeTcpHeaderClient",
        _node("FakeTcpHeaderClient", settings={"server-port": 40000, "client-port-range": [40001, 41024]}),
    )
    overlap = validate_node_config(
        "FakeTcpHeaderServer",
        _node("FakeTcpHeaderServer", settings={"server-port": 40005, "client-port-range": [40000, 40010]}),
    )
    random_ack = validate_node_config(
        "FakeTcpHeaderClient",
        _node("FakeTcpHeaderClient", settings={"acknowledgment": "random_packet", "increment-acknowledgment": True}),
    )
    assert client_default["valid"] is True
    assert server_default["valid"] is True
    assert valid_range["valid"] is True
    assert overlap["valid"] is False
    assert random_ack["valid"] is False
    with_password = validate_node_config(
        "FakeTcpHeaderClient",
        _node("FakeTcpHeaderClient", settings={"password": "shared-carrier-secret"}),
    )
    empty_password = validate_node_config(
        "FakeTcpHeaderServer",
        _node("FakeTcpHeaderServer", settings={"password": ""}),
    )
    assert with_password["valid"] is True
    assert empty_password["valid"] is False
    assert get_node_schema("FakeTcpHeaderClient")["x-waterwall"]["required_padding_left"] == 61
    assert get_node_schema("FakeTcpHeaderServer")["x-waterwall"]["source_commit"] == "9ed31cd11554fdef73b4198413da3baebc951a83"


def test_ipmanipulator_requires_a_trick_and_checks_source_compositions() -> None:
    no_trick = validate_node_config(
        "IpManipulator",
        _node("IpManipulator", settings={"mtu": 1500, "stateful-flow-limit": 65536}),
    )
    basic_proto_swap = validate_node_config(
        "IpManipulator",
        _node("IpManipulator", settings={"mtu": 1500, "protoswap-tcp": 143}),
    )
    conflicting_sni = validate_node_config(
        "IpManipulator",
        _node("IpManipulator", settings={"first-sni": "decoy.example", "sni-blender": True}),
    )
    conflicting_upstream_flags = validate_node_config(
        "IpManipulator",
        _node("IpManipulator", settings={"first-sni": "decoy.example", "up-tcp-bit-ack": "off"}),
    )
    too_long_overlap = validate_node_config(
        "IpManipulator",
        _node("IpManipulator", settings={"overlap-sni": "x" * 256}),
    )
    blender_without_packet_count = validate_node_config(
        "IpManipulator",
        _node("IpManipulator", settings={"sni-blender": True}),
    )
    assert no_trick["valid"] is False
    assert basic_proto_swap["valid"] is True
    assert conflicting_sni["valid"] is False
    assert conflicting_upstream_flags["valid"] is False
    assert too_long_overlap["valid"] is False
    assert blender_without_packet_count["valid"] is False


def test_ipmanipulator_enforces_stateful_delay_and_distinct_protocol_mappings() -> None:
    delay_overflow = validate_node_config(
        "IpManipulator",
        _node(
            "IpManipulator",
            settings={
                "first-sni": "decoy.example",
                "first-sni-count": 16,
                "first-sni-replay-delay": 2147483647,
                "first-sni-final-delay": 2147483647,
            },
        ),
    )
    duplicate_protocol = validate_node_config(
        "IpManipulator",
        _node("IpManipulator", settings={"protoswap-tcp": 143, "protoswap-udp": 143}),
    )
    removed_key = validate_node_config(
        "IpManipulator",
        _node("IpManipulator", settings={"protoswap-tcp-2": 144}),
    )
    assert delay_overflow["valid"] is False
    assert duplicate_protocol["valid"] is False
    assert removed_key["valid"] is False


def test_udpstatelesssocket_deprecated_schema_and_dns_policy_modes() -> None:
    valid = validate_node_config(
        "UdpStatelessSocket",
        _node("UdpStatelessSocket", settings={"listen-address": "127.0.0.1", "listen-port": 0}, next_name="packet-next"),
    )
    direct = validate_node_config(
        "UdpStatelessSocket",
        _node(
            "UdpStatelessSocket",
            settings={
                "listen-address": "::1",
                "listen-port": 5353,
                "dns-behaviour": {"resolve": True, "mode": "direct", "servers": ["192.0.2.53:53"]},
            },
            next_name="packet-next",
        ),
    )
    missing_dns_next = validate_node_config(
        "UdpStatelessSocket",
        _node(
            "UdpStatelessSocket",
            settings={
                "listen-address": "127.0.0.1",
                "listen-port": 53,
                "dns-behaviour": {"resolve": True, "mode": "chain", "servers": ["192.0.2.53"]},
            },
            next_name="packet-next",
        ),
    )
    bad_address = validate_node_config(
        "UdpStatelessSocket",
        _node("UdpStatelessSocket", settings={"listen-address": "localhost", "listen-port": 0}, next_name="packet-next"),
    )
    assert valid["valid"] is True
    assert direct["valid"] is True
    assert missing_dns_next["valid"] is False
    assert bad_address["valid"] is False
    assert get_node_schema("UdpStatelessSocket")["x-waterwall"]["documentation_version"] == 157


def test_usercontroller_requires_auth_client_reference_and_payload_mode() -> None:
    valid = validate_node_config(
        "UserController",
        _node(
            "UserController",
            settings={
                "auth-client-node-name": "auth-client",
                "payload-mode": "dest_context->protocol",
                "sweep-interval-ms": 1000,
            },
            next_name="next-node",
        ),
    )
    missing_mode = validate_node_config(
        "UserController",
        _node("UserController", settings={"auth-client-node-name": "auth-client"}, next_name="next-node"),
    )
    self_reference = validate_node_config(
        "UserController",
        _node(
            "UserController",
            settings={"auth-client-node-name": "usercontroller", "payload-mode": "stream"},
            next_name="next-node",
        ),
    )
    assert valid["valid"] is True
    assert missing_mode["valid"] is False
    assert self_reference["valid"] is False


def test_final_eight_schemas_have_pinned_core_and_documentation_provenance() -> None:
    expected = {
        "APIServer": 9,
        "AuthenticationClient": 164,
        "AuthenticationServer": 168,
        "IpManipulator": 157,
        "UdpStatelessSocket": 157,
        "UserController": 159,
    }
    for node_type, version in expected.items():
        metadata = get_node_schema(node_type)["x-waterwall"]
        assert metadata["source_commit"] == "9ed31cd11554fdef73b4198413da3baebc951a83"
        assert metadata["documentation_version"] == version
        assert metadata["source_files"]
        assert "radkesvat/WaterWall/blob/" + "9ed31cd11554fdef73b4198413da3baebc951a83" in metadata["source_files"][0]
    for node_type in ("FakeTcpHeaderClient", "FakeTcpHeaderServer"):
        metadata = get_node_schema(node_type)["x-waterwall"]
        assert metadata["source_commit"] == "9ed31cd11554fdef73b4198413da3baebc951a83"
        assert metadata["source_files"]
        assert "faketcpheader_settings.c" in " ".join(metadata["source_files"])
