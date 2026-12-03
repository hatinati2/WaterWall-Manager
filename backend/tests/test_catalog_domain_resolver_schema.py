from waterwall_manager.node_schema_service import get_node_schema, validate_node_config


def _node(*, settings: dict | None = None) -> dict:
    item = {
        "name": "dns-resolver",
        "type": "DomainResolver",
        "next": "application-next",
    }
    if settings is not None:
        item["settings"] = settings
    return item


def test_domain_resolver_omitted_and_empty_settings_use_native_defaults() -> None:
    omitted = validate_node_config("DomainResolver", _node())
    empty = validate_node_config("DomainResolver", _node(settings={}))

    assert omitted["valid"] is True
    assert empty["valid"] is True
    assert get_node_schema("DomainResolver")["x-waterwall"]["documentation_version"] == 166


def test_domain_resolver_native_mode_rejects_explicit_servers_and_dns_next() -> None:
    servers = validate_node_config(
        "DomainResolver",
        _node(settings={"mode": "native", "servers": ["192.0.2.53"]}),
    )
    dns_next = validate_node_config(
        "DomainResolver",
        _node(settings={"dns-next": "dns-branch"}),
    )
    valid_native = validate_node_config(
        "DomainResolver",
        _node(settings={"mode": "native", "strategy": "prefer-ipv4", "verbose": True}),
    )

    assert servers["valid"] is False
    assert dns_next["valid"] is False
    assert valid_native["valid"] is True


def test_domain_resolver_direct_mode_requires_numeric_servers_and_rejects_dns_next() -> None:
    direct = validate_node_config(
        "DomainResolver",
        _node(
            settings={
                "mode": "direct",
                "servers": ["192.0.2.53", "192.0.2.54:5353", "2001:db8::53", "[2001:db8::54]:5353"],
            },
        ),
    )
    no_servers = validate_node_config("DomainResolver", _node(settings={"mode": "direct"}))
    with_dns_next = validate_node_config(
        "DomainResolver",
        _node(settings={"mode": "direct", "servers": ["192.0.2.53"], "dns-next": "dns-branch"}),
    )

    assert direct["valid"] is True
    assert no_servers["valid"] is False
    assert with_dns_next["valid"] is False


def test_domain_resolver_chain_mode_uses_next_by_default_or_accepts_dns_next() -> None:
    shared_next = validate_node_config(
        "DomainResolver",
        _node(settings={"mode": "chain", "servers": ["203.0.113.53:53"]}),
    )
    separate_next = validate_node_config(
        "DomainResolver",
        _node(settings={"mode": "chain", "servers": ["2001:db8::53"], "dns-next": "dns-branch"}),
    )
    blank_dns_next = validate_node_config(
        "DomainResolver",
        _node(settings={"mode": "chain", "servers": ["192.0.2.53"], "dns-next": "  "}),
    )

    assert shared_next["valid"] is True
    assert separate_next["valid"] is True
    assert blank_dns_next["valid"] is False


def test_domain_resolver_disabled_mode_rejects_all_other_policy_fields() -> None:
    disabled = validate_node_config("DomainResolver", _node(settings={"resolve": False}))
    with_mode = validate_node_config(
        "DomainResolver",
        _node(settings={"resolve": False, "mode": "native"}),
    )
    with_verbose = validate_node_config(
        "DomainResolver",
        _node(settings={"resolve": False, "verbose": True}),
    )
    with_servers = validate_node_config(
        "DomainResolver",
        _node(settings={"resolve": False, "servers": ["192.0.2.53"]}),
    )

    assert disabled["valid"] is True
    assert with_mode["valid"] is False
    assert with_verbose["valid"] is False
    assert with_servers["valid"] is False


def test_domain_resolver_rejects_hostnames_scopes_bad_ports_and_bracketed_ipv4() -> None:
    invalid_endpoints = [
        "dns.example.net",
        "192.0.2.53:0",
        "192.0.2.53:65536",
        "fe80::1%eth0",
        "[192.0.2.53]:53",
        "[2001:db8::53]",
        "[2001:db8::53]bad",
        "[2001:db8::53]:not-a-port",
    ]
    for endpoint in invalid_endpoints:
        result = validate_node_config(
            "DomainResolver",
            _node(settings={"mode": "direct", "servers": [endpoint]}),
        )
        assert result["valid"] is False, endpoint


def test_domain_resolver_servers_are_bounded_and_strategy_is_canonical() -> None:
    empty = validate_node_config(
        "DomainResolver",
        _node(settings={"mode": "direct", "servers": []}),
    )
    too_many = validate_node_config(
        "DomainResolver",
        _node(settings={"mode": "direct", "servers": ["192.0.2.53"] * 33}),
    )
    numeric_strategy = validate_node_config(
        "DomainResolver",
        _node(settings={"strategy": 4}),
    )
    unknown_strategy = validate_node_config(
        "DomainResolver",
        _node(settings={"strategy": "ipv4-first"}),
    )

    assert empty["valid"] is False
    assert too_many["valid"] is False
    assert numeric_strategy["valid"] is False
    assert unknown_strategy["valid"] is False
