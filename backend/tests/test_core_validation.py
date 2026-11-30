from fastapi.testclient import TestClient

from waterwall_manager.core_validator import validate_core_config
from waterwall_manager.main import app

client = TestClient(app)


def test_minimal_core_config_is_valid() -> None:
    result = validate_core_config({"configs": ["configs/server.json"]})
    assert result["valid"] is True
    assert result["errors"] == []
    assert result["runtime_validation_required"] is True


def test_core_config_accepts_current_log_misc_and_dns_fields() -> None:
    config = {
        "configs": ["configs/server.json", "configs/reverse.json"],
        "log": {
            "path": "logs/",
            "core": {"loglevel": "debug", "file": "core.log", "console": True},
            "network": {"loglevel": "WARN", "file": "network.log", "console": False},
        },
        "misc": {
            "workers": 4,
            "ram-profile": "server",
            "mtu": 1500,
            "splice": True,
            "tcp-tune": True,
            "tcp-stack-receive-budget": 0,
            "lwip-memory-budget": 536870912,
            "lwip-max-tcp-flows": 655360,
            "lwip-max-udp-flows": 65536,
            "lwip-max-tcp-listeners": 1024,
            "lwip-max-tcp-segments": 1048576,
            "lwip-max-rx-wrappers": 262144,
            "lwip-max-ooseq-pbufs": 64,
            "try-enabling-bbr": True,
            "libs-path": "libs/",
        },
        "dns": {
            "domain-strategy": "prefer-ipv4",
            "timeout-ms": 1000,
            "max-timeout-ms": 5000,
            "tries": 5,
            "query-cache-max-ttl": 1800,
            "flags": ["edns", "stayopen"],
            "servers": ["1.1.1.1", "8.8.8.8"],
            "lookups": "bf",
            "server-failover": {"retry-chance": 10, "retry-delay-ms": 5000},
        },
    }
    result = validate_core_config(config)
    assert result["valid"] is True
    assert result["errors"] == []


def test_core_config_reports_bad_required_and_numeric_fields() -> None:
    result = validate_core_config(
        {
            "misc": {
                "workers": "four",
                "mtu": 65536,
                "lwip-max-tcp-flows": 0,
                "tcp-stack-receive-budget": 4096,
            }
        }
    )
    paths = {item["path"] for item in result["errors"]}
    assert result["valid"] is False
    assert {"configs", "misc.workers", "misc.mtu", "misc.lwip-max-tcp-flows", "misc.tcp-stack-receive-budget"} <= paths


def test_dns_validation_handles_bad_shapes_without_crashing() -> None:
    result = validate_core_config(
        {
            "configs": ["main.json"],
            "dns": {
                "lookups": ["bf"],
                "flags": ["edns", "not-a-real-flag"],
                "servers": ["1.1.1.1,8.8.8.8"],
                "domain-strategy": 9,
                "server-failover": {"retry-chance": 70000},
            },
        }
    )
    paths = {item["path"] for item in result["errors"]}
    assert result["valid"] is False
    assert {
        "dns.lookups",
        "dns.flags[1]",
        "dns.servers",
        "dns.domain-strategy",
        "dns.server-failover.retry-chance",
    } <= paths


def test_unknown_keys_are_preserved_as_warnings() -> None:
    result = validate_core_config(
        {
            "configs": ["main.json"],
            "custom-future-option": {"enabled": True},
            "dns": {"custom-resolver-field": 123},
        }
    )
    assert result["valid"] is True
    warning_paths = {item["path"] for item in result["warnings"]}
    assert {"custom-future-option", "dns.custom-resolver-field"} <= warning_paths


def test_windows_kill_switch_is_platform_gated() -> None:
    result = validate_core_config(
        {"configs": ["main.json"], "windows-kill-switch": True}
    )
    assert result["valid"] is True
    assert any(item["path"] == "windows-kill-switch" for item in result["warnings"])


def test_core_validation_http_endpoint_is_non_mutating() -> None:
    response = client.post(
        "/api/validate/core",
        json={"configs": ["configs/server.json"], "misc": {"mtu": 90000}},
    )
    assert response.status_code == 200
    assert response.json()["valid"] is False
    assert response.json()["runtime_validation_required"] is True
