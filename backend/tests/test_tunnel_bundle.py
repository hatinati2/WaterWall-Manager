from __future__ import annotations

import base64
import json

import pytest

from waterwall_manager.topology_builder import build_topology
from waterwall_manager.tunnel_bundle import (
    BUNDLE_PREFIX,
    TunnelBundleError,
    create_client_tunnel_bundle,
    parse_client_tunnel_bundle,
    set_client_listener,
)


def encrypted_client_config() -> dict:
    return {
        "name": "waterwall-topology-client",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "local-entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 1080, "nodelay": True},
                "next": "encrypt-out",
            },
            {
                "name": "encrypt-out",
                "type": "EncryptionClient",
                "settings": {
                    "algorithm": "chacha20-poly1305",
                    "password": "0123456789abcdef0123456789abcdef",
                    "salt": "unique-salt",
                    "kdf-iterations": 12000,
                    "packet-mode": False,
                    "max-frame-size": 16356,
                },
                "next": "remote-transport",
            },
            {
                "name": "remote-transport",
                "type": "TcpConnector",
                "settings": {"address": "203.0.113.20", "port": 24787, "nodelay": True},
            },
        ],
    }


def test_bundle_round_trip_exports_only_client_graph_and_server_transport() -> None:
    config = encrypted_client_config()

    created = create_client_tunnel_bundle(config, created_at=1_800_000_000)
    assert created["code"].startswith(BUNDLE_PREFIX)
    assert "=" not in created["code"]

    parsed = parse_client_tunnel_bundle(created["code"], now=1_800_000_001)

    assert parsed["client_config"] == config
    assert parsed["server"] == {"address": "203.0.113.20", "port": 24787}
    assert parsed["encrypted"] is True
    assert "server_config" not in parsed
    assert "destination_address" not in json.dumps(parsed)


def test_real_topology_builder_output_round_trips_as_wwm1() -> None:
    generated = build_topology({
        "template": "tcp-encrypted",
        "client_endpoint": {"id": "client", "label": "Client"},
        "server_endpoint": {"id": "server", "label": "Server"},
        "client": {
            "listen_address": "127.0.0.1",
            "listen_port": 1080,
            "remote_address": "server.example.com",
            "remote_port": 24787,
        },
        "server": {
            "listen_address": "0.0.0.0",
            "listen_port": 24787,
            "destination_address": "127.0.0.1",
            "destination_port": 7589,
        },
        "encryption": {
            "password": "0123456789abcdef0123456789abcdef",
            "salt": "unique-salt",
            "kdf_iterations": 12000,
            "algorithm": "chacha20-poly1305",
        },
    })

    assert generated["built"] is True
    client_config = generated["artifacts"]["client"]["config"]
    bundle = create_client_tunnel_bundle(client_config, created_at=1_800_000_000)
    parsed = parse_client_tunnel_bundle(bundle["code"], now=1_800_000_001)

    assert parsed["client_config"] == client_config
    assert parsed["server"] == {"address": "server.example.com", "port": 24787}
    assert parsed["encrypted"] is True


def test_bundle_accepts_wrapped_copy_paste_text() -> None:
    code = create_client_tunnel_bundle(encrypted_client_config(), created_at=1_800_000_000)["code"]
    wrapped = code[:24] + "\n  " + code[24:]

    parsed = parse_client_tunnel_bundle(wrapped, now=1_800_000_001)

    assert parsed["role"] == "client"


def test_bundle_rejects_wrong_prefix_and_oversized_input() -> None:
    with pytest.raises(TunnelBundleError, match="WWM1"):
        parse_client_tunnel_bundle("not-a-tunnel-code")

    with pytest.raises(TunnelBundleError, match="too large"):
        parse_client_tunnel_bundle(BUNDLE_PREFIX + ("A" * (2 * 1024 * 1024)))

    with pytest.raises(TunnelBundleError, match="invalid Base64URL"):
        parse_client_tunnel_bundle(BUNDLE_PREFIX + ("A" * 64) + "!")

    # Repeated URL-safe hyphens must be scanned linearly, never by a backtracking regex.
    with pytest.raises(TunnelBundleError, match="valid UTF-8 JSON"):
        parse_client_tunnel_bundle(BUNDLE_PREFIX + ("-" * 120_000), now=1_800_000_001)


def test_bundle_rejects_truncated_payload() -> None:
    code = create_client_tunnel_bundle(encrypted_client_config(), created_at=1_800_000_000)["code"]

    with pytest.raises(TunnelBundleError):
        parse_client_tunnel_bundle(code[:-12], now=1_800_000_001)


def test_bundle_rejects_tampering() -> None:
    code = create_client_tunnel_bundle(encrypted_client_config(), created_at=1_800_000_000)["code"]
    replacement = "A" if code[-1] != "A" else "B"

    with pytest.raises(TunnelBundleError):
        parse_client_tunnel_bundle(code[:-1] + replacement, now=1_800_000_001)


def test_bundle_rejects_server_metadata_that_does_not_match_connector() -> None:
    created = create_client_tunnel_bundle(encrypted_client_config(), created_at=1_800_000_000)
    encoded = created["code"][len(BUNDLE_PREFIX):]
    raw = base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
    envelope = json.loads(raw)
    envelope["server"]["port"] = 24788
    # Deliberately retain the old checksum.
    tampered = BUNDLE_PREFIX + base64.urlsafe_b64encode(
        json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode()
    ).decode().rstrip("=")

    with pytest.raises(TunnelBundleError, match="changed or corrupted"):
        parse_client_tunnel_bundle(tampered, now=1_800_000_001)


def test_bundle_rejects_unsupported_or_arbitrary_graph_nodes() -> None:
    config = encrypted_client_config()
    config["nodes"][1]["type"] = "RawSocket"

    with pytest.raises(TunnelBundleError, match="TCP Client graph"):
        create_client_tunnel_bundle(config, created_at=1_800_000_000)


def test_bundle_rejects_wildcard_server_connector_address() -> None:
    config = encrypted_client_config()
    config["nodes"][2]["settings"]["address"] = "0.0.0.0"

    with pytest.raises(TunnelBundleError, match="wildcard"):
        create_client_tunnel_bundle(config, created_at=1_800_000_000)


def test_bundle_rejects_invalid_encryption_settings() -> None:
    config = encrypted_client_config()
    config["nodes"][1]["settings"]["password"] = "x" * 33

    with pytest.raises(TunnelBundleError, match="AEAD"):
        create_client_tunnel_bundle(config, created_at=1_800_000_000)


def test_client_listener_override_changes_only_local_listener() -> None:
    config = encrypted_client_config()

    updated = set_client_listener(config, "127.0.0.1", 1081)

    assert updated["nodes"][0]["settings"]["address"] == "127.0.0.1"
    assert updated["nodes"][0]["settings"]["port"] == 1081
    assert updated["nodes"][2] == config["nodes"][2]
    assert config["nodes"][0]["settings"]["port"] == 1080


@pytest.mark.parametrize(
    ("address", "port"),
    [("", 1080), ("127.0.0.1", 0), ("bad address", 1080), ("0.0.0.0/path", 1080), ("127.0.0.1", True)],
)
def test_client_listener_override_rejects_invalid_bind_values(address, port) -> None:
    with pytest.raises(TunnelBundleError):
        set_client_listener(encrypted_client_config(), address, port)
