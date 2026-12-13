from __future__ import annotations

import base64
import hashlib
import json

import pytest

from waterwall_manager.client_template_bundle import (
    TEMPLATE_BUNDLE_PREFIX,
    TEMPLATE_BUNDLE_TTL_SECONDS,
    ClientTemplateBundleError,
    create_client_template_bundle,
    parse_client_template_bundle,
)


def _client_config(secret: str = "client-private-secret") -> dict:
    return {
        "name": "client-template",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "local-listener",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 1080},
                "next": "client-transport",
            },
            {
                "name": "client-transport",
                "type": "EncryptionClient",
                "settings": {"password": secret},
                "next": "remote-server",
            },
            {
                "name": "remote-server",
                "type": "TcpConnector",
                "settings": {"address": "server.example.net", "port": 24787},
            },
        ],
    }


def _decode(code: str) -> dict:
    encoded = code[len(TEMPLATE_BUNDLE_PREFIX):]
    raw = base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
    return json.loads(raw)


def _encode(envelope: dict) -> str:
    unsigned = {key: value for key, value in envelope.items() if key != "sha256"}
    envelope["sha256"] = hashlib.sha256(
        json.dumps(unsigned, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    raw = json.dumps(envelope, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()
    return TEMPLATE_BUNDLE_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def test_short_lived_code_round_trip_contains_only_the_client_endpoint() -> None:
    config = _client_config()
    created = create_client_template_bundle(
        config,
        name="Telegram edge",
        issued_at=1_800_000_000,
        nonce="A" * 32,
    )

    assert created["code"].startswith(TEMPLATE_BUNDLE_PREFIX)
    parsed = parse_client_template_bundle(created["code"], now=1_800_000_001)

    assert parsed["role"] == "client"
    assert parsed["name"] == "Telegram edge"
    assert parsed["client_config"] == config
    assert parsed["expires_at"] == parsed["issued_at"] + TEMPLATE_BUNDLE_TTL_SECONDS
    assert "server_config" not in parsed
    assert "destination_address" not in json.dumps(parsed)


def test_short_lived_code_accepts_wrapped_copy_paste_text() -> None:
    code = create_client_template_bundle(_client_config(), name="Wrapped", issued_at=1_800_000_000)["code"]
    wrapped = code[:48] + "\n  " + code[48:]
    assert parse_client_template_bundle(wrapped, now=1_800_000_001)["role"] == "client"


def test_short_lived_code_rejects_expired_and_future_codes() -> None:
    code = create_client_template_bundle(_client_config(), name="Expiry", issued_at=1_800_000_000)["code"]
    with pytest.raises(ClientTemplateBundleError, match="expired"):
        parse_client_template_bundle(code, now=1_800_000_000 + TEMPLATE_BUNDLE_TTL_SECONDS)
    with pytest.raises(ClientTemplateBundleError, match="expired"):
        parse_client_template_bundle(code, now=1_700_000_000)


def test_short_lived_code_rejects_tampering_and_wrong_prefix() -> None:
    code = create_client_template_bundle(_client_config(), name="Integrity", issued_at=1_800_000_000)["code"]
    changed = code[:-1] + ("A" if code[-1] != "A" else "B")
    with pytest.raises(ClientTemplateBundleError):
        parse_client_template_bundle(changed, now=1_800_000_001)
    with pytest.raises(ClientTemplateBundleError, match="prefix"):
        parse_client_template_bundle("WWM1:" + code.split(":", 1)[1], now=1_800_000_001)


def test_short_lived_code_rejects_duplicate_json_keys() -> None:
    raw = b'{"format":"waterwall-manager-client-endpoint","format":"duplicate"}'
    code = TEMPLATE_BUNDLE_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")
    with pytest.raises(ClientTemplateBundleError, match="Duplicate"):
        parse_client_template_bundle(code, now=1_800_000_001)


def test_short_lived_code_rejects_unknown_fields_even_with_valid_checksum() -> None:
    code = create_client_template_bundle(_client_config(), name="Fields", issued_at=1_800_000_000)["code"]
    envelope = _decode(code)
    envelope["server_config"] = {"nodes": []}
    with pytest.raises(ClientTemplateBundleError, match="missing or unsupported"):
        parse_client_template_bundle(_encode(envelope), now=1_800_000_001)


@pytest.mark.parametrize(
    ("name", "config", "nonce"),
    [
        ("", _client_config(), "A" * 32),
        (" padded ", _client_config(), "A" * 32),
        ("Invalid\u0000name", _client_config(), "A" * 32),
        ("Valid", {}, "A" * 32),
        ("Valid", {"nodes": []}, "A" * 32),
        ("Valid", _client_config(), "short"),
    ],
)
def test_create_short_lived_code_rejects_invalid_name_graph_or_nonce(name, config, nonce) -> None:
    with pytest.raises(ClientTemplateBundleError):
        create_client_template_bundle(config, name=name, issued_at=1_800_000_000, nonce=nonce)


def test_parser_rejects_noncanonical_expiry_and_oversized_code() -> None:
    code = create_client_template_bundle(_client_config(), name="Expiry", issued_at=1_800_000_000)["code"]
    envelope = _decode(code)
    envelope["expires_at"] += 1
    with pytest.raises(ClientTemplateBundleError, match="time window"):
        parse_client_template_bundle(_encode(envelope), now=1_800_000_001)
    with pytest.raises(ClientTemplateBundleError, match="too large"):
        parse_client_template_bundle(TEMPLATE_BUNDLE_PREFIX + "A" * 6_000_000, now=1_800_000_001)
