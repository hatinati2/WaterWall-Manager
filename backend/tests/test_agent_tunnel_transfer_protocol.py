from __future__ import annotations

import json

import pytest

from waterwall_manager.agents.tunnel_transfer_protocol import (
    MAX_TUNNEL_TRANSFER_MESSAGE_BYTES,
    TunnelTransferProtocolError,
    parse_transfer_client_tunnel_request,
)

NOW = 1_800_000_000
REQUEST_ID = "a41cc101-1c9a-4f66-9a42-3de33af5a0bc"
TRANSFER_ID = REQUEST_ID


def payload() -> dict[str, object]:
    return {
        "tunnel_transfer_protocol_version": 1,
        "request_id": REQUEST_ID,
        "transfer_id": TRANSFER_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.tunnel.client.transfer",
        "local_role": "client",
        "name": "Office tunnel",
        "client_config": {
            "name": "client",
            "author": "waterwall-manager",
            "config-version": 1,
            "core-minimum-version": 0,
            "nodes": [],
        },
        "listen_address": "127.0.0.1",
        "listen_port": 7589,
    }


def encode(value: dict[str, object] | None = None) -> bytes:
    return json.dumps(payload() if value is None else value).encode("utf-8")


def test_parses_valid_short_lived_loopback_client_transfer() -> None:
    request = parse_transfer_client_tunnel_request(encode(), now_epoch=NOW)

    assert request.request_id == REQUEST_ID
    assert request.transfer_id == TRANSFER_ID
    assert request.local_role == "client"
    assert request.listen_address == "127.0.0.1"
    assert request.listen_port == 7589


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("operation", "shell.execute"),
        ("local_role", "server"),
        ("listen_address", "0.0.0.0"),
        ("listen_address", "192.0.2.10"),
        ("listen_address", "localhost"),
        ("listen_port", True),
        ("listen_port", 0),
        ("name", " bad name "),
    ],
)
def test_rejects_unsupported_or_unsafe_transfer_fields(field: str, value: object) -> None:
    value_payload = payload()
    value_payload[field] = value

    with pytest.raises(TunnelTransferProtocolError):
        parse_transfer_client_tunnel_request(encode(value_payload), now_epoch=NOW)


def test_rejects_extra_fields_and_noncanonical_ids() -> None:
    value_payload = payload()
    value_payload["shell"] = "true"
    with pytest.raises(TunnelTransferProtocolError):
        parse_transfer_client_tunnel_request(encode(value_payload), now_epoch=NOW)

    value_payload = payload()
    value_payload["request_id"] = REQUEST_ID.upper()
    with pytest.raises(TunnelTransferProtocolError):
        parse_transfer_client_tunnel_request(encode(value_payload), now_epoch=NOW)


def test_rejects_expired_or_overlong_transfer_window() -> None:
    value_payload = payload()
    value_payload["expires_at"] = NOW
    with pytest.raises(TunnelTransferProtocolError, match="expired"):
        parse_transfer_client_tunnel_request(encode(value_payload), now_epoch=NOW)

    value_payload = payload()
    value_payload["expires_at"] = NOW + 61
    with pytest.raises(TunnelTransferProtocolError):
        parse_transfer_client_tunnel_request(encode(value_payload), now_epoch=NOW)


def test_rejects_truncated_json_and_invalid_utf8() -> None:
    valid = encode()

    with pytest.raises(TunnelTransferProtocolError, match="strict JSON"):
        parse_transfer_client_tunnel_request(valid[:-1], now_epoch=NOW)

    with pytest.raises(TunnelTransferProtocolError, match="UTF-8"):
        parse_transfer_client_tunnel_request(b"\xff", now_epoch=NOW)


def test_rejects_mismatched_request_and_transfer_ids() -> None:
    value_payload = payload()
    value_payload["transfer_id"] = "b51dd212-2d0b-4a77-8b53-4ef44b5a1cde"

    with pytest.raises(TunnelTransferProtocolError):
        parse_transfer_client_tunnel_request(encode(value_payload), now_epoch=NOW)


def test_enforces_agent_transfer_future_clock_skew_boundary() -> None:
    value_payload = payload()
    value_payload["issued_at"] = NOW + 30
    value_payload["expires_at"] = NOW + 60
    accepted = parse_transfer_client_tunnel_request(encode(value_payload), now_epoch=NOW)
    assert accepted.issued_at == NOW + 30

    value_payload = payload()
    value_payload["issued_at"] = NOW + 31
    value_payload["expires_at"] = NOW + 61
    with pytest.raises(TunnelTransferProtocolError, match="future"):
        parse_transfer_client_tunnel_request(encode(value_payload), now_epoch=NOW)


def test_rejects_duplicate_json_keys_and_oversized_messages() -> None:
    duplicate = (
        b'{"tunnel_transfer_protocol_version":1,"request_id":"' + REQUEST_ID.encode()
        + b'","request_id":"' + REQUEST_ID.encode() + b'"}'
    )
    with pytest.raises(TunnelTransferProtocolError, match="Duplicate"):
        parse_transfer_client_tunnel_request(duplicate, now_epoch=NOW)

    with pytest.raises(TunnelTransferProtocolError, match="size"):
        parse_transfer_client_tunnel_request(
            b" " * (MAX_TUNNEL_TRANSFER_MESSAGE_BYTES + 1),
            now_epoch=NOW,
        )
