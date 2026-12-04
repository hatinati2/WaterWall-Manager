from __future__ import annotations

import json

import pytest

from waterwall_manager.agents.protocol import (
    MAX_AGENT_MESSAGE_BYTES,
    AgentPingRequest,
    AgentProtocolError,
    WaterwallServiceConfigInspectRequest,
    parse_agent_request,
)

NOW = 1_800_000_000
REQUEST_ID = "a41cc101-1c9a-4f66-9a42-3de33af5a0bc"


def encode_request(
    operation: str = "agent.ping",
    *,
    args: dict[str, object] | None = None,
    issued_at: int = NOW,
    expires_at: int = NOW + 30,
) -> bytes:
    payload: dict[str, object] = {
        "protocol_version": 1,
        "request_id": REQUEST_ID,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "operation": operation,
        "args": args or {},
    }
    return json.dumps(payload).encode("utf-8")


def test_parse_valid_agent_ping_request() -> None:
    request = parse_agent_request(encode_request(), now_epoch=NOW)

    assert isinstance(request, AgentPingRequest)
    assert request.protocol_version == 1
    assert request.request_id == REQUEST_ID
    assert request.operation == "agent.ping"
    assert request.args.model_dump() == {}


def test_parse_unit_scoped_read_only_request() -> None:
    request = parse_agent_request(
        encode_request(
            "waterwall.service.config.inspect",
            args={"unit": "waterwall@edge.service"},
        ),
        now_epoch=NOW,
    )

    assert isinstance(request, WaterwallServiceConfigInspectRequest)
    assert request.args.unit == "waterwall@edge.service"


@pytest.mark.parametrize(
    "operation",
    [
        "shell.execute",
        "waterwall.service.restart",
        "waterwall.config.write",
        "waterwall.config.prepare",
        "waterwall.service.lifecycle",
    ],
)
def test_rejects_unimplemented_or_mutating_operations(operation: str) -> None:
    with pytest.raises(AgentProtocolError):
        parse_agent_request(encode_request(operation), now_epoch=NOW)


def test_rejects_arbitrary_command_and_extra_request_fields() -> None:
    payload = json.loads(encode_request())
    payload["command"] = "systemctl restart waterwall"
    with pytest.raises(AgentProtocolError):
        parse_agent_request(json.dumps(payload).encode(), now_epoch=NOW)

    payload = json.loads(encode_request())
    payload["args"] = {"shell": "true"}
    with pytest.raises(AgentProtocolError):
        parse_agent_request(json.dumps(payload).encode(), now_epoch=NOW)


@pytest.mark.parametrize("unit", ["/etc/passwd", "../waterwall.service", "waterwall", ""])
def test_rejects_paths_and_invalid_unit_names(unit: str) -> None:
    with pytest.raises(AgentProtocolError):
        parse_agent_request(
            encode_request("waterwall.service.config.inspect", args={"unit": unit}),
            now_epoch=NOW,
        )


def test_rejects_duplicate_json_keys() -> None:
    raw = (
        b'{"protocol_version":1,"request_id":"' + REQUEST_ID.encode()
        + b'","issued_at":1800000000,"expires_at":1800000030,'
        b'"operation":"agent.ping","operation":"shell.execute","args":{}}'
    )

    with pytest.raises(AgentProtocolError, match="Duplicate"):
        parse_agent_request(raw, now_epoch=NOW)


def test_rejects_oversized_and_non_utf8_messages() -> None:
    with pytest.raises(AgentProtocolError, match="size"):
        parse_agent_request(b" " * (MAX_AGENT_MESSAGE_BYTES + 1), now_epoch=NOW)

    with pytest.raises(AgentProtocolError, match="UTF-8"):
        parse_agent_request(b"\xff", now_epoch=NOW)


def test_rejects_invalid_expiry_windows_and_expired_requests() -> None:
    with pytest.raises(AgentProtocolError):
        parse_agent_request(encode_request(expires_at=NOW + 61), now_epoch=NOW)

    with pytest.raises(AgentProtocolError, match="expired"):
        parse_agent_request(encode_request(issued_at=NOW - 30, expires_at=NOW), now_epoch=NOW)


def test_rejects_future_issue_time_and_invalid_clock() -> None:
    with pytest.raises(AgentProtocolError, match="future"):
        parse_agent_request(
            encode_request(issued_at=NOW + 31, expires_at=NOW + 60),
            now_epoch=NOW,
        )

    with pytest.raises(AgentProtocolError, match="clock"):
        parse_agent_request(encode_request(), now_epoch=True)


def test_protocol_operations_are_explicitly_read_only() -> None:
    from waterwall_manager.agents.protocol import READ_ONLY_AGENT_OPERATIONS

    assert READ_ONLY_AGENT_OPERATIONS == {
        "agent.ping",
        "host.metrics.read",
        "waterwall.runtime.probe",
        "waterwall.services.discover",
        "waterwall.service.config.inspect",
        "waterwall.service.metrics.read",
        "waterwall.service.ports.observe",
    }
