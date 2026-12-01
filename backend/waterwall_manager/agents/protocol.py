"""Versioned, bounded, read-only Agent request contract.

This module validates protocol messages only. It does not provide transport,
peer authentication, enrollment, replay storage, command execution or a daemon.
"""
from __future__ import annotations

import json
import time
from typing import Annotated, Literal, TypeAlias, Union

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, model_validator

PROTOCOL_VERSION = 1
MAX_AGENT_MESSAGE_BYTES = 64 * 1024
MAX_REQUEST_TTL_SECONDS = 60
MAX_CLOCK_SKEW_SECONDS = 30

_REQUEST_ID_PATTERN = (
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_UNIT_NAME_PATTERN = r"^[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,246}\.service$"

RequestId = Annotated[str, Field(pattern=_REQUEST_ID_PATTERN)]
UnitName = Annotated[str, Field(min_length=1, max_length=255, pattern=_UNIT_NAME_PATTERN)]
EpochSeconds = Annotated[int, Field(ge=0, le=2**63 - 1)]

READ_ONLY_AGENT_OPERATIONS = frozenset(
    {
        "agent.ping",
        "host.metrics.read",
        "waterwall.runtime.probe",
        "waterwall.services.discover",
        "waterwall.service.config.inspect",
        "waterwall.service.metrics.read",
        "waterwall.service.ports.observe",
    }
)


class AgentProtocolError(ValueError):
    """Raised when an Agent request is invalid or outside protocol v1."""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class EmptyArgs(_StrictModel):
    """An operation that accepts no caller-supplied parameters."""


class UnitArgs(_StrictModel):
    unit: UnitName


class _RequestBase(_StrictModel):
    protocol_version: Literal[1]
    request_id: RequestId
    issued_at: EpochSeconds
    expires_at: EpochSeconds

    @model_validator(mode="after")
    def validate_request_window(self) -> "_RequestBase":
        if self.expires_at <= self.issued_at:
            raise ValueError("Request expiry must follow its issue time")
        if self.expires_at - self.issued_at > MAX_REQUEST_TTL_SECONDS:
            raise ValueError("Request lifetime exceeds the protocol limit")
        return self


class AgentPingRequest(_RequestBase):
    operation: Literal["agent.ping"]
    args: EmptyArgs = Field(default_factory=EmptyArgs)


class HostMetricsReadRequest(_RequestBase):
    operation: Literal["host.metrics.read"]
    args: EmptyArgs = Field(default_factory=EmptyArgs)


class WaterwallRuntimeProbeRequest(_RequestBase):
    operation: Literal["waterwall.runtime.probe"]
    args: EmptyArgs = Field(default_factory=EmptyArgs)


class WaterwallServicesDiscoverRequest(_RequestBase):
    operation: Literal["waterwall.services.discover"]
    args: EmptyArgs = Field(default_factory=EmptyArgs)


class WaterwallServiceConfigInspectRequest(_RequestBase):
    operation: Literal["waterwall.service.config.inspect"]
    args: UnitArgs


class WaterwallServiceMetricsReadRequest(_RequestBase):
    operation: Literal["waterwall.service.metrics.read"]
    args: UnitArgs


class WaterwallServicePortsObserveRequest(_RequestBase):
    operation: Literal["waterwall.service.ports.observe"]
    args: UnitArgs


AgentRequest: TypeAlias = Annotated[
    Union[
        AgentPingRequest,
        HostMetricsReadRequest,
        WaterwallRuntimeProbeRequest,
        WaterwallServicesDiscoverRequest,
        WaterwallServiceConfigInspectRequest,
        WaterwallServiceMetricsReadRequest,
        WaterwallServicePortsObserveRequest,
    ],
    Field(discriminator="operation"),
]

_REQUEST_ADAPTER = TypeAdapter(AgentRequest)


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise AgentProtocolError("Duplicate JSON object keys are not allowed")
        result[key] = value
    return result


def parse_agent_request(
    raw_message: bytes | bytearray,
    *,
    now_epoch: int | None = None,
) -> AgentRequest:
    """Parse one bounded protocol-v1 request without accepting arbitrary commands.

    The caller must authenticate the remote peer before calling this parser.
    A transport layer must also persist request IDs to enforce replay protection.
    """
    if not isinstance(raw_message, (bytes, bytearray)):
        raise AgentProtocolError("Agent messages must be UTF-8 bytes")
    if not raw_message or len(raw_message) > MAX_AGENT_MESSAGE_BYTES:
        raise AgentProtocolError("Agent message size is outside the protocol limit")

    try:
        decoded = bytes(raw_message).decode("utf-8")
    except UnicodeDecodeError:
        raise AgentProtocolError("Agent message must be valid UTF-8") from None

    try:
        payload = json.loads(decoded, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, RecursionError):
        raise AgentProtocolError("Agent message is not valid JSON") from None

    if not isinstance(payload, dict):
        raise AgentProtocolError("Agent request must be a JSON object")

    try:
        request = _REQUEST_ADAPTER.validate_python(payload, strict=True)
    except ValidationError:
        raise AgentProtocolError("Agent request does not match protocol v1") from None

    if now_epoch is None:
        now_epoch = int(time.time())
    if isinstance(now_epoch, bool) or not isinstance(now_epoch, int) or now_epoch < 0:
        raise AgentProtocolError("Invalid protocol clock value")
    if request.issued_at > now_epoch + MAX_CLOCK_SKEW_SECONDS:
        raise AgentProtocolError("Agent request issue time is too far in the future")
    if request.expires_at <= now_epoch:
        raise AgentProtocolError("Agent request has expired")

    return request
