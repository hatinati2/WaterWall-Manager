"""Strict Agent protocol for transferring one generated Client tunnel endpoint.

This protocol runs only on the already authenticated Agent mTLS listener. It does
not participate in enrollment or pairing and never carries the Server graph or
its local final-service destination.
"""
from __future__ import annotations

import ipaddress
import json
import time
import uuid
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, model_validator

TUNNEL_TRANSFER_PROTOCOL_VERSION = 1
MAX_TUNNEL_TRANSFER_MESSAGE_BYTES = 32 * 1024
MAX_TUNNEL_TRANSFER_TTL_SECONDS = 60
MAX_TUNNEL_TRANSFER_CLOCK_SKEW_SECONDS = 30

_UUID_PATTERN = (
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
UUIDString = Annotated[str, Field(pattern=_UUID_PATTERN)]
EpochSeconds = Annotated[int, Field(ge=0, le=2**63 - 1)]
Port = Annotated[int, Field(ge=1, le=65535)]


class TunnelTransferProtocolError(ValueError):
    """Raised when an Agent tunnel-transfer message is invalid."""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class TransferClientTunnelRequest(_StrictModel):
    """Import one generated Client graph into the receiving Manager's local Core."""

    tunnel_transfer_protocol_version: Literal[1]
    request_id: UUIDString
    transfer_id: UUIDString
    issued_at: EpochSeconds
    expires_at: EpochSeconds
    operation: Literal["waterwall.tunnel.client.transfer"]
    local_role: Literal["client"]
    name: Annotated[str, Field(min_length=1, max_length=80)]
    client_config: dict[str, Any]
    listen_address: Annotated[str, Field(min_length=2, max_length=64)]
    listen_port: Port

    @model_validator(mode="after")
    def validate_transfer_contract(self) -> TransferClientTunnelRequest:
        for field_name in ("request_id", "transfer_id"):
            value = getattr(self, field_name)
            try:
                canonical = str(uuid.UUID(value))
            except (ValueError, AttributeError, TypeError):
                raise ValueError(f"{field_name} must be a UUID") from None
            if canonical != value:
                raise ValueError(f"{field_name} must be a canonical lowercase UUID")
        if self.transfer_id != self.request_id:
            raise ValueError("transfer_id must match the replay-protected request_id")

        if self.expires_at <= self.issued_at:
            raise ValueError("Transfer expiry must follow its issue time")
        if self.expires_at - self.issued_at > MAX_TUNNEL_TRANSFER_TTL_SECONDS:
            raise ValueError("Transfer lifetime exceeds the protocol limit")
        if self.name != self.name.strip() or any(
            ord(character) < 32 or ord(character) == 127 for character in self.name
        ):
            raise ValueError("Tunnel name contains invalid whitespace or control characters")

        try:
            address = ipaddress.ip_address(self.listen_address)
        except ValueError:
            raise ValueError("Client listen address must be a loopback IP literal") from None
        if not address.is_loopback or address.compressed != self.listen_address:
            raise ValueError("Client listen address must be a canonical loopback IP literal")
        return self


_TRANSFER_REQUEST_ADAPTER = TypeAdapter(TransferClientTunnelRequest)


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise TunnelTransferProtocolError("Duplicate JSON object keys are not allowed")
        result[key] = value
    return result


def parse_transfer_client_tunnel_request(
    raw_message: bytes | bytearray,
    *,
    now_epoch: int | None = None,
) -> TransferClientTunnelRequest:
    """Parse a bounded, strict, short-lived request after its mTLS peer is authenticated."""
    if not isinstance(raw_message, (bytes, bytearray)):
        raise TunnelTransferProtocolError("Transfer messages must be UTF-8 bytes")
    if not raw_message or len(raw_message) > MAX_TUNNEL_TRANSFER_MESSAGE_BYTES:
        raise TunnelTransferProtocolError("Transfer message size is outside the protocol limit")
    try:
        decoded = bytes(raw_message).decode("utf-8")
    except UnicodeDecodeError:
        raise TunnelTransferProtocolError("Transfer message must be valid UTF-8") from None
    try:
        payload = json.loads(decoded, object_pairs_hook=_reject_duplicate_keys)
    except TunnelTransferProtocolError:
        raise
    except (json.JSONDecodeError, RecursionError):
        raise TunnelTransferProtocolError("Transfer message is not valid strict JSON") from None
    if not isinstance(payload, dict):
        raise TunnelTransferProtocolError("Transfer request must be a JSON object")

    now = int(time.time()) if now_epoch is None else now_epoch
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise TunnelTransferProtocolError("Transfer protocol clock value is invalid")
    expires_at = payload.get("expires_at")
    if isinstance(expires_at, int) and not isinstance(expires_at, bool) and expires_at <= now:
        raise TunnelTransferProtocolError("Transfer request has expired")

    try:
        request = _TRANSFER_REQUEST_ADAPTER.validate_python(payload, strict=True)
    except ValidationError:
        raise TunnelTransferProtocolError("Transfer request does not match the strict Client transfer contract") from None
    if request.issued_at > now + MAX_TUNNEL_TRANSFER_CLOCK_SKEW_SECONDS:
        raise TunnelTransferProtocolError("Transfer request issue time is too far in the future")
    if request.expires_at <= now:
        raise TunnelTransferProtocolError("Transfer request has expired")
    return request
