"""Direct, one-time TLS pairing exchange for two WaterWall Manager panels.

The initiating Manager sends only a signed public-key proof. Its Ed25519
private key remains local. The receiving Manager's CA is pinned from the
short-lived invitation code and TLS 1.3 hostname verification stays enabled.
"""
from __future__ import annotations

import base64
import binascii
import json
import socket
import ssl
import struct
import time
from pathlib import Path
from typing import Any

from waterwall_manager.agent_pairing import (
    BUNDLE_VERSION,
    INVITATION_FORMAT,
    AgentPairingError,
    accept_pairing_request,
    create_connection_response_bundle,
    _endpoint,
    _endpoint_role,
    _validate_server_ca,
)
from waterwall_manager.agents.registry import (
    AgentRegistryError,
    approve_agent,
)

PAIRING_CODE_PREFIX = "WWM1."
_MAX_CODE_BYTES = 96 * 1024
_MAX_FRAME_BYTES = 64 * 1024
_MAX_CONNECTION_SECONDS = 10.0


class AgentPairingExchangeError(ValueError):
    """A safe error raised while exchanging a one-time pairing code."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AgentPairingExchangeError("The pairing message contains duplicate fields.")
        result[key] = value
    return result


def _decode_json(raw: bytes) -> dict[str, Any]:
    if not raw or len(raw) > _MAX_FRAME_BYTES:
        raise AgentPairingExchangeError("The pairing message is empty or too large.")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise AgentPairingExchangeError("The pairing message is not valid JSON.") from None
    if not isinstance(value, dict):
        raise AgentPairingExchangeError("The pairing message has an invalid structure.")
    return value


def encode_pairing_code(invitation: dict[str, Any]) -> str:
    """Encode the existing short-lived invitation into a compact pasteable code."""
    required = {
        "format", "version", "manager_id", "token", "created_at", "expires_at",
        "listener", "endpoint_role", "manager_ca_pem",
    }
    if not isinstance(invitation, dict) or set(invitation) != required:
        raise AgentPairingExchangeError("The Manager invitation has an unsupported structure.")
    if invitation.get("format") != INVITATION_FORMAT or invitation.get("version") != BUNDLE_VERSION:
        raise AgentPairingExchangeError("The Manager invitation version is unsupported.")
    payload = json.dumps(
        invitation,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if len(payload) > _MAX_CODE_BYTES:
        raise AgentPairingExchangeError("The Manager invitation is too large to encode.")
    return PAIRING_CODE_PREFIX + base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def decode_pairing_code(code: object, *, now_epoch: int | None = None) -> dict[str, Any]:
    """Decode and validate the shape of a WWM1 code before network use."""
    if (
        not isinstance(code, str)
        or not code.startswith(PAIRING_CODE_PREFIX)
        or len(code) > (_MAX_CODE_BYTES * 4 // 3) + len(PAIRING_CODE_PREFIX) + 8
    ):
        raise AgentPairingExchangeError("Enter a valid WaterWall Manager connection code.")
    encoded = code[len(PAIRING_CODE_PREFIX):]
    if not encoded or any(character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for character in encoded):
        raise AgentPairingExchangeError("The connection code contains invalid characters.")
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except (ValueError, binascii.Error):
        raise AgentPairingExchangeError("The connection code could not be decoded.") from None
    if len(raw) > _MAX_CODE_BYTES:
        raise AgentPairingExchangeError("The connection code is too large.")
    invitation = _decode_json(raw)
    required = {
        "format", "version", "manager_id", "token", "created_at", "expires_at",
        "listener", "endpoint_role", "manager_ca_pem",
    }
    if set(invitation) != required:
        raise AgentPairingExchangeError("The connection code has missing or unsupported fields.")
    if invitation.get("format") != INVITATION_FORMAT or invitation.get("version") != BUNDLE_VERSION:
        raise AgentPairingExchangeError("The connection code version is unsupported.")
    manager_id = invitation.get("manager_id")
    token = invitation.get("token")
    created_at = invitation.get("created_at")
    expires_at = invitation.get("expires_at")
    if (
        not isinstance(manager_id, str)
        or not isinstance(token, str)
        or not isinstance(created_at, int)
        or isinstance(created_at, bool)
        or not isinstance(expires_at, int)
        or isinstance(expires_at, bool)
        or expires_at <= created_at
        or expires_at - created_at > 600
    ):
        raise AgentPairingExchangeError("The connection code has invalid invitation metadata.")
    try:
        import uuid
        if str(uuid.UUID(manager_id)) != manager_id:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise AgentPairingExchangeError("The connection code Manager identity is invalid.") from None
    from waterwall_manager.agents.registry import PAIRING_TOKEN_PATTERN
    if not PAIRING_TOKEN_PATTERN.fullmatch(token):
        raise AgentPairingExchangeError("The connection code token is invalid.")
    if now_epoch is None:
        now_epoch = int(time.time())
    if expires_at <= now_epoch:
        raise AgentPairingExchangeError("This connection code has expired. Create a new code on the other Manager.")
    if created_at > now_epoch + 30:
        raise AgentPairingExchangeError("The connection code was issued with an invalid time.")
    try:
        _endpoint(invitation.get("listener"))
        _endpoint_role(invitation.get("endpoint_role"))
        ca_pem = invitation.get("manager_ca_pem")
        if not isinstance(ca_pem, str) or "PRIVATE KEY" in ca_pem or len(ca_pem) > 32 * 1024:
            raise ValueError
        _validate_server_ca(ca_pem.encode("ascii"))
    except (AgentPairingError, ValueError, UnicodeError):
        raise AgentPairingExchangeError("The connection code trust or endpoint data is invalid.") from None
    return invitation


def _read_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise AgentPairingExchangeError("The other Manager closed the pairing connection.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def exchange_pairing_bootstrap(
    invitation: dict[str, Any],
    request_bundle: dict[str, Any],
    *,
    timeout_seconds: float = _MAX_CONNECTION_SECONDS,
) -> dict[str, Any]:
    """Send one signed request over server-authenticated TLS 1.3 and get its certificate."""
    try:
        endpoint = _endpoint(invitation.get("listener"))
        ca_pem = invitation["manager_ca_pem"]
        _validate_server_ca(ca_pem.encode("ascii"))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.load_verify_locations(cadata=ca_pem)
        payload = json.dumps(
            {
                "protocol_version": 1,
                "operation": "agent.pairing.bootstrap",
                "request_bundle": request_bundle,
            },
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        if not payload or len(payload) > _MAX_FRAME_BYTES:
            raise AgentPairingExchangeError("The signed pairing request is too large.")
        frame = struct.pack("!I", len(payload)) + payload
        with socket.create_connection(
            (endpoint["host"], endpoint["port"]),
            timeout=timeout_seconds,
        ) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=endpoint["server_name"]) as tls_socket:
                tls_socket.settimeout(timeout_seconds)
                tls_socket.sendall(frame)
                header = _read_exact(tls_socket, 4)
                response_size = struct.unpack("!I", header)[0]
                if not 1 <= response_size <= _MAX_FRAME_BYTES:
                    raise AgentPairingExchangeError("The other Manager returned an invalid pairing response.")
                response = _decode_json(_read_exact(tls_socket, response_size))
        if (
            set(response) != {"protocol_version", "status", "response_bundle"}
            or response.get("protocol_version") != 1
            or response.get("status") != "connected"
            or not isinstance(response.get("response_bundle"), dict)
        ):
            raise AgentPairingExchangeError("The other Manager rejected the pairing request. Create a fresh code and retry.")
        return response["response_bundle"]
    except AgentPairingExchangeError:
        raise
    except (OSError, ssl.SSLError, ValueError, KeyError, TypeError, TimeoutError):
        raise AgentPairingExchangeError(
            "Could not connect to the other Manager. Check the code, listener address and permitted TCP access."
        ) from None


def dispatch_pairing_bootstrap(
    state_directory: str | Path,
    raw_message: bytes | bytearray,
) -> dict[str, Any]:
    """Accept an exact one-use invite, approve only its declared role, and issue public trust."""
    if not isinstance(raw_message, (bytes, bytearray)):
        raise AgentPairingExchangeError("The pairing message must be bytes.")
    envelope = _decode_json(bytes(raw_message))
    if (
        set(envelope) != {"protocol_version", "operation", "request_bundle"}
        or envelope.get("protocol_version") != 1
        or envelope.get("operation") != "agent.pairing.bootstrap"
        or not isinstance(envelope.get("request_bundle"), dict)
    ):
        raise AgentPairingExchangeError("The unauthenticated listener accepts only one-time pairing requests.")
    state_path = Path(state_directory)
    try:
        accepted = accept_pairing_request(
            state_path,
            request_bundle_text=json.dumps(
                envelope["request_bundle"],
                ensure_ascii=True,
                separators=(",", ":"),
                allow_nan=False,
            ),
        )
        agent_id = accepted["agent_id"]
        if accepted["status"] == "pending_approval":
            approve_agent(state_path / "agents.sqlite3", agent_id)
        elif accepted["status"] != "approved":
            raise AgentPairingExchangeError("The Agent identity is not eligible for pairing.")
        # Invitation creation on this Manager is the explicit authorization for
        # only the endpoint role signed into that invitation.
        from waterwall_manager.agent_pairing import grant_incoming_pairing_role
        granted_role = grant_incoming_pairing_role(state_path, agent_id=agent_id)
        if granted_role not in {"client", "server"}:
            raise AgentPairingExchangeError("The invitation has no valid endpoint-role grant.")
        response_bundle = create_connection_response_bundle(state_path, agent_id=agent_id)
    except AgentPairingExchangeError:
        raise
    except (AgentPairingError, AgentRegistryError, KeyError, TypeError, OSError):
        raise AgentPairingExchangeError("The pairing request was rejected or could not be approved safely.") from None
    return {
        "protocol_version": 1,
        "status": "connected",
        "response_bundle": response_bundle,
    }
