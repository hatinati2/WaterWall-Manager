"""Direct, one-time TLS pairing exchange for two WaterWall Manager panels.

The initiating Manager sends only a signed public-key proof. Its Ed25519
private key remains local. The receiving Manager's CA is pinned from the
short-lived invitation code and TLS 1.3 hostname verification stays enabled.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import socket
import struct
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from noise.exceptions import (
    NoiseHandshakeError,
    NoiseInvalidMessage,
    NoiseMaxNonceError,
    NoisePSKError,
    NoiseValidationError,
    NoiseValueError,
)

from waterwall_manager.agent_pairing import (
    BUNDLE_VERSION,
    INVITATION_FORMAT,
    AgentPairingError,
    _endpoint,
    _endpoint_role,
    _validate_server_ca,
    accept_pairing_request,
    create_connection_response_bundle,
)
from waterwall_manager.agents.ca_store import _load_or_create_manager_ca_material
from waterwall_manager.agents.noise_pairing import (
    MAX_NOISE_MESSAGE_BYTES,
    MAX_NOISE_PAYLOAD_BYTES,
    NOISE_PREFACE,
    build_noise_connection,
)
from waterwall_manager.agents.registry import (
    AgentRegistryError,
    approve_agent,
    derive_pairing_noise_psk,
)

PAIRING_CODE_PREFIX = "WWM1."
_MAX_CODE_BYTES = 96 * 1024
_MAX_FRAME_BYTES = 64 * 1024
_MAX_CONNECTION_SECONDS = 15.0
_WEBSOCKET_PATH_PATTERN = re.compile(
    r"^/[A-Za-z0-9_-]{32,100}/api/agents/pairing/transport$"
)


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


def _canonical_invitation(invitation: dict[str, Any]) -> bytes:
    return json.dumps(
        invitation,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _validate_websocket_endpoint(value: object) -> str:
    if not isinstance(value, dict) or set(value) != {"url"}:
        raise AgentPairingExchangeError("The panel fallback endpoint is invalid.")
    raw_url = value.get("url")
    if not isinstance(raw_url, str) or not 1 <= len(raw_url) <= 2048:
        raise AgentPairingExchangeError("The panel fallback endpoint is invalid.")
    try:
        parsed = urlsplit(raw_url)
        if (
            parsed.scheme not in {"ws", "wss"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or not _WEBSOCKET_PATH_PATTERN.fullmatch(parsed.path)
        ):
            raise ValueError
        host = parsed.hostname.encode("idna").decode("ascii").lower()
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        if not host or not 1 <= port <= 65535:
            raise ValueError
        # Reject non-canonical or ambiguous URLs before using the signed fallback.
        host_display = f"[{host}]" if ":" in host else host
        default_port = 443 if parsed.scheme == "wss" else 80
        authority = host_display if port == default_port else f"{host_display}:{port}"
        canonical = f"{parsed.scheme}://{authority}{parsed.path}"
        if canonical != raw_url:
            raise ValueError
        return canonical
    except (UnicodeError, ValueError, TypeError):
        raise AgentPairingExchangeError("The panel fallback endpoint is invalid.") from None


def encode_pairing_code(
    invitation: dict[str, Any],
    state_directory: str | Path,
) -> str:
    """Sign the invitation with this Manager's private CA and encode it for copy/paste."""
    required = {
        "format", "version", "manager_id", "token", "created_at", "expires_at",
        "listener", "endpoint_role", "manager_ca_pem",
    }
    if not isinstance(invitation, dict) or set(invitation) not in (
        required,
        required | {"websocket"},
    ):
        raise AgentPairingExchangeError("The Manager invitation has an unsupported structure.")
    if "websocket" in invitation:
        _validate_websocket_endpoint(invitation["websocket"])
    if invitation.get("format") != INVITATION_FORMAT or invitation.get("version") != BUNDLE_VERSION:
        raise AgentPairingExchangeError("The Manager invitation version is unsupported.")
    try:
        ca_certificate_pem, ca_private_key_pem, _ = _load_or_create_manager_ca_material(
            state_directory
        )
        if invitation["manager_ca_pem"].encode("ascii") != ca_certificate_pem:
            raise ValueError
        private_key = serialization.load_pem_private_key(ca_private_key_pem, password=None)
        certificate = x509.load_pem_x509_certificate(ca_certificate_pem)
        if (
            not isinstance(private_key, Ed25519PrivateKey)
            or not isinstance(certificate.public_key(), Ed25519PublicKey)
            or private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ) != certificate.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ):
            raise ValueError
        signature = base64.urlsafe_b64encode(
            private_key.sign(_canonical_invitation(invitation))
        ).decode("ascii").rstrip("=")
    except (OSError, ValueError, TypeError, UnicodeError):
        raise AgentPairingExchangeError("This Manager could not authenticate its connection invitation.") from None
    code_document = {
        "invitation": invitation,
        "signature": signature,
    }
    payload = json.dumps(
        code_document,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if len(payload) > _MAX_CODE_BYTES:
        raise AgentPairingExchangeError("The Manager invitation is too large to encode.")
    return PAIRING_CODE_PREFIX + base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def decode_pairing_code(code: object, *, now_epoch: int | None = None) -> dict[str, Any]:
    """Decode, authenticate and validate a signed WWM1 code before network use."""
    if (
        not isinstance(code, str)
        or not code.startswith(PAIRING_CODE_PREFIX)
        or len(code) > (_MAX_CODE_BYTES * 4 // 3) + len(PAIRING_CODE_PREFIX) + 8
    ):
        raise AgentPairingExchangeError("Enter a valid WaterWall Manager connection code.")
    encoded = code[len(PAIRING_CODE_PREFIX):]
    if not encoded or any(
        character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for character in encoded
    ):
        raise AgentPairingExchangeError("The connection code contains invalid characters.")
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except (ValueError, binascii.Error):
        raise AgentPairingExchangeError("The connection code could not be decoded.") from None
    if len(raw) > _MAX_CODE_BYTES:
        raise AgentPairingExchangeError("The connection code is too large.")
    code_document = _decode_json(raw)
    if set(code_document) != {"invitation", "signature"}:
        raise AgentPairingExchangeError("The connection code has missing or unsupported fields.")
    invitation = code_document.get("invitation")
    signature_text = code_document.get("signature")
    required = {
        "format", "version", "manager_id", "token", "created_at", "expires_at",
        "listener", "endpoint_role", "manager_ca_pem",
    }
    if not isinstance(invitation, dict) or set(invitation) not in (
        required,
        required | {"websocket"},
    ):
        raise AgentPairingExchangeError("The connection code has missing or unsupported fields.")
    if invitation.get("format") != INVITATION_FORMAT or invitation.get("version") != BUNDLE_VERSION:
        raise AgentPairingExchangeError("The connection code version is unsupported.")
    if not isinstance(signature_text, str) or len(signature_text) != 86:
        raise AgentPairingExchangeError("The connection code signature is invalid.")
    try:
        signature = base64.urlsafe_b64decode(signature_text + "=" * (-len(signature_text) % 4))
        ca_pem = invitation.get("manager_ca_pem")
        if (
            not isinstance(ca_pem, str)
            or "PRIVATE KEY" in ca_pem
            or len(ca_pem) > 32 * 1024
        ):
            raise ValueError
        ca_certificate = x509.load_pem_x509_certificate(ca_pem.encode("ascii"))
        ca_public_key = ca_certificate.public_key()
        if not isinstance(ca_public_key, Ed25519PublicKey) or len(signature) != 64:
            raise ValueError
        ca_public_key.verify(signature, _canonical_invitation(invitation))
        _validate_server_ca(ca_pem.encode("ascii"))
    except (InvalidSignature, ValueError, TypeError, UnicodeError):
        raise AgentPairingExchangeError("The connection code signature or Manager CA is invalid.") from None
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
        if "websocket" in invitation:
            _validate_websocket_endpoint(invitation["websocket"])
    except AgentPairingError:
        raise AgentPairingExchangeError("The connection code endpoint data is invalid.") from None
    return invitation


def _read_exact(sock: socket.socket, count: int) -> bytes:
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise AgentPairingExchangeError("The pairing frame length is invalid.")
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise AgentPairingExchangeError("The other Manager closed the pairing connection.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _noise_client_exchange(
    invitation: dict[str, Any],
    request_payload: bytes,
    invitation_id: bytes,
    psk: bytes,
    send_frame,
    receive_frame,
) -> dict[str, Any]:
    noise = build_noise_connection(
        initiator=True,
        psk=psk,
        manager_id=invitation["manager_id"],
        invitation_id=invitation_id,
    )
    first_message = bytes(noise.write_message())
    if not first_message or len(first_message) > MAX_NOISE_MESSAGE_BYTES:
        raise AgentPairingExchangeError("The Noise handshake message is invalid.")
    send_frame(first_message)
    second_message = receive_frame()
    if not second_message or len(second_message) > MAX_NOISE_MESSAGE_BYTES:
        raise AgentPairingExchangeError("The other Manager returned an invalid Noise handshake.")
    payload = noise.read_message(second_message)
    if bytes(payload) or not noise.handshake_finished:
        raise AgentPairingExchangeError("The other Manager could not authenticate the invitation.")

    if not request_payload or len(request_payload) > MAX_NOISE_PAYLOAD_BYTES:
        raise AgentPairingExchangeError("The signed pairing request is too large.")
    send_frame(noise.encrypt(request_payload))
    encrypted_response = receive_frame()
    if not encrypted_response or len(encrypted_response) > MAX_NOISE_MESSAGE_BYTES:
        raise AgentPairingExchangeError("The other Manager returned an invalid encrypted response.")
    try:
        raw_response = noise.decrypt(encrypted_response)
    except (
        NoiseInvalidMessage,
        NoiseMaxNonceError,
        NoiseHandshakeError,
        ValueError,
    ):
        raise AgentPairingExchangeError("The other Manager's response could not be authenticated.") from None
    response = _decode_json(raw_response)
    if (
        set(response) != {"protocol_version", "status", "response_bundle"}
        or response.get("protocol_version") != 1
        or response.get("status") != "connected"
        or not isinstance(response.get("response_bundle"), dict)
    ):
        raise AgentPairingExchangeError(
            "The other Manager rejected the pairing request. Create a fresh code and retry."
        )
    return response["response_bundle"]


def _send_tcp_frame(sock: socket.socket, message: bytes) -> None:
    if not message or len(message) > MAX_NOISE_MESSAGE_BYTES:
        raise AgentPairingExchangeError("The Noise message exceeds its size limit.")
    sock.sendall(struct.pack("!I", len(message)) + message)


def _receive_tcp_frame(sock: socket.socket) -> bytes:
    header = _read_exact(sock, 4)
    size = struct.unpack("!I", header)[0]
    if not 1 <= size <= MAX_NOISE_MESSAGE_BYTES:
        raise AgentPairingExchangeError("The other Manager returned an invalid Noise frame.")
    return _read_exact(sock, size)


def _exchange_over_tcp(
    invitation: dict[str, Any],
    request_payload: bytes,
    invitation_id: bytes,
    psk: bytes,
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    endpoint = _endpoint(invitation.get("listener"))
    with socket.create_connection(
        (endpoint["host"], endpoint["port"]),
        timeout=timeout_seconds,
    ) as sock:
        sock.settimeout(timeout_seconds)
        sock.sendall(NOISE_PREFACE + invitation_id)
        return _noise_client_exchange(
            invitation,
            request_payload,
            invitation_id,
            psk,
            lambda message: _send_tcp_frame(sock, message),
            lambda: _receive_tcp_frame(sock),
        )


def _exchange_over_websocket(
    invitation: dict[str, Any],
    request_payload: bytes,
    invitation_id: bytes,
    psk: bytes,
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    websocket_endpoint = _validate_websocket_endpoint(invitation["websocket"])
    try:
        from websockets.exceptions import WebSocketException
        from websockets.sync.client import connect
    except ImportError:
        raise AgentPairingExchangeError("The panel fallback transport is unavailable.") from None

    try:
        with connect(
            websocket_endpoint,
            subprotocols=["wwm-noise-v1"],
            open_timeout=timeout_seconds,
            close_timeout=2,
            max_size=MAX_NOISE_MESSAGE_BYTES,
            ping_interval=20,
            ping_timeout=timeout_seconds,
        ) as websocket:
            websocket.send(NOISE_PREFACE + invitation_id)
            def send_message(message: bytes) -> None:
                websocket.send(message)

            def receive_message() -> bytes:
                message = websocket.recv(timeout=timeout_seconds)
                if not isinstance(message, bytes):
                    raise AgentPairingExchangeError("The panel fallback returned a non-binary frame.")
                return message

            return _noise_client_exchange(
                invitation,
                request_payload,
                invitation_id,
                psk,
                send_message,
                receive_message,
            )
    except AgentPairingExchangeError:
        raise
    except (OSError, TimeoutError, WebSocketException, ValueError, NoiseHandshakeError, NoiseInvalidMessage):
        raise AgentPairingExchangeError("The panel fallback could not complete the Noise pairing exchange.") from None


def exchange_pairing_bootstrap(
    invitation: dict[str, Any],
    request_bundle: dict[str, Any],
    *,
    timeout_seconds: float = _MAX_CONNECTION_SECONDS,
) -> dict[str, Any]:
    """Pair over invitation-bound Noise PSK, preferring TCP then the panel WebSocket route."""
    try:
        _endpoint(invitation.get("listener"))
        token = invitation.get("token")
        if not isinstance(token, str):
            raise AgentPairingExchangeError("The pairing invitation token is invalid.")
        invitation_id = hashlib.sha256(token.encode("ascii")).digest()
        psk = derive_pairing_noise_psk(token)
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
        try:
            return _exchange_over_tcp(
                invitation,
                payload,
                invitation_id,
                psk,
                timeout_seconds=timeout_seconds,
            )
        except (
            AgentPairingExchangeError,
            OSError,
            TimeoutError,
            ValueError,
            TypeError,
            NoiseHandshakeError,
            NoiseInvalidMessage,
            NoiseMaxNonceError,
            NoisePSKError,
            NoiseValueError,
            NoiseValidationError,
        ):
            if "websocket" not in invitation:
                raise AgentPairingExchangeError(
                    "The direct TCP pairing exchange could not be completed."
                ) from None
        return _exchange_over_websocket(
            invitation,
            payload,
            invitation_id,
            psk,
            timeout_seconds=timeout_seconds,
        )
    except AgentPairingExchangeError:
        raise
    except (OSError, ValueError, KeyError, TypeError, TimeoutError):
        raise AgentPairingExchangeError(
            "Could not connect to the other Manager over the available pairing transports."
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
