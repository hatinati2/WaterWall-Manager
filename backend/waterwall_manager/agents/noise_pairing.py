"""Noise-PSK transport used only by the one-time Manager pairing bootstrap.

The public invitation identifier selects a short-lived, service-stored PSK. The
identifier is not a credential; possession of the invitation-derived PSK is
required to authenticate the Noise transcript and exchange the enrollment
request and response.
"""
from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from pathlib import Path

from noise.connection import NoiseConnection
from noise.exceptions import (
    NoiseHandshakeError,
    NoiseInvalidMessage,
    NoiseMaxNonceError,
)

from waterwall_manager.agents.registry import (
    AgentRegistryError,
    get_pairing_noise_credentials,
)

NOISE_PREFACE = b"WWMN"
NOISE_PROTOCOL = b"Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s"
NOISE_PROLOGUE = b"WaterWall-Manager-Agent-Pairing-v1\x00"
NOISE_ID_BYTES = 32
MAX_NOISE_MESSAGE_BYTES = 64 * 1024
MAX_NOISE_PAYLOAD_BYTES = 48 * 1024

ReceiveFrame = Callable[[], Awaitable[bytes]]
SendFrame = Callable[[bytes], Awaitable[None]]


class NoisePairingError(ValueError):
    """Raised when an invitation-bound Noise pairing session is invalid."""


def build_noise_connection(
    *,
    initiator: bool,
    psk: bytes,
    manager_id: str,
    invitation_id: bytes,
) -> NoiseConnection:
    if len(psk) != 32 or len(invitation_id) != NOISE_ID_BYTES:
        raise NoisePairingError("The pairing key or invitation identifier is invalid.")
    connection = NoiseConnection.from_name(NOISE_PROTOCOL)
    connection.set_psks(psk=psk)
    prologue = (
        NOISE_PROLOGUE
        + manager_id.encode("ascii")
        + b"\x00"
        + invitation_id
    )
    connection.set_prologue(prologue)
    if initiator:
        connection.set_as_initiator()
    else:
        connection.set_as_responder()
    connection.start_handshake()
    return connection


async def serve_noise_pairing_session(
    state_directory: str | Path,
    invitation_id: bytes,
    *,
    receive_frame: ReceiveFrame,
    send_frame: SendFrame,
) -> None:
    """Authenticate and process exactly one invitation-bound pairing exchange."""
    if len(invitation_id) != NOISE_ID_BYTES:
        raise NoisePairingError("The pairing invitation identifier is invalid.")
    try:
        manager_id, psk = get_pairing_noise_credentials(
            Path(state_directory) / "agents.sqlite3",
            invitation_id.hex(),
        )
    except AgentRegistryError:
        # Unknown or expired invitation IDs receive no protocol response.
        raise NoisePairingError("The pairing invitation is unavailable.") from None

    noise = build_noise_connection(
        initiator=False,
        psk=psk,
        manager_id=manager_id,
        invitation_id=invitation_id,
    )
    first_message = await receive_frame()
    if not first_message or len(first_message) > MAX_NOISE_MESSAGE_BYTES:
        raise NoisePairingError("The Noise handshake message is invalid.")
    try:
        payload = noise.read_message(first_message)
    except (NoiseHandshakeError, NoiseInvalidMessage, NoiseMaxNonceError, ValueError):
        raise NoisePairingError("The Noise invitation proof was rejected.") from None
    if bytes(payload):
        raise NoisePairingError("The Noise handshake payload is not supported.")
    if not noise.handshake_finished:
        second_message = bytes(noise.write_message())
        if not second_message or len(second_message) > MAX_NOISE_MESSAGE_BYTES:
            raise NoisePairingError("The Noise handshake response is invalid.")
        await send_frame(second_message)
    if not noise.handshake_finished:
        raise NoisePairingError("The Noise handshake did not finish.")

    encrypted_request = await receive_frame()
    if not encrypted_request or len(encrypted_request) > MAX_NOISE_MESSAGE_BYTES:
        raise NoisePairingError("The encrypted pairing request is invalid.")
    try:
        request_message = noise.decrypt(encrypted_request)
    except (NoiseInvalidMessage, NoiseMaxNonceError, NoiseHandshakeError, ValueError):
        raise NoisePairingError("The encrypted pairing request could not be authenticated.") from None
    if not request_message or len(request_message) > MAX_NOISE_PAYLOAD_BYTES:
        raise NoisePairingError("The pairing request exceeds its size limit.")

    # Imported lazily to keep the transport independent from the pairing workflow.
    from waterwall_manager.agent_pairing_exchange import dispatch_pairing_bootstrap

    response = await asyncio.to_thread(dispatch_pairing_bootstrap, state_directory, request_message)
    encoded_response = json.dumps(
        response,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if not encoded_response or len(encoded_response) > MAX_NOISE_PAYLOAD_BYTES:
        raise NoisePairingError("The pairing response exceeds its size limit.")
    await send_frame(noise.encrypt(encoded_response))
