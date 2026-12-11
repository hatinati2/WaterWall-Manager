"""Bounded TLS 1.3 mTLS listener for read-only Agent v1 and prepare-only deployment requests.

The listener handles one length-prefixed request per connection. The separate
deployment contract can stage or cancel only an owner-bound Core config candidate;
it has no activation, shell, arbitrary file, firewall or systemd lifecycle operation.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import ssl
import stat
import struct
from pathlib import Path
from typing import Any

from waterwall_manager.agents.deployment_protocol import DeploymentProtocolError
from waterwall_manager.agents.dispatch import (
    MAX_AGENT_RESPONSE_BYTES,
    AgentDispatchError,
    dispatch_authenticated_agent_deployment_request,
    dispatch_authenticated_agent_multi_tunnel_deployment_request,
    dispatch_authenticated_agent_request,
)
from waterwall_manager.agents.protocol import (
    MAX_AGENT_MESSAGE_BYTES,
    PROTOCOL_VERSION,
)
from waterwall_manager.agents.transport import (
    AgentTransportError,
    authenticate_agent_deployment_request,
    authenticate_agent_multi_tunnel_deployment_request,
    authenticate_agent_request,
)

LOGGER = logging.getLogger(__name__)

_HEADER_BYTES = 4
_MAX_CONCURRENT_CONNECTIONS = 16
_CONNECTION_READ_TIMEOUT_SECONDS = 5.0
_OPERATION_TIMEOUT_SECONDS = 20.0
_WRITE_TIMEOUT_SECONDS = 3.0
_CLOSE_TIMEOUT_SECONDS = 2.0


class AgentListenerError(ValueError):
    """Raised when the Agent listener cannot be safely configured."""


def _validated_state_directory(state_directory: str | Path) -> Path:
    path = Path(state_directory)
    try:
        resolved = path.resolve(strict=True)
        info = resolved.stat()
    except (OSError, RuntimeError):
        raise AgentListenerError("Manager state directory is unavailable.") from None
    if (
        not path.is_absolute()
        or resolved != path
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        raise AgentListenerError("Manager state directory is not private and service-owned.")
    return path


def _validate_listener_options(
    listen_host: str,
    listen_port: int,
    tls_context: ssl.SSLContext,
    max_connections: int,
    allow_pairing_bootstrap: bool = False,
) -> None:
    try:
        ipaddress.ip_address(listen_host)
    except ValueError:
        raise AgentListenerError("Agent listener host must be an explicit IP address.") from None

    if (
        isinstance(listen_port, bool)
        or not isinstance(listen_port, int)
        or not 0 <= listen_port <= 65535
    ):
        raise AgentListenerError("Agent listener port must be between 0 and 65535.")

    if (
        isinstance(max_connections, bool)
        or not isinstance(max_connections, int)
        or not 1 <= max_connections <= _MAX_CONCURRENT_CONNECTIONS
    ):
        raise AgentListenerError(
            f"Agent listener concurrency must be between 1 and {_MAX_CONCURRENT_CONNECTIONS}."
        )

    if (
        tls_context.minimum_version != ssl.TLSVersion.TLSv1_3
        or tls_context.maximum_version != ssl.TLSVersion.TLSv1_3
        or tls_context.verify_mode != (
            ssl.CERT_OPTIONAL if allow_pairing_bootstrap else ssl.CERT_REQUIRED
        )
    ):
        raise AgentListenerError(
            "Agent listener requires TLS 1.3 mTLS or the explicitly enabled pairing-bootstrap policy."
        )


def _encode_frame(payload: dict[str, Any], *, max_bytes: int) -> bytes:
    try:
        body = json.dumps(
            payload,
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise AgentListenerError("Agent response could not be encoded safely.") from None

    if not body or len(body) > max_bytes:
        raise AgentListenerError("Agent frame exceeds the configured size limit.")
    return struct.pack("!I", len(body)) + body


async def _write_rejection(writer: asyncio.StreamWriter) -> None:
    frame = _encode_frame(
        {
            "protocol_version": PROTOCOL_VERSION,
            "status": "rejected",
            "error": "request_rejected",
        },
        max_bytes=MAX_AGENT_RESPONSE_BYTES,
    )
    writer.write(frame)
    await asyncio.wait_for(writer.drain(), timeout=_WRITE_TIMEOUT_SECONDS)


async def _handle_connection(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    database_path: Path,
    state_directory: Path,
    semaphore: asyncio.Semaphore,
    allow_pairing_bootstrap: bool,
) -> None:
    acquired = False
    try:
        try:
            await asyncio.wait_for(semaphore.acquire(), timeout=0.1)
            acquired = True
        except TimeoutError:
            return

        header = await asyncio.wait_for(
            reader.readexactly(_HEADER_BYTES),
            timeout=_CONNECTION_READ_TIMEOUT_SECONDS,
        )
        request_size = struct.unpack("!I", header)[0]
        if not 1 <= request_size <= MAX_AGENT_MESSAGE_BYTES:
            await _write_rejection(writer)
            return

        raw_message = await asyncio.wait_for(
            reader.readexactly(request_size),
            timeout=_CONNECTION_READ_TIMEOUT_SECONDS,
        )
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is None:
            await _write_rejection(writer)
            return
        peer_certificate_der = ssl_object.getpeercert(binary_form=True)
        if not peer_certificate_der:
            if not allow_pairing_bootstrap:
                await _write_rejection(writer)
                return
            # This unauthenticated TLS path is intentionally limited to the
            # signed, one-use enrollment envelope; it cannot reach normal
            # Agent dispatch or any Core lifecycle operation.
            from waterwall_manager.agent_pairing_exchange import dispatch_pairing_bootstrap

            response = await asyncio.wait_for(
                asyncio.to_thread(dispatch_pairing_bootstrap, state_directory, raw_message),
                timeout=_OPERATION_TIMEOUT_SECONDS,
            )
        else:
            try:
                authenticated_deployment = await asyncio.to_thread(
                    authenticate_agent_deployment_request,
                    database_path,
                    peer_certificate_der=peer_certificate_der,
                    raw_message=raw_message,
                )
            except DeploymentProtocolError:
                try:
                    authenticated_multi_tunnel = await asyncio.to_thread(
                        authenticate_agent_multi_tunnel_deployment_request,
                        database_path,
                        peer_certificate_der=peer_certificate_der,
                        raw_message=raw_message,
                    )
                except DeploymentProtocolError:
                    # Read-only protocol v1 remains separate. Only a valid
                    # authenticated envelope reaches the existing dispatcher.
                    authenticated = await asyncio.to_thread(
                        authenticate_agent_request,
                        database_path,
                        peer_certificate_der=peer_certificate_der,
                        raw_message=raw_message,
                    )
                    response = await asyncio.wait_for(
                        asyncio.to_thread(dispatch_authenticated_agent_request, authenticated),
                        timeout=_OPERATION_TIMEOUT_SECONDS,
                    )
                else:
                    response = await asyncio.wait_for(
                        asyncio.to_thread(
                            dispatch_authenticated_agent_multi_tunnel_deployment_request,
                            authenticated_multi_tunnel,
                            database_path=str(database_path),
                        ),
                        timeout=_OPERATION_TIMEOUT_SECONDS,
                    )
            else:
                response = await asyncio.wait_for(
                    asyncio.to_thread(
                        dispatch_authenticated_agent_deployment_request,
                        authenticated_deployment,
                        database_path=str(database_path),
                    ),
                    timeout=_OPERATION_TIMEOUT_SECONDS,
                )
        frame = _encode_frame(response, max_bytes=MAX_AGENT_RESPONSE_BYTES)
        writer.write(frame)
        await asyncio.wait_for(writer.drain(), timeout=_WRITE_TIMEOUT_SECONDS)
    except asyncio.CancelledError:
        raise
    except (
        AgentTransportError,
        AgentDispatchError,
        AgentListenerError,
        TimeoutError,
        asyncio.IncompleteReadError,
        ssl.SSLError,
        OSError,
        ValueError,
    ):
        try:
            if not writer.is_closing():
                await _write_rejection(writer)
        except (TimeoutError, OSError, ssl.SSLError, AgentListenerError, RuntimeError):
            pass
    finally:
        if acquired:
            semaphore.release()
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=_CLOSE_TIMEOUT_SECONDS)
        except (TimeoutError, OSError, ssl.SSLError):
            pass


async def start_agent_listener(
    state_directory: str | Path,
    *,
    listen_host: str,
    listen_port: int,
    tls_context: ssl.SSLContext,
    max_connections: int = _MAX_CONCURRENT_CONNECTIONS,
    allow_pairing_bootstrap: bool = False,
) -> asyncio.AbstractServer:
    """Start an explicitly configured TLS 1.3 mTLS listener.

    Port zero is permitted for isolated tests; production CLI usage requires an
    explicit non-privileged port. The function never alters firewall settings.
    """
    state_path = _validated_state_directory(state_directory)
    _validate_listener_options(
        listen_host,
        listen_port,
        tls_context,
        max_connections,
        allow_pairing_bootstrap,
    )
    database_path = state_path / "agents.sqlite3"
    semaphore = asyncio.Semaphore(max_connections)

    async def client_connected(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        await _handle_connection(
            reader,
            writer,
            database_path=database_path,
            state_directory=state_path,
            semaphore=semaphore,
            allow_pairing_bootstrap=allow_pairing_bootstrap,
        )

    try:
        return await asyncio.start_server(
            client_connected,
            host=listen_host,
            port=listen_port,
            ssl=tls_context,
            limit=MAX_AGENT_MESSAGE_BYTES + _HEADER_BYTES,
            ssl_handshake_timeout=_CONNECTION_READ_TIMEOUT_SECONDS,
            ssl_shutdown_timeout=_CLOSE_TIMEOUT_SECONDS,
        )
    except (OSError, ssl.SSLError, ValueError):
        raise AgentListenerError("Agent listener could not bind the requested address.") from None
