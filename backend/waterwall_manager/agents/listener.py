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
    dispatch_authenticated_agent_tunnel_transfer_request,
)
from waterwall_manager.agents.noise_pairing import (
    NOISE_ID_BYTES,
    NOISE_PREFACE,
    NoisePairingError,
    serve_noise_pairing_session,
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
    authenticate_agent_tunnel_transfer_request,
)
from waterwall_manager.agents.tunnel_transfer_protocol import TunnelTransferProtocolError

LOGGER = logging.getLogger(__name__)

_HEADER_BYTES = 4
_MAX_CONCURRENT_CONNECTIONS = 16
_CONNECTION_READ_TIMEOUT_SECONDS = 5.0
_OPERATION_TIMEOUT_SECONDS = 20.0
_WRITE_TIMEOUT_SECONDS = 3.0
_CLOSE_TIMEOUT_SECONDS = 2.0
_TLS_RECORD_PREFIX = b"\x16\x03"
_TLS_RECORD_VERSIONS = {1, 2, 3, 4}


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
        or tls_context.verify_mode != ssl.CERT_REQUIRED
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
            await _write_rejection(writer)
            return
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
                try:
                    authenticated_tunnel_transfer = await asyncio.to_thread(
                        authenticate_agent_tunnel_transfer_request,
                        database_path,
                        peer_certificate_der=peer_certificate_der,
                        raw_message=raw_message,
                    )
                except TunnelTransferProtocolError:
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
                            dispatch_authenticated_agent_tunnel_transfer_request,
                            authenticated_tunnel_transfer,
                            database_path=str(database_path),
                        ),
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


async def _read_noise_frame(reader: asyncio.StreamReader) -> bytes:
    header = await asyncio.wait_for(reader.readexactly(4), timeout=_CONNECTION_READ_TIMEOUT_SECONDS)
    size = struct.unpack("!I", header)[0]
    if not 1 <= size <= 64 * 1024:
        raise NoisePairingError("The Noise frame length is invalid.")
    return await asyncio.wait_for(
        reader.readexactly(size),
        timeout=_CONNECTION_READ_TIMEOUT_SECONDS,
    )


async def _write_noise_frame(writer: asyncio.StreamWriter, message: bytes) -> None:
    if not message or len(message) > 64 * 1024:
        raise NoisePairingError("The Noise frame exceeds its size limit.")
    writer.write(struct.pack("!I", len(message)) + message)
    await asyncio.wait_for(writer.drain(), timeout=_WRITE_TIMEOUT_SECONDS)


async def _proxy_tls_connection(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    initial_bytes: bytes,
    backend_port: int,
) -> None:
    """Forward legacy mTLS connections to a loopback-only TLS backend."""
    backend_reader, backend_writer = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", backend_port),
        timeout=_CONNECTION_READ_TIMEOUT_SECONDS,
    )
    backend_writer.write(initial_bytes)
    await asyncio.wait_for(backend_writer.drain(), timeout=_WRITE_TIMEOUT_SECONDS)

    async def relay(source: asyncio.StreamReader, destination: asyncio.StreamWriter) -> None:
        while True:
            chunk = await source.read(64 * 1024)
            if not chunk:
                return
            destination.write(chunk)
            await destination.drain()

    tasks = {
        asyncio.create_task(relay(reader, backend_writer)),
        asyncio.create_task(relay(backend_reader, writer)),
    }
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        backend_writer.close()
        try:
            await asyncio.wait_for(backend_writer.wait_closed(), timeout=_CLOSE_TIMEOUT_SECONDS)
        except (TimeoutError, OSError, ssl.SSLError):
            pass


class _AgentListenerServers:
    """Expose one public front door while keeping the legacy TLS backend loopback-only."""

    def __init__(self, front: asyncio.Server, tls_backend: asyncio.Server) -> None:
        self._front = front
        self._tls_backend = tls_backend

    @property
    def sockets(self):
        return self._front.sockets

    async def __aenter__(self):
        await self._tls_backend.__aenter__()
        await self._front.__aenter__()
        return self

    async def __aexit__(self, exc_type, exc_value, traceback):
        self.close()
        await self.wait_closed()

    def serve_forever(self):
        return self._front.serve_forever()

    def close(self) -> None:
        self._front.close()
        self._tls_backend.close()

    async def wait_closed(self) -> None:
        await asyncio.gather(self._front.wait_closed(), self._tls_backend.wait_closed())


async def start_agent_listener(
    state_directory: str | Path,
    *,
    listen_host: str,
    listen_port: int,
    tls_context: ssl.SSLContext,
    max_connections: int = _MAX_CONCURRENT_CONNECTIONS,
    allow_pairing_bootstrap: bool = False,
) -> _AgentListenerServers:
    """Start one public TCP endpoint for Noise pairing and existing mTLS Agent traffic.

    The front door recognizes the fixed WWMN preface for one-time Noise-PSK
    pairing. TLS records are forwarded byte-for-byte to a TLS backend bound only
    to loopback, preserving all existing authenticated Agent operations on the
    same public address and port. No additional public listener or firewall
    operation is created.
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
    frontdoor_semaphore = asyncio.Semaphore(max_connections)

    async def tls_client_connected(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        await _handle_connection(
            reader,
            writer,
            database_path=database_path,
            state_directory=state_path,
            semaphore=semaphore,
        )

    tls_backend = await asyncio.start_server(
        tls_client_connected,
        host="127.0.0.1",
        port=0,
        ssl=tls_context,
        limit=MAX_AGENT_MESSAGE_BYTES + _HEADER_BYTES,
        ssl_handshake_timeout=_CONNECTION_READ_TIMEOUT_SECONDS,
        ssl_shutdown_timeout=_CLOSE_TIMEOUT_SECONDS,
    )
    backend_sockets = tls_backend.sockets or []
    if not backend_sockets:
        tls_backend.close()
        await tls_backend.wait_closed()
        raise AgentListenerError("The local Agent TLS backend could not bind.")

    backend_port = int(backend_sockets[0].getsockname()[1])

    async def frontdoor_connected(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        acquired = False
        frontdoor_acquired = False
        try:
            await asyncio.wait_for(frontdoor_semaphore.acquire(), timeout=0.1)
            frontdoor_acquired = True
            prefix = await asyncio.wait_for(
                reader.readexactly(4),
                timeout=_CONNECTION_READ_TIMEOUT_SECONDS,
            )
            if prefix == NOISE_PREFACE:
                if not allow_pairing_bootstrap:
                    return
                invitation_id = await asyncio.wait_for(
                    reader.readexactly(NOISE_ID_BYTES),
                    timeout=_CONNECTION_READ_TIMEOUT_SECONDS,
                )
                await asyncio.wait_for(semaphore.acquire(), timeout=0.1)
                acquired = True
                await serve_noise_pairing_session(
                    state_path,
                    invitation_id,
                    receive_frame=lambda: _read_noise_frame(reader),
                    send_frame=lambda message: _write_noise_frame(writer, message),
                )
                return
            if len(prefix) == 4 and prefix[:2] == _TLS_RECORD_PREFIX and prefix[2] in _TLS_RECORD_VERSIONS:
                await _proxy_tls_connection(reader, writer, prefix, backend_port)
        except asyncio.CancelledError:
            raise
        except (
            NoisePairingError,
            TimeoutError,
            asyncio.IncompleteReadError,
            OSError,
            ssl.SSLError,
            ValueError,
            RuntimeError,
        ):
            return
        finally:
            if acquired:
                semaphore.release()
            if frontdoor_acquired:
                frontdoor_semaphore.release()
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=_CLOSE_TIMEOUT_SECONDS)
            except (TimeoutError, OSError, ssl.SSLError):
                pass

    try:
        front = await asyncio.start_server(
            frontdoor_connected,
            host=listen_host,
            port=listen_port,
            limit=MAX_AGENT_MESSAGE_BYTES + _HEADER_BYTES,
        )
    except (OSError, ssl.SSLError, ValueError):
        tls_backend.close()
        await tls_backend.wait_closed()
        raise AgentListenerError("Agent listener could not bind the requested address.") from None

    return _AgentListenerServers(front, tls_backend)
