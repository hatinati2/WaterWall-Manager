"""Mutual-TLS and authenticated Agent request primitives.

These helpers do not open sockets or start a listener. A caller may use
`authenticate_agent_request` only with the DER peer certificate obtained from
a successfully completed TLS 1.3 handshake using one of the contexts below.
"""
from __future__ import annotations

import hashlib
import os
import ssl
import stat
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID

from waterwall_manager.agents.deployment_protocol import (
    DeploymentRequest,
    MultiTunnelDeploymentRequest,
    parse_multi_tunnel_deployment_request,
    parse_prepare_deployment_request,
)
from waterwall_manager.agents.protocol import AgentRequest, parse_agent_request
from waterwall_manager.agents.tunnel_transfer_protocol import (
    TransferClientTunnelRequest,
    parse_transfer_client_tunnel_request,
)
from waterwall_manager.agents.registry import (
    AgentPeer,
    AgentRegistryError,
    accept_agent_request_id,
    get_approved_agent_by_fingerprint,
)


class AgentTransportError(ValueError):
    """Raised when TLS configuration or authenticated Agent transport checks fail."""


@dataclass(frozen=True)
class AuthenticatedAgentRequest:
    """A parsed read-only request whose certificate identity and request ID were accepted."""

    peer: AgentPeer
    request: AgentRequest


@dataclass(frozen=True)
class AuthenticatedAgentDeploymentRequest:
    """A separate deployment request from an authenticated, replay-checked mTLS peer."""

    peer: AgentPeer
    request: DeploymentRequest


@dataclass(frozen=True)
class AuthenticatedAgentMultiTunnelDeploymentRequest:
    """A v2 multi-tunnel deployment request from an authenticated, replay-checked mTLS peer."""

    peer: AgentPeer
    request: MultiTunnelDeploymentRequest


@dataclass(frozen=True)
class AuthenticatedAgentTunnelTransferRequest:
    """A Client endpoint transfer from an authenticated, replay-checked mTLS peer."""

    peer: AgentPeer
    request: TransferClientTunnelRequest


def _secure_tls_file(path_value: str | os.PathLike[str], *, private: bool) -> str:
    """Validate a PEM file in a service-owned, owner-only directory."""
    path = Path(path_value)
    if not path.is_absolute():
        raise AgentTransportError("TLS material paths must be absolute")
    try:
        if path.resolve(strict=True) != path:
            raise AgentTransportError("TLS material paths must not traverse symlinks")
        parent_info = path.parent.stat()
        if (
            not stat.S_ISDIR(parent_info.st_mode)
            or parent_info.st_uid != os.geteuid()
            or parent_info.st_mode & 0o077
        ):
            raise AgentTransportError("TLS material directory must be service-owned and mode 0700")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except AgentTransportError:
        raise
    except (OSError, RuntimeError):
        raise AgentTransportError("TLS material file is unavailable") from None

    try:
        info = os.fstat(descriptor)
        unsafe_mode = info.st_mode & 0o077 if private else info.st_mode & 0o022
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or unsafe_mode
            or info.st_nlink != 1
        ):
            raise AgentTransportError("TLS material file has unsafe ownership or permissions")
    finally:
        os.close(descriptor)
    return str(path)


def _configure_tls13(context: ssl.SSLContext) -> ssl.SSLContext:
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options |= ssl.OP_NO_COMPRESSION
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        context.options |= ssl.OP_NO_RENEGOTIATION
    return context


def build_server_tls_context(
    *,
    certificate_path: str | os.PathLike[str],
    private_key_path: str | os.PathLike[str],
    client_ca_path: str | os.PathLike[str],
) -> ssl.SSLContext:
    """Build a TLS 1.3 server context that requires a client certificate."""
    certificate = _secure_tls_file(certificate_path, private=False)
    private_key = _secure_tls_file(private_key_path, private=True)
    client_ca = _secure_tls_file(client_ca_path, private=False)
    if len({certificate, private_key, client_ca}) != 3:
        raise AgentTransportError("TLS certificate, key and trust bundle must be separate files")

    context = _configure_tls13(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    context.verify_mode = ssl.CERT_REQUIRED
    try:
        context.load_verify_locations(cafile=client_ca)
        context.load_cert_chain(certfile=certificate, keyfile=private_key)
    except (OSError, ssl.SSLError):
        raise AgentTransportError("TLS server identity or client trust bundle is invalid") from None
    return context


def build_client_tls_context(
    *,
    certificate_path: str | os.PathLike[str],
    private_key_path: str | os.PathLike[str],
    server_ca_path: str | os.PathLike[str] | None = None,
) -> ssl.SSLContext:
    """Build a TLS 1.3 client context and verify the Manager hostname.

    Supply server_ca_path for a private/self-signed Manager CA. Leave it
    unset for a publicly trusted domain certificate so the operating system's
    standard CA store is used. Certificate verification and hostname checking
    remain mandatory in both modes.
    """
    certificate = _secure_tls_file(certificate_path, private=False)
    private_key = _secure_tls_file(private_key_path, private=True)

    if server_ca_path is None:
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    else:
        server_ca = _secure_tls_file(server_ca_path, private=False)
        if len({certificate, private_key, server_ca}) != 3:
            raise AgentTransportError("TLS certificate, key and trust bundle must be separate files")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            context.load_verify_locations(cafile=server_ca)
        except (OSError, ssl.SSLError):
            raise AgentTransportError("TLS server trust bundle is invalid") from None

    _configure_tls13(context)
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    try:
        context.load_cert_chain(certfile=certificate, keyfile=private_key)
    except (OSError, ssl.SSLError):
        raise AgentTransportError("TLS client identity or server trust bundle is invalid") from None
    return context


def agent_fingerprint_from_certificate(certificate_der: bytes) -> str:
    """Return the registry fingerprint for an Ed25519 public key in a TLS certificate.

    The caller must pass the peer certificate from a TLS connection whose chain
    was already verified by OpenSSL. This helper binds that certificate key to
    the Ed25519 identity recorded during pairing.
    """
    if not isinstance(certificate_der, bytes) or not certificate_der or len(certificate_der) > 64 * 1024:
        raise AgentTransportError("TLS peer certificate is invalid")
    try:
        certificate = x509.load_der_x509_certificate(certificate_der)
        public_key = certificate.public_key()
    except (ValueError, TypeError):
        raise AgentTransportError("TLS peer certificate is invalid") from None
    if not isinstance(public_key, Ed25519PublicKey):
        raise AgentTransportError("Agent TLS certificate must use its enrolled Ed25519 key")
    try:
        public_key_raw = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    except (ValueError, TypeError):
        raise AgentTransportError("TLS peer certificate is invalid") from None
    return "sha256:" + hashlib.sha256(public_key_raw).hexdigest()


def authenticate_agent_certificate(
    database_path: str | os.PathLike[str],
    certificate_der: bytes,
) -> AgentPeer:
    """Match a TLS-verified Agent client certificate to its approved registry identity."""
    fingerprint = agent_fingerprint_from_certificate(certificate_der)
    try:
        peer = get_approved_agent_by_fingerprint(database_path, fingerprint)
    except AgentRegistryError:
        raise AgentTransportError("TLS peer is not an approved Agent") from None

    try:
        certificate = x509.load_der_x509_certificate(certificate_der)
        constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        extended_usage = certificate.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
        alternative_names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except (TypeError, ValueError, x509.ExtensionNotFound):
        raise AgentTransportError("TLS peer certificate is not a valid Agent client identity") from None

    expected_uri = f"urn:waterwall-manager:agent:{peer.agent_id}"
    agent_uris = alternative_names.get_values_for_type(x509.UniformResourceIdentifier)
    if (
        constraints.ca
        or not usage.digital_signature
        or usage.key_cert_sign
        or ExtendedKeyUsageOID.CLIENT_AUTH not in extended_usage
        or agent_uris != [expected_uri]
    ):
        raise AgentTransportError("TLS peer certificate is not bound to this approved Agent")
    return peer


def authenticate_agent_request(
    database_path: str | os.PathLike[str],
    *,
    peer_certificate_der: bytes,
    raw_message: bytes | bytearray,
    now_epoch: int | None = None,
) -> AuthenticatedAgentRequest:
    """Authenticate the TLS peer before parsing, then durably reject duplicate request IDs.

    `peer_certificate_der` must come from an already-established TLS 1.3 channel
    created with `build_server_tls_context`. The TLS handshake provides CA-chain
    validation; this function checks that the same Ed25519 key is approved and
    that the request ID has not previously been accepted for that Agent.
    """
    peer = authenticate_agent_certificate(database_path, peer_certificate_der)
    request = parse_agent_request(raw_message, now_epoch=now_epoch)

    try:
        accept_agent_request_id(
            database_path,
            agent_id=peer.agent_id,
            request_id=request.request_id,
            issued_at=request.issued_at,
            expires_at=request.expires_at,
            now_epoch=now_epoch,
        )
    except AgentRegistryError:
        raise AgentTransportError("Agent request was rejected by identity or replay protection") from None
    return AuthenticatedAgentRequest(peer=peer, request=request)



def authenticate_agent_deployment_request(
    database_path: str | os.PathLike[str],
    *,
    peer_certificate_der: bytes,
    raw_message: bytes | bytearray,
    now_epoch: int | None = None,
) -> AuthenticatedAgentDeploymentRequest:
    """Authenticate and replay-check one prepare/cancel request before dispatch.

    Deployment writes use a distinct strict contract; ordinary Agent approval
    is not a deployment grant. The dispatcher checks the separate local grant
    immediately before invoking the owner-bound Core lifecycle operation.
    """
    peer = authenticate_agent_certificate(database_path, peer_certificate_der)
    request = parse_prepare_deployment_request(raw_message, now_epoch=now_epoch)
    try:
        accept_agent_request_id(
            database_path,
            agent_id=peer.agent_id,
            request_id=request.request_id,
            issued_at=request.issued_at,
            expires_at=request.expires_at,
            now_epoch=now_epoch,
        )
    except AgentRegistryError:
        raise AgentTransportError("Agent deployment request was rejected by identity or replay protection") from None
    return AuthenticatedAgentDeploymentRequest(peer=peer, request=request)



def authenticate_agent_multi_tunnel_deployment_request(
    database_path: str | os.PathLike[str],
    *,
    peer_certificate_der: bytes,
    raw_message: bytes | bytearray,
    now_epoch: int | None = None,
) -> AuthenticatedAgentMultiTunnelDeploymentRequest:
    """Authenticate the enrolled TLS peer, parse v2 and durably reject request replay."""
    peer = authenticate_agent_certificate(database_path, peer_certificate_der)
    request = parse_multi_tunnel_deployment_request(raw_message, now_epoch=now_epoch)
    try:
        accept_agent_request_id(
            database_path,
            agent_id=peer.agent_id,
            request_id=request.request_id,
            issued_at=request.issued_at,
            expires_at=request.expires_at,
            now_epoch=now_epoch,
        )
    except AgentRegistryError:
        raise AgentTransportError("Agent multi-tunnel request was rejected by identity or replay protection") from None
    return AuthenticatedAgentMultiTunnelDeploymentRequest(peer=peer, request=request)


def authenticate_agent_tunnel_transfer_request(
    database_path: str | os.PathLike[str],
    *,
    peer_certificate_der: bytes,
    raw_message: bytes | bytearray,
    now_epoch: int | None = None,
) -> AuthenticatedAgentTunnelTransferRequest:
    """Authenticate and durably replay-check one narrow Client transfer request."""
    peer = authenticate_agent_certificate(database_path, peer_certificate_der)
    request = parse_transfer_client_tunnel_request(raw_message, now_epoch=now_epoch)
    try:
        accept_agent_request_id(
            database_path,
            agent_id=peer.agent_id,
            request_id=request.request_id,
            issued_at=request.issued_at,
            expires_at=request.expires_at,
            now_epoch=now_epoch,
        )
    except AgentRegistryError:
        raise AgentTransportError("Agent tunnel transfer was rejected by identity or replay protection") from None
    return AuthenticatedAgentTunnelTransferRequest(peer=peer, request=request)
