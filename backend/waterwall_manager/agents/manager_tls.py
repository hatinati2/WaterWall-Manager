"""Assemble the Manager's TLS 1.3 mutual-authentication server context.

This module only builds an SSLContext. It does not bind sockets, start an
HTTP/TLS listener, open firewall ports, or distribute the CA certificate.
"""
from __future__ import annotations

import os
import ssl
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Sequence

from waterwall_manager.agents.ca_store import (
    ManagerCAStoreError,
    ensure_manager_ca_trust_file,
)
from waterwall_manager.agents.server_identity import (
    DEFAULT_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS,
    ManagerServerIdentity,
    ManagerServerIdentityError,
    provision_manager_server_identity,
)
from waterwall_manager.agents.transport import (
    AgentTransportError,
    build_server_tls_context,
)


class ManagerTLSContextError(ValueError):
    """Raised when the Manager mutual-TLS server context cannot be assembled."""


@dataclass(frozen=True)
class ManagerTLSContext:
    """A TLS context and its public identity metadata; never contains a socket."""

    context: ssl.SSLContext
    identity: ManagerServerIdentity
    client_ca_path: Path


def build_manager_mtls_server_context(
    state_directory: str | os.PathLike[str],
    *,
    dns_names: Sequence[str] = (),
    ip_addresses: Sequence[str] = (),
    certificate_ttl_seconds: int = DEFAULT_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS,
    now_epoch: int | None = None,
) -> ManagerTLSContext:
    """Build TLS 1.3 server context with mandatory Agent client-certificate checks.

    The Manager server certificate is signed by the private Manager Agent CA.
    The same CA's public-only certificate is used to validate Agent client
    certificate chains. Per-Agent approval, URI SAN binding, and replay checks
    must still be applied to each authenticated request with the transport
    authentication helpers after a successful TLS handshake.

    The Manager's DNS/IP SANs must be supplied explicitly. This function
    performs local certificate/context preparation only and opens no socket.
    """
    try:
        identity = provision_manager_server_identity(
            state_directory,
            dns_names=dns_names,
            ip_addresses=ip_addresses,
            ttl_seconds=certificate_ttl_seconds,
            now_epoch=now_epoch,
        )
        client_ca_path = ensure_manager_ca_trust_file(
            state_directory,
            now_epoch=now_epoch,
        )
        context = build_server_tls_context(
            certificate_path=identity.certificate_path,
            private_key_path=identity.private_key_path,
            client_ca_path=client_ca_path,
        )
    except (ManagerServerIdentityError, ManagerCAStoreError, AgentTransportError):
        raise ManagerTLSContextError(
            "Manager TLS 1.3 mutual-authentication context could not be prepared"
        ) from None

    if (
        context.minimum_version != ssl.TLSVersion.TLSv1_3
        or context.maximum_version != ssl.TLSVersion.TLSv1_3
        or context.verify_mode != ssl.CERT_REQUIRED
    ):
        raise ManagerTLSContextError("Manager TLS context does not meet the TLS 1.3 mTLS policy")

    return ManagerTLSContext(
        context=context,
        identity=identity,
        client_ca_path=client_ca_path,
    )
