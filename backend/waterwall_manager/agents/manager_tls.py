"""Assemble the Manager's TLS 1.3 mutual-authentication server context.

Supports a Manager-private self-signed CA or an externally issued domain
certificate. This module only builds an SSLContext; it never binds sockets,
starts a listener, opens firewall ports, or distributes trust material.
"""
from __future__ import annotations

import os
import ssl
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from waterwall_manager.agents.ca_store import (
    ManagerCAStoreError,
    ensure_manager_ca_trust_file,
)
from waterwall_manager.agents.domain_server_identity import (
    ManagerDomainCertificateError,
    ManagerDomainServerIdentity,
    provision_manager_domain_server_identity,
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

ManagerServerCertificateMode = Literal["private_ca", "domain"]


class ManagerTLSContextError(ValueError):
    """Raised when the Manager mutual-TLS server context cannot be assembled."""


@dataclass(frozen=True)
class ManagerTLSContext:
    """A TLS context and its public identity metadata; never contains a socket."""

    context: ssl.SSLContext
    identity: ManagerServerIdentity | ManagerDomainServerIdentity
    client_ca_path: Path
    certificate_mode: ManagerServerCertificateMode


def build_manager_mtls_server_context(
    state_directory: str | os.PathLike[str],
    *,
    dns_names: Sequence[str] = (),
    ip_addresses: Sequence[str] = (),
    certificate_mode: ManagerServerCertificateMode = "private_ca",
    certificate_ttl_seconds: int = DEFAULT_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS,
    domain_certificate_chain_pem: bytes | None = None,
    domain_private_key_pem: bytes | None = None,
    now_epoch: int | None = None,
) -> ManagerTLSContext:
    """Build TLS 1.3 mTLS server context with one of two server identity modes.

    private_ca creates or reuses the Manager's private self-signed root and
    its server leaf certificate. Agents must explicitly trust the Manager CA.

    domain imports an externally issued full certificate chain and matching
    private key (for example, already provisioned with an ACME/Certbot client).
    Agents validate that server chain using their operating-system CA store.
    In both modes, the Manager independently validates Agent client
    certificates against its private Agent CA.

    Per-Agent approval, URI SAN binding, and replay checks must still run after
    a successful TLS handshake. This function prepares a local SSLContext only:
    no socket, listener, firewall rule or certificate-authority request is made.
    """
    if certificate_mode not in ("private_ca", "domain"):
        raise ManagerTLSContextError("Unsupported Manager server certificate mode")

    try:
        if certificate_mode == "private_ca":
            if domain_certificate_chain_pem is not None or domain_private_key_pem is not None:
                raise ManagerTLSContextError(
                    "Domain certificate material cannot be supplied in private_ca mode"
                )
            identity = provision_manager_server_identity(
                state_directory,
                dns_names=dns_names,
                ip_addresses=ip_addresses,
                ttl_seconds=certificate_ttl_seconds,
                now_epoch=now_epoch,
            )
        else:
            if domain_certificate_chain_pem is None or domain_private_key_pem is None:
                raise ManagerTLSContextError(
                    "Domain mode requires a certificate chain and matching private key"
                )
            identity = provision_manager_domain_server_identity(
                state_directory,
                certificate_chain_pem=domain_certificate_chain_pem,
                private_key_pem=domain_private_key_pem,
                dns_names=dns_names,
                ip_addresses=ip_addresses,
                now_epoch=now_epoch,
            )

        # The private Manager CA signs Agent client certificates in both server
        # certificate modes. Its public certificate is the only client trust
        # material loaded by the Manager; it is not the domain server CA.
        client_ca_path = ensure_manager_ca_trust_file(
            state_directory,
            now_epoch=now_epoch,
        )
        context = build_server_tls_context(
            certificate_path=identity.certificate_path,
            private_key_path=identity.private_key_path,
            client_ca_path=client_ca_path,
        )
    except ManagerTLSContextError:
        raise
    except (
        ManagerServerIdentityError,
        ManagerDomainCertificateError,
        ManagerCAStoreError,
        AgentTransportError,
        OSError,
    ) as exc:
        raise ManagerTLSContextError(
            "Manager TLS 1.3 mutual-authentication context could not be prepared"
        ) from exc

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
        certificate_mode=certificate_mode,
    )
