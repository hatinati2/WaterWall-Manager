"""Manager-side issuance of short-lived WaterWall Agent client certificates.

This module never creates a listener or exposes private key material. A caller
may supply validated CA material, or use the Manager-owned CA store. Only an
explicitly approved Agent's already-enrolled Ed25519 public key can receive a
client certificate.
"""
from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from waterwall_manager.agents.registry import (
    AgentPeer,
    AgentRegistryError,
    get_approved_agent_identity,
)

DEFAULT_AGENT_CERTIFICATE_TTL_SECONDS = 30 * 24 * 60 * 60
MIN_AGENT_CERTIFICATE_TTL_SECONDS = 60 * 60
MAX_AGENT_CERTIFICATE_TTL_SECONDS = 90 * 24 * 60 * 60
_MAX_PEM_BYTES = 64 * 1024


class AgentCertificateError(ValueError):
    """Raised when an Agent certificate cannot safely be issued."""


@dataclass(frozen=True)
class IssuedAgentCertificate:
    """Public certificate result; the Manager CA private key is never returned."""

    peer: AgentPeer
    certificate_pem: bytes
    serial_number: int
    not_before_epoch: int
    not_after_epoch: int


def _now_epoch(value: int | None) -> int:
    result = int(time.time()) if value is None else value
    if isinstance(result, bool) or not isinstance(result, int) or result < 0:
        raise AgentCertificateError("Certificate clock value is invalid")
    return result


def _load_and_validate_ca(
    certificate_pem: bytes,
    private_key_pem: bytes,
    *,
    now: datetime,
) -> tuple[x509.Certificate, Ed25519PrivateKey, Ed25519PublicKey]:
    if (
        not isinstance(certificate_pem, bytes)
        or not certificate_pem
        or len(certificate_pem) > _MAX_PEM_BYTES
        or not isinstance(private_key_pem, bytes)
        or not private_key_pem
        or len(private_key_pem) > _MAX_PEM_BYTES
    ):
        raise AgentCertificateError("Manager CA material is invalid")

    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem)
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        public_key = certificate.public_key()
    except (TypeError, ValueError, UnsupportedAlgorithm):
        raise AgentCertificateError("Manager CA material is invalid") from None

    if not isinstance(private_key, Ed25519PrivateKey) or not isinstance(
        public_key, Ed25519PublicKey
    ):
        raise AgentCertificateError("Manager CA must use Ed25519")
    if certificate.subject != certificate.issuer:
        raise AgentCertificateError("Manager CA must be a self-signed root certificate")

    try:
        constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise AgentCertificateError("Manager CA certificate extensions are incomplete") from None

    if not constraints.ca or constraints.path_length != 0 or not usage.key_cert_sign:
        raise AgentCertificateError("Manager CA certificate is not authorized to sign Agent identities")

    try:
        public_key.verify(certificate.signature, certificate.tbs_certificate_bytes)
    except (InvalidSignature, ValueError):
        raise AgentCertificateError("Manager CA self-signature is invalid") from None

    ca_public_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if ca_public_raw != key_public_raw:
        raise AgentCertificateError("Manager CA certificate and private key do not match")

    if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
        raise AgentCertificateError("Manager CA certificate is not currently valid")
    return certificate, private_key, public_key


def issue_approved_agent_certificate(
    database_path: str | os.PathLike[str],
    *,
    agent_id: str,
    ca_certificate_pem: bytes,
    ca_private_key_pem: bytes,
    ttl_seconds: int = DEFAULT_AGENT_CERTIFICATE_TTL_SECONDS,
    now_epoch: int | None = None,
) -> IssuedAgentCertificate:
    """Sign a short-lived TLS client certificate for one approved Agent.

    The leaf public key is read from the Manager's pairing registry and is
    therefore the same Ed25519 identity whose private key stayed on the Agent.
    The returned certificate contains no private key. The caller must protect
    the CA private key and distribute the leaf certificate over an already
    authenticated provisioning channel; this function opens no network path.
    """
    now_value = _now_epoch(now_epoch)
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or not MIN_AGENT_CERTIFICATE_TTL_SECONDS
        <= ttl_seconds
        <= MAX_AGENT_CERTIFICATE_TTL_SECONDS
    ):
        raise AgentCertificateError("Agent certificate lifetime must be between 1 hour and 90 days")

    try:
        now = datetime.fromtimestamp(now_value, UTC)
    except (OverflowError, OSError, ValueError):
        raise AgentCertificateError("Certificate clock value is invalid") from None

    try:
        identity = get_approved_agent_identity(database_path, agent_id)
    except AgentRegistryError:
        raise AgentCertificateError("Only an approved Agent can receive a certificate") from None

    ca_certificate, ca_private_key, ca_public_key = _load_and_validate_ca(
        ca_certificate_pem,
        ca_private_key_pem,
        now=now,
    )
    agent_public_key = Ed25519PublicKey.from_public_bytes(identity.public_key_raw)
    public_raw = agent_public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    fingerprint = "sha256:" + hashlib.sha256(public_raw).hexdigest()
    if fingerprint != identity.peer.fingerprint:
        raise AgentCertificateError("Registered Agent identity is inconsistent")

    not_before = max(now - timedelta(minutes=5), ca_certificate.not_valid_before_utc)
    not_after = min(
        now + timedelta(seconds=ttl_seconds),
        ca_certificate.not_valid_after_utc,
    )
    if not_before >= not_after or not_after <= now:
        raise AgentCertificateError("Manager CA validity is too short to issue this Agent certificate")

    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, f"WaterWall Agent {identity.peer.agent_id}")]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_certificate.subject)
        .public_key(agent_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(
                    f"urn:waterwall-manager:agent:{identity.peer.agent_id}"
                )]
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_public_key),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(agent_public_key),
            critical=False,
        )
        .sign(private_key=ca_private_key, algorithm=None)
    )

    return IssuedAgentCertificate(
        peer=identity.peer,
        certificate_pem=certificate.public_bytes(serialization.Encoding.PEM),
        serial_number=certificate.serial_number,
        not_before_epoch=int(not_before.timestamp()),
        not_after_epoch=int(not_after.timestamp()),
    )


def issue_approved_agent_certificate_from_store(
    database_path: str | os.PathLike[str],
    *,
    state_directory: str | os.PathLike[str],
    agent_id: str,
    ttl_seconds: int = DEFAULT_AGENT_CERTIFICATE_TTL_SECONDS,
    now_epoch: int | None = None,
) -> IssuedAgentCertificate:
    """Issue a client certificate using the Manager's private, persistent CA.

    The CA is provisioned on first explicit use and then reused. Its private
    key remains in the Manager state directory and is never part of the return
    value. This function performs no network distribution or listener action.
    """
    now_value = _now_epoch(now_epoch)
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or not MIN_AGENT_CERTIFICATE_TTL_SECONDS
        <= ttl_seconds
        <= MAX_AGENT_CERTIFICATE_TTL_SECONDS
    ):
        raise AgentCertificateError("Agent certificate lifetime must be between 1 hour and 90 days")
    try:
        get_approved_agent_identity(database_path, agent_id)
    except AgentRegistryError:
        raise AgentCertificateError("Only an approved Agent can receive a certificate") from None

    from waterwall_manager.agents.ca_store import (
        ManagerCAStoreError,
        _load_or_create_manager_ca_material,
    )

    try:
        ca_certificate_pem, ca_private_key_pem, _ = _load_or_create_manager_ca_material(
            state_directory,
            now_epoch=now_value,
        )
    except ManagerCAStoreError:
        raise AgentCertificateError("Manager CA storage is unavailable or invalid") from None

    return issue_approved_agent_certificate(
        database_path,
        agent_id=agent_id,
        ca_certificate_pem=ca_certificate_pem,
        ca_private_key_pem=ca_private_key_pem,
        ttl_seconds=ttl_seconds,
        now_epoch=now_value,
    )
