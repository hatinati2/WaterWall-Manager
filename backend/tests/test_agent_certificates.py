from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from waterwall_manager.agents.certificates import (
    DEFAULT_AGENT_CERTIFICATE_TTL_SECONDS,
    AgentCertificateError,
    issue_approved_agent_certificate,
)
from waterwall_manager.agents.registry import (
    approve_agent,
    complete_pairing,
    generate_agent_keypair,
    issue_pairing_invitation,
    revoke_agent,
    sign_enrollment_proof,
)

NOW = 1_800_000_000


def _ca_material(*, expires_in_days: int = 365):
    private_key = Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WaterWall test CA")])
    now = datetime.fromtimestamp(NOW, UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=expires_in_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .sign(private_key=private_key, algorithm=None)
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return certificate.public_bytes(serialization.Encoding.PEM), private_pem, private_key


def _approved_agent(database, *, approve: bool = True):
    invitation = issue_pairing_invitation(database, now_epoch=NOW)
    keys = generate_agent_keypair()
    signature = sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    peer = complete_pairing(
        database,
        token=invitation.token,
        display_name="edge-agent",
        public_key=keys.public_key,
        proof_signature=signature,
        now_epoch=NOW + 1,
    )
    if approve:
        peer = approve_agent(database, peer.agent_id, now_epoch=NOW + 2)
    return keys, peer


def test_issue_certificate_for_approved_agent_uses_enrolled_ed25519_key(tmp_path):
    database = tmp_path / "agents.sqlite3"
    keys, peer = _approved_agent(database)
    ca_pem, ca_key_pem, ca_key = _ca_material()

    issued = issue_approved_agent_certificate(
        str(database),
        agent_id=peer.agent_id,
        ca_certificate_pem=ca_pem,
        ca_private_key_pem=ca_key_pem,
        now_epoch=NOW,
    )
    certificate = x509.load_pem_x509_certificate(issued.certificate_pem)
    certificate.public_key().verify(
        ca_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        ),
        b"not a certificate signature",
    ) if False else None
    ca_key.public_key().verify(certificate.signature, certificate.tbs_certificate_bytes)

    enrolled_public = Ed25519PrivateKey.from_private_bytes(keys.private_key_raw).public_key()
    assert certificate.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ) == enrolled_public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    assert issued.peer.agent_id == peer.agent_id
    assert issued.serial_number == certificate.serial_number
    assert issued.not_after_epoch - NOW == DEFAULT_AGENT_CERTIFICATE_TTL_SECONDS
    assert certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert (
        ExtendedKeyUsageOID.CLIENT_AUTH
        in certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    )
    assert certificate.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.UniformResourceIdentifier) == [
        f"urn:waterwall-manager:agent:{peer.agent_id}"
    ]


def test_certificate_issuance_rejects_pending_and_revoked_agents(tmp_path):
    database = tmp_path / "agents.sqlite3"
    _, pending = _approved_agent(database, approve=False)
    ca_pem, ca_key_pem, _ = _ca_material()

    with pytest.raises(AgentCertificateError, match="approved"):
        issue_approved_agent_certificate(
            str(database),
            agent_id=pending.agent_id,
            ca_certificate_pem=ca_pem,
            ca_private_key_pem=ca_key_pem,
            now_epoch=NOW,
        )

    approved = approve_agent(database, pending.agent_id, now_epoch=NOW + 2)
    revoke_agent(database, approved.agent_id, now_epoch=NOW + 3)
    with pytest.raises(AgentCertificateError, match="approved"):
        issue_approved_agent_certificate(
            str(database),
            agent_id=approved.agent_id,
            ca_certificate_pem=ca_pem,
            ca_private_key_pem=ca_key_pem,
            now_epoch=NOW + 4,
        )


def test_certificate_issuance_rejects_ca_key_mismatch(tmp_path):
    database = tmp_path / "agents.sqlite3"
    _, peer = _approved_agent(database)
    ca_pem, _, _ = _ca_material()
    _, wrong_key_pem, _ = _ca_material()

    with pytest.raises(AgentCertificateError, match="do not match"):
        issue_approved_agent_certificate(
            str(database),
            agent_id=peer.agent_id,
            ca_certificate_pem=ca_pem,
            ca_private_key_pem=wrong_key_pem,
            now_epoch=NOW,
        )


def test_certificate_issuance_rejects_expired_ca_and_invalid_lifetime(tmp_path):
    database = tmp_path / "agents.sqlite3"
    _, peer = _approved_agent(database)
    expired_ca_pem, expired_key_pem, _ = _ca_material(expires_in_days=0)

    with pytest.raises(AgentCertificateError, match="not currently valid"):
        issue_approved_agent_certificate(
            str(database),
            agent_id=peer.agent_id,
            ca_certificate_pem=expired_ca_pem,
            ca_private_key_pem=expired_key_pem,
            now_epoch=NOW,
        )

    ca_pem, ca_key_pem, _ = _ca_material()
    for ttl in (True, 0, 3599, 90 * 24 * 60 * 60 + 1):
        with pytest.raises(AgentCertificateError, match="lifetime"):
            issue_approved_agent_certificate(
                str(database),
                agent_id=peer.agent_id,
                ca_certificate_pem=ca_pem,
                ca_private_key_pem=ca_key_pem,
                ttl_seconds=ttl,
                now_epoch=NOW,
            )


def test_certificate_issuance_rejects_ca_without_signing_authority(tmp_path):
    database = tmp_path / "agents.sqlite3"
    _, peer = _approved_agent(database)
    ca_pem, _, key = _ca_material()
    now = datetime.fromtimestamp(NOW, UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Not a CA")])
    not_ca = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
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
        .sign(private_key=key, algorithm=None)
    )
    with pytest.raises(AgentCertificateError, match="not authorized"):
        issue_approved_agent_certificate(
            str(database),
            agent_id=peer.agent_id,
            ca_certificate_pem=not_ca.public_bytes(serialization.Encoding.PEM),
            ca_private_key_pem=_ca_material()[1],
            now_epoch=NOW,
        )
