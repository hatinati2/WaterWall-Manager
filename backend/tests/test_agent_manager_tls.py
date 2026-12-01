from __future__ import annotations

import ipaddress
import ssl
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from waterwall_manager.agents.ca_store import (
    ManagerCAStoreError,
    ensure_manager_ca_trust_file,
    provision_manager_ca,
)
from waterwall_manager.agents.manager_tls import (
    ManagerTLSContextError,
    build_manager_mtls_server_context,
)
from waterwall_manager.agents.server_identity import provision_manager_server_identity
from waterwall_manager.agents.transport import build_client_tls_context

NOW = 1_800_000_000


def _private_state_directory(path: Path) -> None:
    path.mkdir(mode=0o700)
    path.chmod(0o700)


def test_manager_mtls_context_uses_public_only_ca_trust_and_requires_client_cert(
    tmp_path,
):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    result = build_manager_mtls_server_context(
        state_directory,
        dns_names=("manager.example.test",),
        ip_addresses=("192.0.2.10",),
        now_epoch=NOW,
    )
    ca = provision_manager_ca(state_directory, now_epoch=NOW)
    ca_certificate = x509.load_pem_x509_certificate(ca.certificate_pem)
    server_certificate = x509.load_pem_x509_certificate(result.identity.certificate_pem)
    trust_pem = result.client_ca_path.read_bytes()

    ca_certificate.public_key().verify(
        server_certificate.signature,
        server_certificate.tbs_certificate_bytes,
    )
    assert trust_pem == ca.certificate_pem
    assert b"PRIVATE KEY" not in trust_pem
    assert stat.S_IMODE(result.client_ca_path.stat().st_mode) == 0o644
    assert stat.S_IMODE(result.client_ca_path.parent.stat().st_mode) == 0o700
    assert result.context.minimum_version.name == "TLSv1_3"
    assert result.context.maximum_version.name == "TLSv1_3"
    assert result.context.verify_mode.name == "CERT_REQUIRED"
    assert result.identity.dns_names == ("manager.example.test",)
    assert result.identity.ip_addresses == ("192.0.2.10",)


def test_manager_mtls_context_is_idempotent_for_same_identity(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    first = build_manager_mtls_server_context(
        state_directory,
        dns_names=("manager.example.test",),
        now_epoch=NOW,
    )
    first_trust = first.client_ca_path.read_bytes()
    second = build_manager_mtls_server_context(
        state_directory,
        dns_names=("MANAGER.EXAMPLE.TEST.",),
        now_epoch=NOW + 60,
    )

    assert second.identity.certificate_fingerprint == first.identity.certificate_fingerprint
    assert second.identity.serial_number == first.identity.serial_number
    assert second.client_ca_path == first.client_ca_path
    assert second.client_ca_path.read_bytes() == first_trust


def test_manager_mtls_context_fails_closed_for_modified_ca_trust_file(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    first = build_manager_mtls_server_context(
        state_directory,
        dns_names=("manager.example.test",),
        now_epoch=NOW,
    )
    trust_path = first.client_ca_path
    trust_path.write_bytes(b"not the Manager CA certificate")
    trust_path.chmod(0o644)

    with pytest.raises(ManagerTLSContextError, match="could not be prepared"):
        build_manager_mtls_server_context(
            state_directory,
            dns_names=("manager.example.test",),
            now_epoch=NOW,
        )
    assert trust_path.read_bytes() == b"not the Manager CA certificate"


def test_manager_ca_trust_export_rejects_symlink_without_touching_target(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    ca_directory = state_directory / "manager-ca"
    ca_directory.mkdir(mode=0o700)
    target = tmp_path / "external-ca.pem"
    target.write_text("external content", encoding="utf-8")
    target.chmod(0o644)
    (ca_directory / "ca-cert.pem").symlink_to(target)

    with pytest.raises(ManagerCAStoreError, match="symlink"):
        ensure_manager_ca_trust_file(state_directory, now_epoch=NOW)
    assert target.read_text(encoding="utf-8") == "external content"


def test_manager_mtls_context_requires_explicit_dns_or_ip_name(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    with pytest.raises(ManagerTLSContextError, match="could not be prepared"):
        build_manager_mtls_server_context(state_directory, now_epoch=NOW)

    assert not (state_directory / "manager-ca").exists()


def test_manager_mtls_context_rejects_changed_server_names(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    first = build_manager_mtls_server_context(
        state_directory,
        dns_names=("manager.example.test",),
        now_epoch=NOW,
    )
    private_key_before = Path(first.identity.private_key_path).read_bytes()

    with pytest.raises(ManagerTLSContextError, match="could not be prepared"):
        build_manager_mtls_server_context(
            state_directory,
            dns_names=("other-manager.example.test",),
            now_epoch=NOW,
        )

    assert Path(first.identity.private_key_path).read_bytes() == private_key_before



def _external_domain_certificate(*, ip_address: str | None = None):
    now = datetime.fromtimestamp(NOW, UTC)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "WaterWall Manager Test Root")]
    )
    root_certificate = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=800))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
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
        .sign(root_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "manager.example.test")]
    )
    server_sans = [x509.DNSName("manager.example.test")]
    if ip_address is not None:
        server_sans.append(x509.IPAddress(ipaddress.ip_address(ip_address)))

    server_certificate = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(root_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=60))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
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
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(server_sans),
            critical=False,
        )
        .sign(root_key, hashes.SHA256())
    )
    certificate_pem = server_certificate.public_bytes(serialization.Encoding.PEM)
    key_pem = server_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    root_der = root_certificate.public_bytes(serialization.Encoding.DER)
    return certificate_pem, key_pem, root_der


def test_manager_domain_mode_imports_valid_external_certificate_and_keeps_agent_ca_separate(
    tmp_path,
    monkeypatch,
):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    certificate_pem, key_pem, root_der = _external_domain_certificate()

    class TestTrustStore:
        @staticmethod
        def get_ca_certs(binary_form=False):
            return [root_der] if binary_form else []

    monkeypatch.setattr(
        "waterwall_manager.agents.domain_server_identity.ssl.create_default_context",
        lambda *args, **kwargs: TestTrustStore(),
    )
    result = build_manager_mtls_server_context(
        state_directory,
        dns_names=("manager.example.test",),
        certificate_mode="domain",
        domain_certificate_chain_pem=certificate_pem,
        domain_private_key_pem=key_pem,
        now_epoch=NOW,
    )

    leaf = x509.load_pem_x509_certificate(result.identity.certificate_pem)
    internal_ca = provision_manager_ca(state_directory, now_epoch=NOW)
    internal_ca_certificate = x509.load_pem_x509_certificate(internal_ca.certificate_pem)

    assert result.certificate_mode == "domain"
    assert leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == (
        "manager.example.test"
    )
    assert leaf.issuer != internal_ca_certificate.subject
    assert result.client_ca_path.read_bytes() == internal_ca.certificate_pem
    assert root_der not in (result.client_ca_path.read_bytes(),)
    assert Path(result.identity.certificate_path).read_bytes() == certificate_pem
    assert Path(result.identity.private_key_path).read_bytes() == key_pem
    assert stat.S_IMODE(Path(result.identity.private_key_path).stat().st_mode) == 0o600
    assert result.context.verify_mode == ssl.CERT_REQUIRED
    assert result.context.minimum_version == ssl.TLSVersion.TLSv1_3




def test_manager_mtls_context_supports_ip_only_private_ca_identity(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    result = build_manager_mtls_server_context(
        state_directory,
        ip_addresses=("2001:db8::10",),
        now_epoch=NOW,
    )
    leaf = x509.load_pem_x509_certificate(result.identity.certificate_pem)
    alternative_names = leaf.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value

    assert result.identity.dns_names == ()
    assert result.identity.ip_addresses == ("2001:db8::10",)
    assert alternative_names.get_values_for_type(x509.IPAddress) == [
        ipaddress.ip_address("2001:db8::10")
    ]


def test_manager_domain_mode_imports_external_certificate_for_ip_identity(
    tmp_path,
    monkeypatch,
):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    certificate_pem, key_pem, root_der = _external_domain_certificate(
        ip_address="192.0.2.55"
    )

    class TestTrustStore:
        @staticmethod
        def get_ca_certs(binary_form=False):
            return [root_der] if binary_form else []

    monkeypatch.setattr(
        "waterwall_manager.agents.domain_server_identity.ssl.create_default_context",
        lambda *args, **kwargs: TestTrustStore(),
    )
    result = build_manager_mtls_server_context(
        state_directory,
        ip_addresses=("192.0.2.55",),
        certificate_mode="domain",
        domain_certificate_chain_pem=certificate_pem,
        domain_private_key_pem=key_pem,
        now_epoch=NOW,
    )
    leaf = x509.load_pem_x509_certificate(result.identity.certificate_pem)
    alternative_names = leaf.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value

    assert result.certificate_mode == "domain"
    assert result.identity.dns_names == ()
    assert result.identity.ip_addresses == ("192.0.2.55",)
    assert alternative_names.get_values_for_type(x509.IPAddress) == [
        ipaddress.ip_address("192.0.2.55")
    ]
    assert result.context.verify_mode == ssl.CERT_REQUIRED
    assert result.context.minimum_version == ssl.TLSVersion.TLSv1_3


def test_manager_domain_mode_rejects_untrusted_certificate_chain(tmp_path, monkeypatch):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    certificate_pem, key_pem, _ = _external_domain_certificate()

    class EmptyTrustStore:
        @staticmethod
        def get_ca_certs(binary_form=False):
            return []

    monkeypatch.setattr(
        "waterwall_manager.agents.domain_server_identity.ssl.create_default_context",
        lambda *args, **kwargs: EmptyTrustStore(),
    )
    with pytest.raises(ManagerTLSContextError, match="could not be prepared"):
        build_manager_mtls_server_context(
            state_directory,
            dns_names=("manager.example.test",),
            certificate_mode="domain",
            domain_certificate_chain_pem=certificate_pem,
            domain_private_key_pem=key_pem,
            now_epoch=NOW,
        )
    assert not (state_directory / "manager-domain-identity").exists()


def test_manager_domain_mode_rejects_certificate_name_mismatch(tmp_path, monkeypatch):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    certificate_pem, key_pem, root_der = _external_domain_certificate()

    class TestTrustStore:
        @staticmethod
        def get_ca_certs(binary_form=False):
            return [root_der] if binary_form else []

    monkeypatch.setattr(
        "waterwall_manager.agents.domain_server_identity.ssl.create_default_context",
        lambda *args, **kwargs: TestTrustStore(),
    )
    with pytest.raises(ManagerTLSContextError, match="could not be prepared"):
        build_manager_mtls_server_context(
            state_directory,
            dns_names=("other.example.test",),
            certificate_mode="domain",
            domain_certificate_chain_pem=certificate_pem,
            domain_private_key_pem=key_pem,
            now_epoch=NOW,
        )
    assert not (state_directory / "manager-domain-identity").exists()


def test_agent_client_context_uses_system_roots_when_manager_uses_domain_certificate(
    tmp_path,
    monkeypatch,
):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    identity = provision_manager_server_identity(
        state_directory,
        dns_names=("manager.example.test",),
        now_epoch=NOW,
    )
    system_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    monkeypatch.setattr(
        "waterwall_manager.agents.transport.ssl.create_default_context",
        lambda *args, **kwargs: system_context,
    )

    client_context = build_client_tls_context(
        certificate_path=identity.certificate_path,
        private_key_path=identity.private_key_path,
        server_ca_path=None,
    )

    assert client_context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert client_context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert client_context.verify_mode == ssl.CERT_REQUIRED
    assert client_context.check_hostname is True
