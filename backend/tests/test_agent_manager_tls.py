from __future__ import annotations

import stat
from pathlib import Path

import pytest
from cryptography import x509

from waterwall_manager.agents.ca_store import (
    ManagerCAStoreError,
    ensure_manager_ca_trust_file,
    provision_manager_ca,
)
from waterwall_manager.agents.manager_tls import (
    ManagerTLSContextError,
    build_manager_mtls_server_context,
)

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
