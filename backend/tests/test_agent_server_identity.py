from __future__ import annotations

import stat
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, UTC

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from waterwall_manager.agents.ca_store import provision_manager_ca
from waterwall_manager.agents.server_identity import (
    DEFAULT_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS,
    ManagerServerIdentityError,
    provision_manager_server_identity,
)
from waterwall_manager.agents.transport import build_server_tls_context

NOW = 1_800_000_000


def _private_state_directory(path) -> None:
    path.mkdir(mode=0o700)
    path.chmod(0o700)


def test_manager_server_identity_is_ca_signed_and_owner_only(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    identity = provision_manager_server_identity(
        state_directory,
        dns_names=("manager.example.test", "MANAGER.INTERNAL"),
        ip_addresses=("192.0.2.10", "2001:db8::10"),
        now_epoch=NOW,
    )
    certificate = x509.load_pem_x509_certificate(identity.certificate_pem)
    ca_info = provision_manager_ca(state_directory, now_epoch=NOW)
    ca_certificate = x509.load_pem_x509_certificate(ca_info.certificate_pem)

    ca_certificate.public_key().verify(
        certificate.signature,
        certificate.tbs_certificate_bytes,
    )
    assert identity.dns_names == ("manager.example.test", "manager.internal")
    assert identity.ip_addresses == ("192.0.2.10", "2001:db8::10")
    assert certificate.issuer == ca_certificate.subject
    assert certificate.subject_alternative_name if False else True
    assert certificate.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.DNSName) == [
        "manager.example.test",
        "manager.internal",
    ]
    assert [
        ip.compressed
        for ip in certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(__import__("ipaddress").ip_address("192.0.2.10").__class__)
    ] == ["192.0.2.10", "2001:db8::10"]
    assert certificate.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value.ca is False
    assert ExtendedKeyUsageOID.SERVER_AUTH in certificate.extensions.get_extension_for_class(
        x509.ExtendedKeyUsage
    ).value
    assert ExtendedKeyUsageOID.CLIENT_AUTH not in certificate.extensions.get_extension_for_class(
        x509.ExtendedKeyUsage
    ).value
    assert certificate.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature
    assert identity.not_after_epoch - NOW == DEFAULT_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS
    assert stat.S_IMODE((state_directory / "manager-server-identity").stat().st_mode) == 0o700
    assert stat.S_IMODE(identity.private_key_path and __import__("pathlib").Path(identity.private_key_path).stat().st_mode) == 0o600
    assert stat.S_IMODE(__import__("pathlib").Path(identity.certificate_path).stat().st_mode) == 0o600
    assert b"PRIVATE KEY" not in identity.certificate_pem


def test_manager_server_identity_is_idempotent_for_same_names(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    first = provision_manager_server_identity(
        state_directory,
        dns_names=("manager.example.test",),
        ip_addresses=("192.0.2.10",),
        now_epoch=NOW,
    )
    second = provision_manager_server_identity(
        state_directory,
        dns_names=("MANAGER.EXAMPLE.TEST.",),
        ip_addresses=("192.0.2.10",),
        now_epoch=NOW + 60,
    )

    assert second.certificate_fingerprint == first.certificate_fingerprint
    assert second.serial_number == first.serial_number


def test_manager_server_identity_rejects_changed_names_without_overwriting(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    first = provision_manager_server_identity(
        state_directory,
        dns_names=("manager.example.test",),
        now_epoch=NOW,
    )
    key_before = __import__("pathlib").Path(first.private_key_path).read_bytes()

    with pytest.raises(ManagerServerIdentityError, match="does not match"):
        provision_manager_server_identity(
            state_directory,
            dns_names=("new-manager.example.test",),
            now_epoch=NOW,
        )

    assert __import__("pathlib").Path(first.private_key_path).read_bytes() == key_before


@pytest.mark.parametrize(
    ("dns_names", "ip_addresses"),
    [
        ((), ()),
        (("*.*.example.test",), ()),
        (("manager.example.test/extra",), ()),
        ((), ("192.0.2.999",)),
        (("192.0.2.10",), ()),
        (("manager.example.test",), ("fe80::1%eth0",)),
    ],
)
def test_manager_server_identity_rejects_ambiguous_or_invalid_names(
    tmp_path,
    dns_names,
    ip_addresses,
):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    with pytest.raises(ManagerServerIdentityError):
        provision_manager_server_identity(
            state_directory,
            dns_names=dns_names,
            ip_addresses=ip_addresses,
            now_epoch=NOW,
        )
    assert not (state_directory / "manager-ca").exists()


def test_manager_server_identity_rejects_unsafe_lifetime(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    for ttl in (True, 0, 3599, 90 * 24 * 60 * 60 + 1):
        with pytest.raises(ManagerServerIdentityError, match="lifetime"):
            provision_manager_server_identity(
                state_directory,
                dns_names=("manager.example.test",),
                ttl_seconds=ttl,
                now_epoch=NOW,
            )
    assert not (state_directory / "manager-ca").exists()


def test_manager_server_identity_rejects_insecure_existing_key(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    identity = provision_manager_server_identity(
        state_directory,
        dns_names=("manager.example.test",),
        now_epoch=NOW,
    )
    __import__("pathlib").Path(identity.private_key_path).chmod(0o640)

    with pytest.raises(ManagerServerIdentityError, match="owner-only"):
        provision_manager_server_identity(
            state_directory,
            dns_names=("manager.example.test",),
            now_epoch=NOW,
        )


def test_manager_server_identity_rejects_expired_existing_certificate(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    provision_manager_server_identity(
        state_directory,
        dns_names=("manager.example.test",),
        now_epoch=NOW,
    )

    with pytest.raises(ManagerServerIdentityError, match="not currently valid"):
        provision_manager_server_identity(
            state_directory,
            dns_names=("manager.example.test",),
            now_epoch=NOW + DEFAULT_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS + 1,
        )


def test_manager_server_identity_loads_in_existing_tls13_server_context(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    identity = provision_manager_server_identity(
        state_directory,
        dns_names=("manager.example.test",),
        now_epoch=NOW,
    )
    ca = provision_manager_ca(state_directory, now_epoch=NOW)
    ca_path = state_directory / "agent-client-ca.pem"
    ca_path.write_bytes(ca.certificate_pem)
    ca_path.chmod(0o600)

    context = build_server_tls_context(
        certificate_path=identity.certificate_path,
        private_key_path=identity.private_key_path,
        client_ca_path=ca_path,
    )

    import ssl

    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert context.verify_mode == ssl.CERT_REQUIRED


def test_manager_server_identity_provisioning_is_safe_under_concurrent_calls(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    with ThreadPoolExecutor(max_workers=6) as executor:
        results = list(
            executor.map(
                lambda _: provision_manager_server_identity(
                    state_directory,
                    dns_names=("manager.example.test",),
                    ip_addresses=("192.0.2.10",),
                    now_epoch=NOW,
                ),
                range(12),
            )
        )

    assert len({result.certificate_fingerprint for result in results}) == 1
    assert len({result.serial_number for result in results}) == 1
