from __future__ import annotations

import json
import os
import ssl
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from waterwall_manager.agent_cert_cli import main

NOW = 1_800_000_000


def _private_directory(path: Path) -> None:
    path.mkdir(mode=0o700)
    path.chmod(0o700)


def _external_ip_certificate():
    now = datetime.now(UTC)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Manager CLI Test Root")])
    root_certificate = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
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
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "192.0.2.40")])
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
            x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("192.0.2.40"))]),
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


def test_private_ca_cli_provisions_dns_and_ip_identity_without_starting_listener(
    tmp_path,
    capsys,
):
    state_directory = tmp_path / "state"
    _private_directory(state_directory)

    result = main(
        [
            "configure",
            "--state-dir",
            str(state_directory),
            "--mode",
            "private-ca",
            "--dns-name",
            "manager.example.test",
            "--ip-address",
            "2001:db8::40",
        ]
    )

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    manifest_path = state_directory / "manager-agent-tls.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert result == 0
    assert payload["status"] == "prepared"
    assert payload["listener_enabled"] is False
    assert payload["private_key_exported"] is False
    assert payload["certificate_mode"] == "private_ca"
    assert payload["dns_names"] == ["manager.example.test"]
    assert payload["ip_addresses"] == ["2001:db8::40"]
    assert manifest["certificate_mode"] == "private_ca"
    assert stat.S_IMODE(manifest_path.stat().st_mode) == 0o600
    assert "PRIVATE KEY" not in captured.out
    assert (state_directory / "manager-server-identity/server-key.pem").is_file()
    assert (state_directory / "manager-ca/manager-ca.pem").is_file()


def test_public_certificate_cli_accepts_an_ip_san_and_stores_only_metadata(
    tmp_path,
    monkeypatch,
    capsys,
):
    state_directory = tmp_path / "state"
    _private_directory(state_directory)
    input_directory = state_directory / "certificate-import"
    _private_directory(input_directory)
    certificate_pem, key_pem, root_der = _external_ip_certificate()

    fullchain_path = input_directory / "fullchain.pem"
    key_path = input_directory / "privkey.pem"
    fullchain_path.write_bytes(certificate_pem)
    key_path.write_bytes(key_pem)
    os.chmod(fullchain_path, 0o644)
    os.chmod(key_path, 0o600)

    class TestTrustStore:
        @staticmethod
        def get_ca_certs(binary_form=False):
            return [root_der] if binary_form else []

    monkeypatch.setattr(
        "waterwall_manager.agents.domain_server_identity.ssl.create_default_context",
        lambda *args, **kwargs: TestTrustStore(),
    )

    result = main(
        [
            "configure",
            "--state-dir",
            str(state_directory),
            "--mode",
            "public-certificate",
            "--ip-address",
            "192.0.2.40",
            "--fullchain-file",
            str(fullchain_path),
            "--private-key-file",
            str(key_path),
        ]
    )

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    manifest = json.loads(
        (state_directory / "manager-agent-tls.json").read_text(encoding="utf-8")
    )

    assert result == 0
    assert payload["certificate_mode"] == "domain"
    assert payload["dns_names"] == []
    assert payload["ip_addresses"] == ["192.0.2.40"]
    assert payload["listener_enabled"] is False
    assert manifest["certificate_mode"] == "domain"
    assert manifest["ip_addresses"] == ["192.0.2.40"]
    assert "PRIVATE KEY" not in captured.out
    assert stat.S_IMODE(Path(manifest and state_directory / "manager-agent-tls.json").stat().st_mode) == 0o600


def test_public_certificate_cli_rejects_symlinked_private_key_without_provisioning(
    tmp_path,
    capsys,
):
    state_directory = tmp_path / "state"
    _private_directory(state_directory)
    input_directory = state_directory / "certificate-import"
    _private_directory(input_directory)
    certificate_pem, key_pem, _ = _external_ip_certificate()

    fullchain_path = input_directory / "fullchain.pem"
    key_target = input_directory / "real-key.pem"
    key_link = input_directory / "privkey.pem"
    fullchain_path.write_bytes(certificate_pem)
    key_target.write_bytes(key_pem)
    os.chmod(fullchain_path, 0o644)
    os.chmod(key_target, 0o600)
    key_link.symlink_to(key_target)

    result = main(
        [
            "configure",
            "--state-dir",
            str(state_directory),
            "--mode",
            "public-certificate",
            "--ip-address",
            "192.0.2.40",
            "--fullchain-file",
            str(fullchain_path),
            "--private-key-file",
            str(key_link),
        ]
    )

    captured = capsys.readouterr()
    assert result == 2
    assert "failed" in captured.err.lower()
    assert not (state_directory / "manager-ca").exists()
    assert not (state_directory / "manager-domain-identity").exists()
    assert not (state_directory / "manager-agent-tls.json").exists()


def test_certificate_cli_refuses_implicit_reconfiguration(tmp_path, capsys):
    state_directory = tmp_path / "state"
    _private_directory(state_directory)
    arguments = [
        "configure",
        "--state-dir",
        str(state_directory),
        "--mode",
        "private-ca",
        "--ip-address",
        "192.0.2.41",
    ]

    assert main(arguments) == 0
    manifest_path = state_directory / "manager-agent-tls.json"
    original_manifest = manifest_path.read_bytes()
    second = main(
        [
            "configure",
            "--state-dir",
            str(state_directory),
            "--mode",
            "private-ca",
            "--dns-name",
            "new-manager.example.test",
        ]
    )

    captured = capsys.readouterr()
    assert second == 2
    assert "already configured" in captured.err
    assert manifest_path.read_bytes() == original_manifest


def test_certificate_cli_requires_an_explicit_dns_or_ip_identity(tmp_path, capsys):
    state_directory = tmp_path / "state"
    _private_directory(state_directory)

    result = main(
        [
            "configure",
            "--state-dir",
            str(state_directory),
            "--mode",
            "private-ca",
        ]
    )

    captured = capsys.readouterr()
    assert result == 2
    assert "at least one" in captured.err.lower()
    assert not (state_directory / "manager-ca").exists()
