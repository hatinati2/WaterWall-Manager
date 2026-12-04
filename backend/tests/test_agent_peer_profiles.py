from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from waterwall_manager.agents.peer_profiles import (
    AgentPeerProfileError,
    configure_outbound_agent_peer_profile,
    list_outbound_agent_peer_profiles,
    load_outbound_agent_peer_profile,
    public_outbound_agent_peer_profile,
)

REMOTE_MANAGER_ID = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
REMOTE_AGENT_ID = "c73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
PROFILE_ID = "d73e8b02-7a17-4dc8-8ea9-04b4ab676a12"


def _identity(remote_agent_id: str = REMOTE_AGENT_ID):
    now = datetime.now(UTC)
    ca_key = Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Outbound test CA")])
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3))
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
        .sign(ca_key, algorithm=None)
    )
    client_key = Ed25519PrivateKey.generate()
    client_certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "manager-agent")]))
        .issuer_name(ca_name)
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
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
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.UniformResourceIdentifier(
                    f"urn:waterwall-manager:agent:{remote_agent_id}"
                )
            ]),
            critical=False,
        )
        .sign(ca_key, algorithm=None)
    )
    certificate_pem = client_certificate.public_bytes(serialization.Encoding.PEM)
    private_key_pem = client_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    ca_pem = ca_certificate.public_bytes(serialization.Encoding.PEM)
    return certificate_pem, private_key_pem, ca_pem


def _state_directory(tmp_path: Path) -> Path:
    path = tmp_path / "manager-state"
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def test_configure_and_load_fixed_outbound_peer_profile(tmp_path):
    state = _state_directory(tmp_path)
    certificate, private_key, ca = _identity()
    profile = configure_outbound_agent_peer_profile(
        state,
        profile_id=PROFILE_ID,
        remote_manager_id=REMOTE_MANAGER_ID,
        remote_agent_id=REMOTE_AGENT_ID,
        local_role="client",
        host="192.0.2.10",
        port=24786,
        server_hostname="manager.example.test",
        client_certificate_pem=certificate,
        client_private_key_pem=private_key,
        server_ca_pem=ca,
    )

    assert profile.profile_id == PROFILE_ID
    assert profile.remote_manager_id == REMOTE_MANAGER_ID
    assert profile.remote_agent_id == REMOTE_AGENT_ID
    assert profile.local_role == "client"
    assert profile.host == "192.0.2.10"
    assert profile.server_hostname == "manager.example.test"
    assert profile.trust_mode == "private_ca"
    assert profile.server_ca_path is not None
    assert profile.directory.stat().st_mode & 0o777 == 0o700
    assert profile.private_key_path.stat().st_mode & 0o777 == 0o600

    loaded = load_outbound_agent_peer_profile(state, PROFILE_ID)
    assert loaded == profile
    assert list_outbound_agent_peer_profiles(state) == (profile,)

    public = public_outbound_agent_peer_profile(profile)
    assert "private_key" not in json.dumps(public)
    assert str(profile.private_key_path) not in json.dumps(public)
    assert hashlib.sha256(private_key).hexdigest() not in json.dumps(public)


def test_profile_uses_system_trust_only_when_ca_is_omitted(tmp_path):
    state = _state_directory(tmp_path)
    certificate, private_key, _ = _identity()
    profile = configure_outbound_agent_peer_profile(
        state,
        remote_manager_id=REMOTE_MANAGER_ID,
        remote_agent_id=REMOTE_AGENT_ID,
        local_role="server",
        host="manager.example.test",
        port=443,
        server_hostname="manager.example.test",
        client_certificate_pem=certificate,
        client_private_key_pem=private_key,
    )
    assert profile.trust_mode == "system"
    assert profile.server_ca_path is None
    assert {item.name for item in profile.directory.iterdir()} == {
        "profile.json", "agent-cert.pem", "agent-key.pem"
    }


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"local_role": "both"}, "local_role"),
        ({"host": "https://manager.example.test"}, "host"),
        ({"server_hostname": "*.example.test"}, "server_hostname"),
        ({"port": True}, "port"),
    ],
)
def test_profile_configuration_rejects_ambiguous_endpoint_values(tmp_path, kwargs, message):
    state = _state_directory(tmp_path)
    certificate, private_key, ca = _identity()
    values = {
        "remote_manager_id": REMOTE_MANAGER_ID,
        "remote_agent_id": REMOTE_AGENT_ID,
        "local_role": "client",
        "host": "192.0.2.10",
        "port": 24786,
        "server_hostname": "manager.example.test",
        "client_certificate_pem": certificate,
        "client_private_key_pem": private_key,
        "server_ca_pem": ca,
    }
    values.update(kwargs)
    with pytest.raises(AgentPeerProfileError, match=message):
        configure_outbound_agent_peer_profile(state, **values)


def test_profile_rejects_certificate_for_another_remote_agent_id(tmp_path):
    state = _state_directory(tmp_path)
    certificate, private_key, ca = _identity()
    with pytest.raises(AgentPeerProfileError, match="peer identity"):
        configure_outbound_agent_peer_profile(
            state,
            remote_manager_id=REMOTE_MANAGER_ID,
            remote_agent_id=str(uuid.uuid4()),
            local_role="client",
            host="192.0.2.10",
            port=24786,
            server_hostname="manager.example.test",
            client_certificate_pem=certificate,
            client_private_key_pem=private_key,
            server_ca_pem=ca,
        )


def test_profile_rejects_key_mismatch_and_untrusted_ca_material(tmp_path):
    state = _state_directory(tmp_path)
    certificate, _, ca = _identity()
    _, wrong_private_key, _ = _identity()
    with pytest.raises(AgentPeerProfileError, match="peer identity"):
        configure_outbound_agent_peer_profile(
            state,
            remote_manager_id=REMOTE_MANAGER_ID,
            remote_agent_id=REMOTE_AGENT_ID,
            local_role="client",
            host="192.0.2.10",
            port=24786,
            server_hostname="manager.example.test",
            client_certificate_pem=certificate,
            client_private_key_pem=wrong_private_key,
            server_ca_pem=ca,
        )

    certificate, private_key, _ = _identity()
    with pytest.raises(AgentPeerProfileError, match="CA"):
        configure_outbound_agent_peer_profile(
            state,
            remote_manager_id=REMOTE_MANAGER_ID,
            remote_agent_id=REMOTE_AGENT_ID,
            local_role="client",
            host="192.0.2.10",
            port=24786,
            server_hostname="manager.example.test",
            client_certificate_pem=certificate,
            client_private_key_pem=private_key,
            server_ca_pem=b"not a CA",
        )


def test_profile_inventory_and_certificate_tampering_fail_closed(tmp_path):
    state = _state_directory(tmp_path)
    certificate, private_key, ca = _identity()
    profile = configure_outbound_agent_peer_profile(
        state,
        profile_id=PROFILE_ID,
        remote_manager_id=REMOTE_MANAGER_ID,
        remote_agent_id=REMOTE_AGENT_ID,
        local_role="client",
        host="192.0.2.10",
        port=24786,
        server_hostname="manager.example.test",
        client_certificate_pem=certificate,
        client_private_key_pem=private_key,
        server_ca_pem=ca,
    )
    (profile.directory / "unexpected.json").write_text("{}")
    with pytest.raises(AgentPeerProfileError, match="inventory"):
        load_outbound_agent_peer_profile(state, PROFILE_ID)
    (profile.directory / "unexpected.json").unlink()

    cert_path = profile.certificate_path
    cert_path.write_bytes(certificate + b"\n")
    cert_path.chmod(0o600)
    with pytest.raises(AgentPeerProfileError):
        load_outbound_agent_peer_profile(state, PROFILE_ID)


def test_profile_ids_are_immutable_and_symlink_directories_are_rejected(tmp_path):
    state = _state_directory(tmp_path)
    certificate, private_key, ca = _identity()
    configure_outbound_agent_peer_profile(
        state,
        profile_id=PROFILE_ID,
        remote_manager_id=REMOTE_MANAGER_ID,
        remote_agent_id=REMOTE_AGENT_ID,
        local_role="client",
        host="192.0.2.10",
        port=24786,
        server_hostname="manager.example.test",
        client_certificate_pem=certificate,
        client_private_key_pem=private_key,
        server_ca_pem=ca,
    )
    with pytest.raises(AgentPeerProfileError, match="already exists"):
        configure_outbound_agent_peer_profile(
            state,
            profile_id=PROFILE_ID,
            remote_manager_id=REMOTE_MANAGER_ID,
            remote_agent_id=REMOTE_AGENT_ID,
            local_role="client",
            host="192.0.2.10",
            port=24786,
            server_hostname="manager.example.test",
            client_certificate_pem=certificate,
            client_private_key_pem=private_key,
            server_ca_pem=ca,
        )

    root = state / "agent-outbound-peers"
    (state / "agent-outbound-peers").rename(state / "saved-profiles")
    (state / "agent-outbound-peers").symlink_to(state / "saved-profiles", target_is_directory=True)
    with pytest.raises(AgentPeerProfileError):
        list_outbound_agent_peer_profiles(state)


def test_private_ca_profile_detects_ca_file_substitution(tmp_path):
    state = _state_directory(tmp_path)
    certificate, private_key, ca = _identity()
    profile = configure_outbound_agent_peer_profile(
        state,
        profile_id=PROFILE_ID,
        remote_manager_id=REMOTE_MANAGER_ID,
        remote_agent_id=REMOTE_AGENT_ID,
        local_role="client",
        host="192.0.2.10",
        port=24786,
        server_hostname="manager.example.test",
        client_certificate_pem=certificate,
        client_private_key_pem=private_key,
        server_ca_pem=ca,
    )
    manifest = json.loads((profile.directory / "profile.json").read_text())
    assert manifest["server_ca_sha256"] == hashlib.sha256(ca).hexdigest()

    _, _, replacement_ca = _identity()
    profile.server_ca_path.write_bytes(replacement_ca)
    profile.server_ca_path.chmod(0o600)
    with pytest.raises(AgentPeerProfileError, match="CA fingerprint"):
        load_outbound_agent_peer_profile(state, PROFILE_ID)
