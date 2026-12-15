from __future__ import annotations

import os
import stat
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from waterwall_manager.agents.ca_store import (
    ManagerCAStoreError,
    provision_manager_ca,
)
from waterwall_manager.agents.certificates import (
    AgentCertificateError,
    issue_approved_agent_certificate_from_store,
)
from waterwall_manager.agents.registry import (
    approve_agent,
    complete_pairing,
    generate_agent_keypair,
    issue_pairing_invitation,
    sign_enrollment_proof,
)

NOW = 1_800_000_000


def _private_state_directory(path) -> None:
    path.mkdir(mode=0o700)
    path.chmod(0o700)


def _approved_agent(database):
    invitation = issue_pairing_invitation(database, now_epoch=NOW)
    keys = generate_agent_keypair()
    proof = sign_enrollment_proof(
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
        proof_signature=proof,
        now_epoch=NOW + 1,
    )
    return approve_agent(database, peer.agent_id, now_epoch=NOW + 2)


def test_manager_ca_is_created_once_with_private_permissions(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    first = provision_manager_ca(state_directory, now_epoch=NOW)
    second = provision_manager_ca(state_directory, now_epoch=NOW + 60)
    ca_directory = state_directory / "manager-ca"
    bundle = ca_directory / "manager-ca.pem"
    certificate = x509.load_pem_x509_certificate(first.certificate_pem)

    assert first.fingerprint == second.fingerprint
    assert first.serial_number == certificate.serial_number
    assert first.not_after_epoch > NOW
    assert certificate.subject == certificate.issuer
    assert certificate.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value == x509.BasicConstraints(ca=True, path_length=0)
    assert certificate.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
    assert stat.S_IMODE(ca_directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(bundle.stat().st_mode) == 0o600
    assert stat.S_IMODE((state_directory / ".manager-ca.lock").stat().st_mode) == 0o600
    assert first.fingerprint.startswith("sha256:")


def test_manager_ca_provisioning_is_safe_under_concurrent_calls(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)

    with ThreadPoolExecutor(max_workers=6) as executor:
        results = list(
            executor.map(
                lambda _: provision_manager_ca(state_directory, now_epoch=NOW),
                range(12),
            )
        )

    assert len({result.fingerprint for result in results}) == 1
    assert len({result.serial_number for result in results}) == 1


def test_manager_ca_refuses_to_overwrite_a_corrupt_existing_bundle(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    provision_manager_ca(state_directory, now_epoch=NOW)
    bundle = state_directory / "manager-ca" / "manager-ca.pem"
    bundle.write_bytes(b"corrupt material")
    bundle.chmod(0o600)

    with pytest.raises(ManagerCAStoreError, match="malformed"):
        provision_manager_ca(state_directory, now_epoch=NOW)

    assert bundle.read_bytes() == b"corrupt material"


def test_manager_ca_rejects_insecure_file_permissions(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    provision_manager_ca(state_directory, now_epoch=NOW)
    bundle = state_directory / "manager-ca" / "manager-ca.pem"
    bundle.chmod(0o640)

    with pytest.raises(ManagerCAStoreError, match="owner-only"):
        provision_manager_ca(state_directory, now_epoch=NOW)


def test_manager_ca_rejects_symlinked_bundle(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    ca_directory = state_directory / "manager-ca"
    ca_directory.mkdir(mode=0o700)
    external_file = tmp_path / "external.pem"
    external_file.write_text("external", encoding="utf-8")
    external_file.chmod(0o600)
    (ca_directory / "manager-ca.pem").symlink_to(external_file)

    with pytest.raises(ManagerCAStoreError, match="symlink"):
        provision_manager_ca(state_directory, now_epoch=NOW)

    assert external_file.read_text(encoding="utf-8") == "external"


def test_manager_ca_rejects_non_private_state_directory(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    state_directory.chmod(0o750)

    with pytest.raises(ManagerCAStoreError, match="mode 0700"):
        provision_manager_ca(state_directory, now_epoch=NOW)


def test_certificate_issuance_uses_persisted_manager_ca(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    database = state_directory / "agents.sqlite3"
    peer = _approved_agent(database)

    issued = issue_approved_agent_certificate_from_store(
        database,
        state_directory=state_directory,
        agent_id=peer.agent_id,
        now_epoch=NOW + 3,
    )
    stored_ca = provision_manager_ca(state_directory, now_epoch=NOW + 3)
    ca_certificate = x509.load_pem_x509_certificate(stored_ca.certificate_pem)
    leaf_certificate = x509.load_pem_x509_certificate(issued.certificate_pem)
    ca_certificate.public_key().verify(
        leaf_certificate.signature,
        leaf_certificate.tbs_certificate_bytes,
    )

    assert issued.peer.agent_id == peer.agent_id
    assert leaf_certificate.extensions.get_extension_for_class(
        x509.ExtendedKeyUsage
    ).value == x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH])
    assert not (b"PRIVATE KEY" in issued.certificate_pem)
    assert stat.S_IMODE(
        (state_directory / "manager-ca" / "manager-ca.pem").stat().st_mode
    ) == 0o600



def test_pending_agent_cannot_trigger_ca_provisioning(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    database = state_directory / "agents.sqlite3"
    invitation = issue_pairing_invitation(database, now_epoch=NOW)
    keys = generate_agent_keypair()
    proof = sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    pending = complete_pairing(
        database,
        token=invitation.token,
        display_name="pending-agent",
        public_key=keys.public_key,
        proof_signature=proof,
        now_epoch=NOW + 1,
    )

    with pytest.raises(AgentCertificateError, match="approved"):
        issue_approved_agent_certificate_from_store(
            database,
            state_directory=state_directory,
            agent_id=pending.agent_id,
            now_epoch=NOW + 2,
        )

    assert not (state_directory / "manager-ca").exists()


def test_manager_ca_rejects_permissive_lock_file_without_repairing_it(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    lock_path = state_directory / ".manager-ca.lock"
    lock_path.write_text("", encoding="utf-8")
    lock_path.chmod(0o644)

    with pytest.raises(ManagerCAStoreError, match="unsafe ownership or permissions"):
        provision_manager_ca(state_directory, now_epoch=NOW)

    assert stat.S_IMODE(lock_path.stat().st_mode) == 0o644
    assert not (state_directory / "manager-ca").exists()


def test_manager_ca_rejects_hardlinked_lock_file(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    lock_path = state_directory / ".manager-ca.lock"
    alias_path = state_directory / "manager-ca-lock-alias"
    lock_path.write_text("", encoding="utf-8")
    lock_path.chmod(0o600)
    os.link(lock_path, alias_path)

    with pytest.raises(ManagerCAStoreError, match="unsafe ownership or permissions"):
        provision_manager_ca(state_directory, now_epoch=NOW)

    assert lock_path.stat().st_nlink == 2
    assert alias_path.read_text(encoding="utf-8") == ""
    assert not (state_directory / "manager-ca").exists()


def test_manager_ca_rejects_symlink_lock_without_touching_target(tmp_path):
    state_directory = tmp_path / "state"
    _private_state_directory(state_directory)
    lock_path = state_directory / ".manager-ca.lock"
    target = tmp_path / "external-lock-target"
    target.write_text("sentinel", encoding="utf-8")
    target.chmod(0o600)
    lock_path.symlink_to(target)

    with pytest.raises(ManagerCAStoreError, match="lock file is unavailable"):
        provision_manager_ca(state_directory, now_epoch=NOW)

    assert lock_path.is_symlink()
    assert target.read_text(encoding="utf-8") == "sentinel"
    assert not (state_directory / "manager-ca").exists()
