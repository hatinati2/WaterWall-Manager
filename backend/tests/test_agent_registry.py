from __future__ import annotations

import base64
import hashlib
import os
import sqlite3
import stat
import uuid

import pytest

from waterwall_manager.agents.registry import (
    AgentRegistryError,
    approve_agent,
    build_enrollment_proof_message,
    complete_pairing,
    derive_pairing_noise_psk,
    generate_agent_keypair,
    get_or_create_manager_id,
    get_pairing_noise_credentials,
    issue_pairing_invitation,
    list_agents,
    revoke_agent,
    sign_enrollment_proof,
)

NOW = 1_800_000_000


def database_path(tmp_path):
    return tmp_path / "agents.sqlite3"


def enrol_one(database, *, name="edge-eu", now=NOW):
    invitation = issue_pairing_invitation(database, now_epoch=now)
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
        display_name=name,
        public_key=keys.public_key,
        proof_signature=signature,
        now_epoch=now + 1,
    )
    return invitation, keys, peer


def test_manager_identity_is_stable_and_database_is_private(tmp_path) -> None:
    database = database_path(tmp_path)

    first = get_or_create_manager_id(database)
    second = get_or_create_manager_id(database)

    assert first == second
    assert str(uuid.UUID(first)) == first
    assert stat.S_IMODE(database.stat().st_mode) == 0o600
    assert database.stat().st_uid == os.geteuid()


def test_pairing_invitation_stores_only_token_hash(tmp_path) -> None:
    database = database_path(tmp_path)
    invitation = issue_pairing_invitation(database, now_epoch=NOW)

    assert invitation.token.startswith("wwm1.")
    assert invitation.expires_at == NOW + 600
    assert invitation.token not in database.read_bytes().decode("latin-1", errors="ignore")

    with sqlite3.connect(database) as connection:
        stored = connection.execute(
            "SELECT token_hash, manager_id, expires_at, consumed_at FROM pairing_tokens"
        ).fetchone()

    assert stored[0] == hashlib.sha256(invitation.token.encode("ascii")).hexdigest()
    assert stored[1] == invitation.manager_id
    assert stored[2] == NOW + 600
    assert stored[3] is None


def test_pairing_noise_psk_is_derived_and_private_to_the_unexpired_invitation(tmp_path) -> None:
    database = database_path(tmp_path)
    invitation = issue_pairing_invitation(database, now_epoch=NOW)
    manager_id, stored_psk = get_pairing_noise_credentials(
        database,
        hashlib.sha256(invitation.token.encode("ascii")).hexdigest(),
        now_epoch=NOW + 1,
    )

    assert manager_id == invitation.manager_id
    assert len(stored_psk) == 32
    assert stored_psk == derive_pairing_noise_psk(invitation.token)
    assert invitation.token.encode("ascii") not in stored_psk

    with pytest.raises(AgentRegistryError, match="unavailable"):
        get_pairing_noise_credentials(
            database,
            hashlib.sha256(invitation.token.encode("ascii")).hexdigest(),
            now_epoch=invitation.expires_at,
        )


@pytest.mark.parametrize("ttl", [True, 0, 29, 601, "600"])
def test_pairing_invitation_rejects_unsafe_lifetime(tmp_path, ttl) -> None:
    with pytest.raises(AgentRegistryError):
        issue_pairing_invitation(database_path(tmp_path), ttl_seconds=ttl, now_epoch=NOW)


def test_pairing_requires_ed25519_proof_and_creates_pending_peer(tmp_path) -> None:
    database = database_path(tmp_path)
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
        display_name="  Frankfurt edge  ",
        public_key=keys.public_key,
        proof_signature=signature,
        now_epoch=NOW + 1,
    )

    assert peer.manager_id == invitation.manager_id
    assert peer.display_name == "Frankfurt edge"
    assert peer.status == "pending_approval"
    assert peer.fingerprint.startswith("sha256:")
    assert len(peer.fingerprint) == len("sha256:") + 64
    assert peer.approved_at is None
    assert peer.revoked_at is None
    assert list_agents(database, status="pending_approval") == (peer,)


def test_enrollment_signature_cannot_be_replayed_for_changed_values(tmp_path) -> None:
    database = database_path(tmp_path)
    invitation = issue_pairing_invitation(database, now_epoch=NOW)
    keys = generate_agent_keypair()
    signature = sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    wrong_keys = generate_agent_keypair()

    with pytest.raises(AgentRegistryError, match="proof"):
        complete_pairing(
            database,
            token=invitation.token,
            display_name="edge",
            public_key=wrong_keys.public_key,
            proof_signature=signature,
            now_epoch=NOW + 1,
        )


def test_pairing_token_is_single_use(tmp_path) -> None:
    database = database_path(tmp_path)
    invitation, keys, peer = enrol_one(database)

    signature = sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    with pytest.raises(AgentRegistryError, match="already used"):
        complete_pairing(
            database,
            token=invitation.token,
            display_name="edge",
            public_key=keys.public_key,
            proof_signature=signature,
            now_epoch=NOW + 2,
        )
    assert list_agents(database) == (peer,)


def test_pairing_token_expiry_and_manager_binding(tmp_path) -> None:
    database = database_path(tmp_path)
    invitation = issue_pairing_invitation(database, now_epoch=NOW)
    keys = generate_agent_keypair()
    signature = sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )

    with pytest.raises(AgentRegistryError, match="expired"):
        complete_pairing(
            database,
            token=invitation.token,
            display_name="late",
            public_key=keys.public_key,
            proof_signature=signature,
            now_epoch=NOW + 600,
        )

    other_database = tmp_path / "other.sqlite3"
    get_or_create_manager_id(other_database)
    with pytest.raises(AgentRegistryError, match="invalid"):
        complete_pairing(
            other_database,
            token=invitation.token,
            display_name="wrong-manager",
            public_key=keys.public_key,
            proof_signature=signature,
            now_epoch=NOW + 1,
        )


def test_invalid_proof_does_not_consume_invitation(tmp_path) -> None:
    database = database_path(tmp_path)
    invitation = issue_pairing_invitation(database, now_epoch=NOW)
    keys = generate_agent_keypair()
    wrong_signature = base64.urlsafe_b64encode(b"x" * 64).decode().rstrip("=")

    with pytest.raises(AgentRegistryError, match="proof"):
        complete_pairing(
            database,
            token=invitation.token,
            display_name="edge",
            public_key=keys.public_key,
            proof_signature=wrong_signature,
            now_epoch=NOW + 1,
        )

    good_signature = sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    peer = complete_pairing(
        database,
        token=invitation.token,
        display_name="edge",
        public_key=keys.public_key,
        proof_signature=good_signature,
        now_epoch=NOW + 2,
    )
    assert peer.status == "pending_approval"


def test_duplicate_agent_public_key_is_rejected(tmp_path) -> None:
    database = database_path(tmp_path)
    _, keys, first_peer = enrol_one(database)
    second = issue_pairing_invitation(database, now_epoch=NOW + 10)
    signature = sign_enrollment_proof(
        keys.private_key_raw,
        second.manager_id,
        second.token,
        keys.public_key,
    )

    with pytest.raises(AgentRegistryError, match="already registered"):
        complete_pairing(
            database,
            token=second.token,
            display_name="duplicate",
            public_key=keys.public_key,
            proof_signature=signature,
            now_epoch=NOW + 11,
        )

    assert list_agents(database) == (first_peer,)


def test_approval_is_explicit_and_revocation_is_auditable(tmp_path) -> None:
    database = database_path(tmp_path)
    _, _, peer = enrol_one(database)

    approved = approve_agent(database, peer.agent_id, now_epoch=NOW + 2)
    assert approved.status == "approved"
    assert approved.approved_at == NOW + 2
    assert list_agents(database, status="approved") == (approved,)

    revoked = revoke_agent(database, peer.agent_id, now_epoch=NOW + 3)
    assert revoked.status == "revoked"
    assert revoked.revoked_at == NOW + 3
    assert list_agents(database, status="revoked") == (revoked,)
    assert revoke_agent(database, peer.agent_id, now_epoch=NOW + 4) == revoked

    with pytest.raises(AgentRegistryError, match="awaiting approval"):
        approve_agent(database, peer.agent_id, now_epoch=NOW + 5)


def test_database_rejects_symlink_and_insecure_permissions(tmp_path) -> None:
    target = tmp_path / "target.sqlite3"
    target.write_bytes(b"")
    link = tmp_path / "link.sqlite3"
    link.symlink_to(target)

    with pytest.raises(AgentRegistryError):
        get_or_create_manager_id(link)

    insecure = tmp_path / "insecure.sqlite3"
    insecure.write_bytes(b"")
    insecure.chmod(0o640)
    with pytest.raises(AgentRegistryError, match="owner-only"):
        get_or_create_manager_id(insecure)


def test_proof_message_is_bound_to_manager_token_and_public_key(tmp_path) -> None:
    database = database_path(tmp_path)
    invitation = issue_pairing_invitation(database, now_epoch=NOW)
    keys = generate_agent_keypair()
    message = build_enrollment_proof_message(
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )

    assert invitation.manager_id.encode() in message
    assert invitation.token.encode() in message
    assert base64.urlsafe_b64decode(
        keys.public_key + "=" * (-len(keys.public_key) % 4)
    ) in message



def test_deployment_permission_requires_approval_and_is_revocable(tmp_path) -> None:
    from waterwall_manager.agents.registry import (
        has_agent_deployment_permission,
        set_agent_deployment_permission,
    )

    database = database_path(tmp_path)
    _, _, peer = enrol_one(database)
    assert has_agent_deployment_permission(database, peer.agent_id, "server") is False

    with pytest.raises(AgentRegistryError, match="approved"):
        set_agent_deployment_permission(database, peer.agent_id, enabled=True, local_role="server", now_epoch=NOW + 2)

    approve_agent(database, peer.agent_id, now_epoch=NOW + 3)
    assert set_agent_deployment_permission(
        database, peer.agent_id, enabled=True, local_role="server", now_epoch=NOW + 4
    ) is True
    assert has_agent_deployment_permission(database, peer.agent_id, "server") is True

    revoke_agent(database, peer.agent_id, now_epoch=NOW + 5)
    assert has_agent_deployment_permission(database, peer.agent_id, "server") is False
    assert set_agent_deployment_permission(
        database, peer.agent_id, enabled=False, local_role="server", now_epoch=NOW + 6
    ) is False


def test_deployment_permission_is_peer_scoped_and_invalid_ids_fail_closed(tmp_path) -> None:
    from waterwall_manager.agents.registry import (
        has_agent_deployment_permission,
        set_agent_deployment_permission,
    )

    database = database_path(tmp_path)
    _, _, first = enrol_one(database, name="first")
    _, _, second = enrol_one(database, name="second", now=NOW + 10)
    approve_agent(database, first.agent_id, now_epoch=NOW + 20)
    approve_agent(database, second.agent_id, now_epoch=NOW + 21)
    set_agent_deployment_permission(database, first.agent_id, enabled=True, local_role="client", now_epoch=NOW + 22)

    assert has_agent_deployment_permission(database, first.agent_id, "client") is True
    assert has_agent_deployment_permission(database, first.agent_id, "server") is False
    assert has_agent_deployment_permission(database, second.agent_id, "client") is False
    assert has_agent_deployment_permission(database, "not-a-uuid", "client") is False


def test_regranting_agent_deployment_permission_replaces_only_that_peers_role(tmp_path) -> None:
    from waterwall_manager.agents.registry import (
        has_agent_deployment_permission,
        set_agent_deployment_permission,
    )

    database = database_path(tmp_path)
    _, _, first = enrol_one(database, name="first")
    _, _, second = enrol_one(database, name="second", now=NOW + 10)
    approve_agent(database, first.agent_id, now_epoch=NOW + 20)
    approve_agent(database, second.agent_id, now_epoch=NOW + 21)

    set_agent_deployment_permission(
        database, first.agent_id, enabled=True, local_role="server", now_epoch=NOW + 22
    )
    set_agent_deployment_permission(
        database, second.agent_id, enabled=True, local_role="server", now_epoch=NOW + 23
    )

    assert has_agent_deployment_permission(database, first.agent_id, "server") is True
    assert has_agent_deployment_permission(database, first.agent_id, "client") is False
    assert has_agent_deployment_permission(database, second.agent_id, "server") is True

    set_agent_deployment_permission(
        database, first.agent_id, enabled=True, local_role="client", now_epoch=NOW + 24
    )

    assert has_agent_deployment_permission(database, first.agent_id, "client") is True
    assert has_agent_deployment_permission(database, first.agent_id, "server") is False
    assert has_agent_deployment_permission(database, second.agent_id, "server") is True

