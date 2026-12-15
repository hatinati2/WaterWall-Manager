from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path

from cryptography import x509

from waterwall_manager.agent_enroll_cli import main
from waterwall_manager.agents.peer_profiles import configure_outbound_agent_peer_profile
from waterwall_manager.agents.registry import (
    approve_agent,
    get_or_create_manager_id,
    issue_pairing_invitation,
)

REMOTE_ROLE = "server"


def _private_directory(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True)
    path.chmod(0o700)
    return path


def _state_directory(tmp_path: Path, name: str) -> Path:
    return _private_directory(tmp_path / name)


def _run_cli(arguments: list[str], capsys) -> dict[str, object]:
    result = main(arguments)
    captured = capsys.readouterr()
    assert result == 0, captured.err
    return json.loads(captured.out)


def test_two_manager_agent_enrollment_issues_usable_outbound_profile(
    tmp_path: Path,
    monkeypatch,
    capsys,
):
    initiating_state = _state_directory(tmp_path, "initiating-state")
    receiving_state = _state_directory(tmp_path, "receiving-state")
    receiving_database = receiving_state / "agents.sqlite3"
    receiving_manager_id = get_or_create_manager_id(receiving_database)
    invitation = issue_pairing_invitation(receiving_database, ttl_seconds=600)

    created = _run_cli(
        ["identity", "create", "--state-dir", str(initiating_state)],
        capsys,
    )
    private_key_path = Path(str(created["private_key_path"]))
    assert private_key_path.is_file()
    assert stat.S_IMODE(private_key_path.stat().st_mode) == 0o600
    assert private_key_path.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    assert created["private_key_exported"] is False

    monkeypatch.setattr(
        "waterwall_manager.agent_enroll_cli.getpass.getpass",
        lambda _prompt: invitation.token,
    )
    request = _run_cli(
        [
            "prepare",
            "--state-dir", str(initiating_state),
            "--manager-id", receiving_manager_id,
            "--display-name", "initiating-vps",
        ],
        capsys,
    )
    request_path = Path(str(request["request_path"]))
    assert request_path.is_file()
    assert stat.S_IMODE(request_path.stat().st_mode) == 0o600
    request_payload = json.loads(request_path.read_text(encoding="utf-8"))
    assert set(request_payload) == {
        "version", "manager_id", "display_name", "token", "public_key", "proof_signature"
    }
    assert request_payload["token"] == invitation.token
    assert "PRIVATE KEY" not in request_path.read_text(encoding="utf-8")
    assert request["private_key_exported"] is False

    # Simulate authenticated out-of-band transfer into the receiving Manager's
    # private state directory. No private Agent key is transferred.
    incoming_directory = _private_directory(receiving_state / "incoming")
    received_request_path = incoming_directory / "enrollment-request.json"
    shutil.copyfile(request_path, received_request_path)
    os.chmod(received_request_path, 0o600)

    enrolled = _run_cli(
        [
            "accept",
            "--state-dir", str(receiving_state),
            "--request-file", str(received_request_path),
        ],
        capsys,
    )
    agent_id = str(enrolled["agent_id"])
    assert enrolled["status"] == "pending_approval"
    assert enrolled["manager_id"] == receiving_manager_id
    assert enrolled["administrator_approval_required"] is True

    # The certificate issuer refuses pending identities. Approval is a separate
    # explicit administrator operation, represented here by the registry call.
    assert main(
        [
            "issue-certificate",
            "--state-dir", str(receiving_state),
            "--agent-id", agent_id,
        ]
    ) == 2
    assert not (receiving_state / "agent-exports").exists()

    approved = approve_agent(receiving_database, agent_id)
    assert approved.status == "approved"

    issued = _run_cli(
        [
            "issue-certificate",
            "--state-dir", str(receiving_state),
            "--agent-id", agent_id,
        ],
        capsys,
    )
    certificate_path = Path(str(issued["certificate_path"]))
    ca_path = Path(str(issued["server_ca_path"]))
    assert issued["status"] == "issued"
    assert issued["manager_id"] == receiving_manager_id
    assert issued["agent_id"] == agent_id
    assert issued["private_key_exported"] is False
    assert stat.S_IMODE(certificate_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(ca_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(certificate_path.parent.stat().st_mode) == 0o700
    assert b"PRIVATE KEY" not in certificate_path.read_bytes()
    assert b"PRIVATE KEY" not in ca_path.read_bytes()

    certificate = x509.load_pem_x509_certificate(certificate_path.read_bytes())
    sans = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert f"urn:waterwall-manager:agent:{agent_id}" in sans.get_values_for_type(
        x509.UniformResourceIdentifier
    )

    # The exported public client certificate, the local private key, and the
    # receiving Manager's CA trust certificate are exactly what the existing
    # fixed-destination peer-profile primitive requires.
    profile = configure_outbound_agent_peer_profile(
        initiating_state,
        remote_manager_id=receiving_manager_id,
        remote_agent_id=agent_id,
        local_role=REMOTE_ROLE,
        host="192.0.2.90",
        port=24786,
        server_hostname="192.0.2.90",
        client_certificate_pem=certificate_path.read_bytes(),
        client_private_key_pem=private_key_path.read_bytes(),
        server_ca_pem=ca_path.read_bytes(),
    )
    assert profile.remote_manager_id == receiving_manager_id
    assert profile.remote_agent_id == agent_id
    assert profile.local_role == REMOTE_ROLE
    assert profile.trust_mode == "private_ca"

    # The one-use invitation cannot be replayed after successful enrollment.
    assert main(
        [
            "accept",
            "--state-dir", str(receiving_state),
            "--request-file", str(received_request_path),
        ]
    ) == 2
    assert private_key_path.is_file()
    assert not (receiving_state / "agent-identity" / "agent-key.pem").exists()


def test_identity_creation_refuses_to_replace_existing_private_key(tmp_path, capsys):
    state = _state_directory(tmp_path, "manager-state")
    assert main(["identity", "create", "--state-dir", str(state)]) == 0
    key_path = state / "agent-identity" / "agent-key.pem"
    original = key_path.read_bytes()

    result = main(["identity", "create", "--state-dir", str(state)])
    captured = capsys.readouterr()

    assert result == 2
    assert "could not be created safely" in captured.err.lower()
    assert key_path.read_bytes() == original
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600


def test_identity_rotation_requires_explicit_confirmation(tmp_path, capsys):
    state = _state_directory(tmp_path, "manager-state")
    assert main(["identity", "create", "--state-dir", str(state)]) == 0
    capsys.readouterr()
    key_path = state / "agent-identity" / "agent-key.pem"
    original = key_path.read_bytes()

    result = main(["identity", "rotate", "--state-dir", str(state)])
    captured = capsys.readouterr()

    assert result == 2
    assert "--confirm" in captured.err
    assert key_path.read_bytes() == original
    assert not (state / "agent-identity" / "retired").exists()


def test_identity_rotation_archives_old_key_and_atomically_installs_new_key(tmp_path, capsys):
    state = _state_directory(tmp_path, "manager-state")
    created = _run_cli(["identity", "create", "--state-dir", str(state)], capsys)
    key_path = state / "agent-identity" / "agent-key.pem"
    original = key_path.read_bytes()

    rotated = _run_cli(
        ["identity", "rotate", "--state-dir", str(state), "--confirm"],
        capsys,
    )

    archive_path = Path(str(rotated["previous_private_key_archive"]))
    replacement = key_path.read_bytes()
    assert rotated["status"] == "rotated"
    assert rotated["previous_fingerprint"] == created["fingerprint"]
    assert rotated["fingerprint"] != created["fingerprint"]
    assert archive_path.read_bytes() == original
    assert replacement != original
    assert replacement.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(archive_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(archive_path.parent.stat().st_mode) == 0o700
    assert rotated["private_key_exported"] is False
    assert "PRIVATE KEY" not in json.dumps(rotated)


def test_identity_rotation_refuses_a_conflicting_retired_key_archive(tmp_path, capsys):
    state = _state_directory(tmp_path, "manager-state")
    created = _run_cli(["identity", "create", "--state-dir", str(state)], capsys)
    key_path = state / "agent-identity" / "agent-key.pem"
    original = key_path.read_bytes()
    retired_directory = _private_directory(state / "agent-identity" / "retired")
    fingerprint = str(created["fingerprint"]).removeprefix("sha256:")
    conflict_path = retired_directory / f"agent-key-{fingerprint}.pem"
    conflict_path.write_bytes(b"not-the-original-private-key")
    conflict_path.chmod(0o600)

    result = main(
        ["identity", "rotate", "--state-dir", str(state), "--confirm"]
    )
    captured = capsys.readouterr()

    assert result == 2
    assert "occupied by different content" in captured.err.lower()
    assert key_path.read_bytes() == original


def test_accept_rejects_duplicate_json_keys_without_consuming_invitation(tmp_path, capsys):
    state = _state_directory(tmp_path, "manager-state")
    invitation = issue_pairing_invitation(state / "agents.sqlite3")
    manager_id = get_or_create_manager_id(state / "agents.sqlite3")
    incoming = _private_directory(state / "incoming")
    request_path = incoming / "duplicate.json"
    request_path.write_text(
        json.dumps({
            "version": 1,
            "manager_id": manager_id,
            "display_name": "agent",
            "token": invitation.token,
            "public_key": "A" * 43,
            "proof_signature": "B" * 86,
        }).replace('"version": 1', '"version": 1, "version": 1'),
        encoding="utf-8",
    )
    os.chmod(request_path, 0o600)

    result = main([
        "accept",
        "--state-dir", str(state),
        "--request-file", str(request_path),
    ])
    captured = capsys.readouterr()

    assert result == 2
    assert "duplicate json keys" in captured.err.lower()
    assert not (state / "agent-exports").exists()


def test_accept_rejects_request_for_another_manager(tmp_path, capsys):
    state = _state_directory(tmp_path, "manager-state")
    request_directory = _private_directory(state / "incoming")
    request_path = request_directory / "request.json"
    request_path.write_text(
        json.dumps({
            "version": 1,
            "manager_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "display_name": "agent",
            "token": "wwm1." + "A" * 43,
            "public_key": "A" * 43,
            "proof_signature": "B" * 86,
        }),
        encoding="utf-8",
    )
    os.chmod(request_path, 0o600)

    result = main([
        "accept",
        "--state-dir", str(state),
        "--request-file", str(request_path),
    ])
    captured = capsys.readouterr()

    assert result == 2
    assert "different manager" in captured.err.lower()
