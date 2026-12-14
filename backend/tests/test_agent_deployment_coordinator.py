from __future__ import annotations

import asyncio
import json
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from waterwall_manager.agents import deployment_coordinator as coordinator
from waterwall_manager.agents.deployment_coordinator import (
    AgentDeploymentCoordinatorError,
    AgentPeerConnectionError,
    cancel_multi_tunnel_two_host_deployment,
    cancel_two_host_deployment,
    deploy_multi_tunnel_two_host_deployment,
    get_multi_tunnel_two_host_deployment,
    get_two_host_deployment,
    prepare_multi_tunnel_two_host_deployment,
    prepare_two_host_deployment,
    rebind_two_host_deployment_profile,
    rollback_multi_tunnel_two_host_deployment,
)
from waterwall_manager.agents.deployment_protocol import (
    multi_tunnel_manifest_sha256,
    topology_blueprint_sha256,
)
from waterwall_manager.agents.peer_profiles import configure_outbound_agent_peer_profile
from waterwall_manager.agents.registry import (
    approve_agent,
    complete_pairing,
    generate_agent_keypair,
    get_or_create_manager_id,
    issue_pairing_invitation,
    set_agent_deployment_permission,
    sign_enrollment_proof,
)

DEPLOYMENT_ID = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
PROFILE_ID = "c73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
LOCAL_CANDIDATE_ID = "d73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
REMOTE_CANDIDATE_ID = "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
LOCAL_TOKEN = "L" * 43
REMOTE_TOKEN = "R" * 43
LOCAL_CONFIG_HASH = "1" * 64
LOCAL_NODES_HASH = "2" * 64
REMOTE_CONFIG_HASH = "3" * 64
REMOTE_NODES_HASH = "4" * 64

TOPOLOGY = {
    "template": "tcp-forward",
    "client_endpoint": {"id": "endpoint-a", "label": "Client"},
    "server_endpoint": {"id": "endpoint-b", "label": "Server"},
    "client": {
        "listen_address": "127.0.0.1",
        "listen_port": 1080,
        "remote_address": "203.0.113.10",
        "remote_port": 9443,
    },
    "server": {
        "listen_address": "0.0.0.0",
        "listen_port": 9443,
        "destination_address": "127.0.0.1",
        "destination_port": 443,
    },
}


def _state_directory(parent: Path, name: str) -> Path:
    state = parent / name
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    return state


def _create_ca():
    now = datetime.now(UTC)
    ca_key = Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Manager test CA")])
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
    return ca_key, ca_name, ca_certificate.public_bytes(serialization.Encoding.PEM)


def _signed_agent_certificate(
    *,
    ca_key,
    ca_name,
    agent_id: str,
    private_key: Ed25519PrivateKey,
) -> bytes:
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Manager Agent")]))
        .issuer_name(ca_name)
        .public_key(private_key.public_key())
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
                    f"urn:waterwall-manager:agent:{agent_id}"
                )
            ]),
            critical=False,
        )
        .sign(ca_key, algorithm=None)
    )
    return certificate.public_bytes(serialization.Encoding.PEM)


def _signed_server_certificate(*, ca_key, ca_name, private_key: Ed25519PrivateKey) -> bytes:
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_name)
        .public_key(private_key.public_key())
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
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(ca_key, algorithm=None)
    )
    return certificate.public_bytes(serialization.Encoding.PEM)


def _enrol_remote_peer(remote_state: Path, *, remote_role: str):
    database = remote_state / "agents.sqlite3"
    invitation = issue_pairing_invitation(database)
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
        display_name="local-manager-peer",
        public_key=keys.public_key,
        proof_signature=proof,
    )
    approved = approve_agent(database, pending.agent_id)
    set_agent_deployment_permission(
        database,
        approved.agent_id,
        enabled=True,
        local_role=remote_role,
    )
    return invitation.manager_id, approved, keys


def _make_remote_profile(
    local_state: Path,
    remote_state: Path,
    *,
    local_role: str,
    profile_role: str | None = None,
    remote_manager_id_override: str | None = None,
):
    remote_role = "server" if local_role == "client" else "client"
    remote_manager_id, approved, agent_keys = _enrol_remote_peer(
        remote_state,
        remote_role=remote_role,
    )
    ca_key, ca_name, ca_pem = _create_ca()
    agent_private_key = Ed25519PrivateKey.from_private_bytes(agent_keys.private_key_raw)
    client_certificate_pem = _signed_agent_certificate(
        ca_key=ca_key,
        ca_name=ca_name,
        agent_id=approved.agent_id,
        private_key=agent_private_key,
    )
    profile = configure_outbound_agent_peer_profile(
        local_state,
        profile_id=PROFILE_ID,
        remote_manager_id=remote_manager_id_override or remote_manager_id,
        remote_agent_id=approved.agent_id,
        local_role=profile_role or remote_role,
        host="127.0.0.1",
        port=24786,
        server_hostname="localhost",
        client_certificate_pem=client_certificate_pem,
        client_private_key_pem=agent_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        server_ca_pem=ca_pem,
    )
    return profile, {
        "remote_manager_id": remote_manager_id,
        "approved_agent": approved,
        "agent_keys": agent_keys,
        "ca_key": ca_key,
        "ca_name": ca_name,
        "ca_pem": ca_pem,
        "client_certificate_pem": client_certificate_pem,
        "agent_private_key": agent_private_key,
    }


def _local_prepare_stub(monkeypatch, *, version: str = "1.6.96"):
    from waterwall_manager import main

    calls = []

    def prepare(body):
        calls.append(body)
        role = body["role"]
        now = int(datetime.now(UTC).timestamp())
        return {
            "prepared": True,
            "deployment_id": body["deployment_id"],
            "local_role": role,
            "candidate_id": LOCAL_CANDIDATE_ID if role == "client" else REMOTE_CANDIDATE_ID,
            "topology_sha256": topology_blueprint_sha256(TOPOLOGY),
            "config_sha256": LOCAL_CONFIG_HASH if role == "client" else REMOTE_CONFIG_HASH,
            "nodes_sha256": LOCAL_NODES_HASH if role == "client" else REMOTE_NODES_HASH,
            "waterwall_version": version,
            "prepare_token": LOCAL_TOKEN if role == "client" else REMOTE_TOKEN,
            "prepared_at": now,
            "expires_at": now + 300,
        }

    monkeypatch.setattr(main, "manager_core_prepare_config", prepare)
    return calls


def _fake_transport(
    monkeypatch,
    *,
    prepare_error: Exception | None = None,
    cancel_error: Exception | None = None,
    version: str = "1.6.96",
    manager_id: str | None = None,
    candidate_id: str | None = None,
):
    calls: list[tuple[str, str, str]] = []

    async def exchange(profile, payload, *, timeout_seconds=8.0):
        operation = payload["operation"]
        calls.append((profile.profile_id, operation, payload["request_id"]))
        if operation == "waterwall.config.prepare":
            if prepare_error is not None:
                raise prepare_error
            now = int(datetime.now(UTC).timestamp())
            return {
                "deployment_protocol_version": 1,
                "manager_id": manager_id or profile.remote_manager_id,
                "request_id": payload["request_id"],
                "operation": "waterwall.config.prepared",
                "receipt": {
                    "deployment_protocol_version": 1,
                    "request_id": payload["request_id"],
                    "deployment_id": payload["deployment_id"],
                    "candidate_id": candidate_id or (
                        REMOTE_CANDIDATE_ID
                        if profile.local_role == "server"
                        else LOCAL_CANDIDATE_ID
                    ),
                    "operation": "waterwall.config.prepared",
                    "local_role": profile.local_role,
                    "topology_sha256": topology_blueprint_sha256(TOPOLOGY),
                    "config_sha256": REMOTE_CONFIG_HASH,
                    "nodes_sha256": REMOTE_NODES_HASH,
                    "waterwall_version": version,
                    "prepare_token": REMOTE_TOKEN,
                    "prepared_at": now,
                    "expires_at": now + 300,
                },
            }
        if operation == "waterwall.config.prepare.cancel":
            if cancel_error is not None:
                raise cancel_error
            return {
                "deployment_protocol_version": 1,
                "manager_id": profile.remote_manager_id,
                "request_id": payload["request_id"],
                "operation": "waterwall.config.prepare.cancelled",
                "deployment_id": payload["deployment_id"],
                "candidate_id": payload["candidate_id"],
                "cancelled": True,
            }
        raise AssertionError(f"unexpected operation {operation}")

    monkeypatch.setattr(coordinator, "exchange_deployment_request", exchange)
    return calls


def _install_local_cancel(monkeypatch):
    from waterwall_manager import core_lifecycle

    calls = []

    def discard(candidate_id, deployment_id, token):
        calls.append((candidate_id, deployment_id, token))
        return {
            "candidate_id": candidate_id,
            "deployment_id": deployment_id,
            "discarded": True,
            "already_discarded": False,
        }

    monkeypatch.setattr(core_lifecycle, "discard_prepared_core_config", discard)
    return calls


def _run_prepare(
    state: Path,
    *,
    local_role: str,
    profile_id: str = PROFILE_ID,
    skip_runtime_validation: bool = False,
):
    return asyncio.run(prepare_two_host_deployment(
        state,
        deployment_id=DEPLOYMENT_ID,
        topology=TOPOLOGY,
        local_role=local_role,
        remote_profile_id=profile_id,
        skip_runtime_validation=skip_runtime_validation,
    ))



MULTI_DEPLOYMENT_ID = "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
LOCAL_MULTI_CANDIDATE_ID = "a41cc101-1c9a-4f66-9a42-3de33af5a0bc"
REMOTE_MULTI_CANDIDATE_ID = "b41cc101-1c9a-4f66-9a42-3de33af5a0bc"
LOCAL_MULTI_GENERATION_ID = "c41cc101-1c9a-4f66-9a42-3de33af5a0bc"
REMOTE_MULTI_GENERATION_ID = "d41cc101-1c9a-4f66-9a42-3de33af5a0bc"
LOCAL_MULTI_TOKEN = "L" * 43
REMOTE_MULTI_TOKEN = "R" * 43


def _multi_manifest() -> dict:
    return {
        "manifest_version": 1,
        "tunnels": [
            {"name": "Telegram", "design_sha256": "1" * 64},
            {"name": "Service B", "design_sha256": "2" * 64},
        ],
    }


def _multi_local_prepare_stub(monkeypatch, *, version: str = "1.6.96"):
    from waterwall_manager import main

    calls = []
    manifest = _multi_manifest()
    manifest_digest = multi_tunnel_manifest_sha256(manifest)

    def prepare(body):
        calls.append(body)
        role = body["local_role"]
        now = int(datetime.now(UTC).timestamp())
        return {
            "prepared": True,
            "candidate_files_staged": True,
            "active_core_files_changed": False,
            "core_service_changed": False,
            "peer_contacted": False,
            "runtime_validation_required": True,
            "runtime_validation_performed": False,
            "candidate": {
                "candidate_id": LOCAL_MULTI_CANDIDATE_ID,
                "deployment_id": body["deployment_id"],
                "generation_id": LOCAL_MULTI_GENERATION_ID,
                "local_role": role,
                "manifest_sha256": manifest_digest,
                "generation_sha256": "3" * 64,
                "core_config_sha256": "4" * 64,
                "tunnel_count": len(body["manifest"]["tunnels"]),
                "waterwall_version": version,
                "waterwall_binary_sha256": "5" * 64,
                "prepare_token": LOCAL_MULTI_TOKEN,
                "prepared_at": now,
                "expires_at": now + 300,
            },
        }

    monkeypatch.setattr(main, "manager_core_tunnels_prepare", prepare)
    return calls


def _fake_multi_tunnel_transport(
    monkeypatch,
    *,
    prepare_error: Exception | None = None,
    cancel_error: Exception | None = None,
    version: str = "1.6.96",
    manager_id: str | None = None,
    manifest_digest: str | None = None,
):
    calls: list[tuple[str, str, str]] = []

    async def exchange(profile, payload, *, timeout_seconds=8.0):
        operation = payload["operation"]
        calls.append((profile.profile_id, operation, payload["request_id"]))
        if operation == "waterwall.multi_tunnel.prepare":
            if prepare_error is not None:
                raise prepare_error
            now = int(datetime.now(UTC).timestamp())
            return {
                "deployment_protocol_version": 2,
                "manager_id": manager_id or profile.remote_manager_id,
                "request_id": payload["request_id"],
                "operation": "waterwall.multi_tunnel.prepared",
                "runtime_validation_required": True,
                "runtime_validation_performed": False,
                "receipt": {
                    "deployment_protocol_version": 2,
                    "request_id": payload["request_id"],
                    "deployment_id": payload["deployment_id"],
                    "candidate_id": REMOTE_MULTI_CANDIDATE_ID,
                    "generation_id": REMOTE_MULTI_GENERATION_ID,
                    "operation": "waterwall.multi_tunnel.prepared",
                    "local_role": profile.local_role,
                    "manifest_sha256": manifest_digest or multi_tunnel_manifest_sha256(_multi_manifest()),
                    "generation_sha256": "6" * 64,
                    "core_config_sha256": "7" * 64,
                    "tunnel_count": len(payload["manifest"]["tunnels"]),
                    "waterwall_version": version,
                    "waterwall_binary_sha256": "8" * 64,
                    "prepare_token": REMOTE_MULTI_TOKEN,
                    "prepared_at": now,
                    "expires_at": now + 300,
                },
            }
        if operation == "waterwall.multi_tunnel.prepare.cancel":
            if cancel_error is not None:
                raise cancel_error
            return {
                "deployment_protocol_version": 2,
                "manager_id": profile.remote_manager_id,
                "request_id": payload["request_id"],
                "operation": "waterwall.multi_tunnel.prepare.cancelled",
                "deployment_id": payload["deployment_id"],
                "candidate_id": payload["candidate_id"],
                "generation_id": payload["generation_id"],
                "local_role": payload["local_role"],
                "manifest_sha256": payload["manifest_sha256"],
                "generation_sha256": payload["generation_sha256"],
                "cancelled": True,
                "already_cancelled": False,
            }
        raise AssertionError(f"unexpected multi-tunnel operation {operation}")

    monkeypatch.setattr(coordinator, "exchange_deployment_request", exchange)
    return calls


def _install_local_multi_tunnel_cancel(monkeypatch, *, role: str = "client"):
    from waterwall_manager import core_lifecycle

    calls = []

    def discard(candidate_id, deployment_id, token):
        calls.append((candidate_id, deployment_id, token))
        return {
            "candidate_id": candidate_id,
            "deployment_id": deployment_id,
            "generation_id": LOCAL_MULTI_GENERATION_ID,
            "local_role": role,
            "manifest_sha256": multi_tunnel_manifest_sha256(_multi_manifest()),
            "generation_sha256": "3" * 64,
            "discarded": True,
            "already_discarded": False,
        }

    monkeypatch.setattr(core_lifecycle, "discard_prepared_core_multi_tunnel_candidate", discard)
    return calls



def test_runtime_validation_skip_flag_is_opt_in_and_persisted_in_deployment_record(tmp_path, monkeypatch):
    default_payload = coordinator._request_payload(
        deployment_id=DEPLOYMENT_ID,
        local_role="server",
        topology=TOPOLOGY,
        now=1_800_000_000,
    )
    skipped_payload = coordinator._request_payload(
        deployment_id=DEPLOYMENT_ID,
        local_role="server",
        topology=TOPOLOGY,
        now=1_800_000_000,
        skip_runtime_validation=True,
    )
    assert "skip_runtime_validation" not in default_payload
    assert skipped_payload["skip_runtime_validation"] is True

    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    local_calls = _local_prepare_stub(monkeypatch)
    _fake_transport(monkeypatch)

    result = _run_prepare(
        local_state,
        local_role="client",
        skip_runtime_validation=True,
    )

    assert result["state"] == "prepared"
    assert result["runtime_validation_skipped"] is True
    assert local_calls[0]["skip_runtime_validation"] is True
    stored = get_two_host_deployment(local_state, DEPLOYMENT_ID)
    assert stored["runtime_validation_skipped"] is True


def test_local_and_remote_prepare_pair_persists_encrypted_tokens_and_sanitized_receipts(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    profile, remote = _make_remote_profile(
        local_state,
        remote_state,
        local_role="client",
    )
    local_calls = _local_prepare_stub(monkeypatch)
    _fake_transport(monkeypatch)
    _install_local_cancel(monkeypatch)

    result = _run_prepare(local_state, local_role="client")

    assert result["state"] == "prepared"
    assert result["local_manager_id"] != remote["remote_manager_id"]
    assert result["local_role"] == "client"
    assert result["commit_performed"] is False
    assert {item["peer_type"] for item in result["peers"]} == {"local", "remote"}
    assert {item["local_role"] for item in result["peers"]} == {"client", "server"}
    assert {item["manager_id"] for item in result["peers"]} == {
        result["local_manager_id"],
        remote["remote_manager_id"],
    }
    assert local_calls == [{
        "deployment_id": DEPLOYMENT_ID,
        "role": "client",
        "topology": TOPOLOGY,
    }]
    assert all("prepare_token" not in json.dumps(item) for item in result["peers"])

    record_path = local_state / "agent-deployments" / DEPLOYMENT_ID / "record.bin"
    assert record_path.exists()
    encrypted = record_path.read_bytes()
    assert LOCAL_TOKEN.encode() not in encrypted
    assert REMOTE_TOKEN.encode() not in encrypted
    assert get_two_host_deployment(local_state, DEPLOYMENT_ID)["state"] == "prepared"
    assert profile.profile_id == PROFILE_ID


def test_role_reversal_prepares_local_server_and_remote_client(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    profile, _remote = _make_remote_profile(
        local_state,
        remote_state,
        local_role="server",
    )
    calls = _local_prepare_stub(monkeypatch)
    _fake_transport(monkeypatch)

    result = _run_prepare(local_state, local_role="server")

    assert result["state"] == "prepared"
    assert calls[0]["role"] == "server"
    remote_peer = next(item for item in result["peers"] if item["peer_type"] == "remote")
    assert remote_peer["local_role"] == "client"
    assert profile.local_role == "client"


def test_remote_prepare_outage_cancels_only_local_candidate_and_marks_remote_unknown(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _local_prepare_stub(monkeypatch)
    calls = _fake_transport(
        monkeypatch,
        prepare_error=AgentPeerConnectionError("simulated peer outage"),
    )
    local_cancel_calls = _install_local_cancel(monkeypatch)

    result = _run_prepare(local_state, local_role="client")

    assert result["state"] == "partial_outcome_unknown"
    assert result["cleanup_required"] is False
    assert result["unknown_remote_outcomes"] == [PROFILE_ID]
    assert local_cancel_calls == [(LOCAL_CANDIDATE_ID, DEPLOYMENT_ID, LOCAL_TOKEN)]
    assert [operation for _, operation, _ in calls] == ["waterwall.config.prepare"]
    assert all("prepare_token" not in json.dumps(item) for item in result["peers"])


@pytest.mark.parametrize(
    ("kwargs", "pair_error"),
    [
        ({"version": "1.6.97"}, "core_version_mismatch"),
        ({"candidate_id": LOCAL_CANDIDATE_ID}, "duplicate_candidate_id"),
    ],
)
def test_incompatible_remote_receipt_cancels_both_candidates(
    tmp_path, monkeypatch, kwargs, pair_error
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _local_prepare_stub(monkeypatch)
    calls = _fake_transport(monkeypatch, **kwargs)
    local_cancel_calls = _install_local_cancel(monkeypatch)

    result = _run_prepare(local_state, local_role="client")

    assert result["state"] == "cancelled_after_partial_prepare"
    assert result["pair_error"] == pair_error
    assert local_cancel_calls == [(LOCAL_CANDIDATE_ID, DEPLOYMENT_ID, LOCAL_TOKEN)]
    assert [operation for _, operation, _ in calls] == [
        "waterwall.config.prepare",
        "waterwall.config.prepare.cancel",
    ]
    assert all(item["state"] == "cancelled" for item in result["peers"])


def test_wrong_remote_manager_identity_is_untrusted_and_local_candidate_is_cancelled(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    local_manager_id = get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _local_prepare_stub(monkeypatch)
    calls = _fake_transport(monkeypatch, manager_id=local_manager_id)
    local_cancel_calls = _install_local_cancel(monkeypatch)

    result = _run_prepare(local_state, local_role="client")

    assert result["state"] == "partial_outcome_unknown"
    assert result["unknown_remote_outcomes"] == [PROFILE_ID]
    assert result["peers"][1]["receipt"] is None
    assert local_cancel_calls == [(LOCAL_CANDIDATE_ID, DEPLOYMENT_ID, LOCAL_TOKEN)]
    assert [operation for _, operation, _ in calls] == ["waterwall.config.prepare"]


def test_cancel_retries_remote_cleanup_without_repeating_local_cancel(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _local_prepare_stub(monkeypatch)
    first_calls = _fake_transport(monkeypatch)
    local_cancel_calls = _install_local_cancel(monkeypatch)

    prepared = _run_prepare(local_state, local_role="client")
    assert prepared["state"] == "prepared"

    async def fail_cancel(profile, payload, *, timeout_seconds=8.0):
        if payload["operation"] == "waterwall.config.prepare.cancel":
            raise AgentPeerConnectionError("temporary cancellation outage")
        raise AssertionError("prepare must not be repeated")

    monkeypatch.setattr(coordinator, "exchange_deployment_request", fail_cancel)
    pending = asyncio.run(cancel_two_host_deployment(local_state, DEPLOYMENT_ID))
    assert pending["state"] == "cleanup_required"
    assert pending["cleanup_required"] is True
    assert local_cancel_calls == [(LOCAL_CANDIDATE_ID, DEPLOYMENT_ID, LOCAL_TOKEN)]

    async def retry_cancel(profile, payload, *, timeout_seconds=8.0):
        assert payload["operation"] == "waterwall.config.prepare.cancel"
        assert payload["candidate_id"] == REMOTE_CANDIDATE_ID
        assert payload["prepare_token"] == REMOTE_TOKEN
        return {
            "deployment_protocol_version": 1,
            "manager_id": profile.remote_manager_id,
            "request_id": payload["request_id"],
            "operation": "waterwall.config.prepare.cancelled",
            "deployment_id": payload["deployment_id"],
            "candidate_id": payload["candidate_id"],
            "cancelled": True,
        }

    monkeypatch.setattr(coordinator, "exchange_deployment_request", retry_cancel)
    cancelled = asyncio.run(cancel_two_host_deployment(local_state, DEPLOYMENT_ID))
    assert cancelled["state"] == "cancelled"
    assert cancelled["cleanup_required"] is False
    assert local_cancel_calls == [(LOCAL_CANDIDATE_ID, DEPLOYMENT_ID, LOCAL_TOKEN)]
    assert all("prepare_token" not in json.dumps(item) for item in cancelled["peers"])
    assert first_calls[0][1] == "waterwall.config.prepare"


def test_wrong_remote_role_and_self_manager_profiles_are_denied_before_local_prepare(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client", profile_role="client")
    prepare_calls = _local_prepare_stub(monkeypatch)

    with pytest.raises(AgentDeploymentCoordinatorError, match="opposite local role"):
        _run_prepare(local_state, local_role="client")
    assert prepare_calls == []

    # A configured profile for the local Manager identity is rejected as self-pairing.
    self_state = _state_directory(tmp_path, "self-profile-state")
    self_manager_id = get_or_create_manager_id(self_state / "agents.sqlite3")
    remote_agent_id = "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    ca_key, ca_name, ca_pem = _create_ca()
    fake_agent_key = Ed25519PrivateKey.generate()
    fake_cert = _signed_agent_certificate(
        ca_key=ca_key,
        ca_name=ca_name,
        agent_id=remote_agent_id,
        private_key=fake_agent_key,
    )
    configure_outbound_agent_peer_profile(
        self_state,
        profile_id="a73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        remote_manager_id=self_manager_id,
        remote_agent_id=remote_agent_id,
        local_role="server",
        host="127.0.0.1",
        port=24786,
        server_hostname="localhost",
        client_certificate_pem=fake_cert,
        client_private_key_pem=fake_agent_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        server_ca_pem=ca_pem,
    )
    with pytest.raises(AgentDeploymentCoordinatorError, match="different Manager"):
        asyncio.run(prepare_two_host_deployment(
            self_state,
            deployment_id=DEPLOYMENT_ID,
            topology=TOPOLOGY,
            local_role="client",
            remote_profile_id="a73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        ))


def test_local_prepare_failure_does_not_contact_remote_or_leave_active_candidate(
    tmp_path, monkeypatch
):
    from fastapi import HTTPException

    from waterwall_manager import main

    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    calls = []

    def fail_local(body):
        calls.append(body)
        raise HTTPException(status_code=409, detail="local Core not ready")

    monkeypatch.setattr(main, "manager_core_prepare_config", fail_local)
    network_calls = _fake_transport(monkeypatch)
    result = _run_prepare(local_state, local_role="client")

    assert result["state"] == "prepare_failed"
    assert result["peers"][0]["state"] == "failed"
    assert result["peers"][1]["state"] == "not_contacted"
    assert len(calls) == 1
    assert network_calls == []


def test_repeated_deployment_id_is_reserved_before_any_second_prepare(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    prepare_calls = _local_prepare_stub(monkeypatch)
    network_calls = _fake_transport(monkeypatch)

    first = _run_prepare(local_state, local_role="client")
    assert first["state"] == "prepared"
    with pytest.raises(AgentDeploymentCoordinatorError, match="already has"):
        _run_prepare(local_state, local_role="client")
    assert len(prepare_calls) == 1
    assert len(network_calls) == 1


def test_real_mtls_outbound_prepare_and_token_bound_remote_cancel(tmp_path, monkeypatch):
    from waterwall_manager.agents.listener import start_agent_listener
    from waterwall_manager.agents.transport import build_server_tls_context

    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    remote_manager_id, approved, agent_keys = _enrol_remote_peer(
        remote_state,
        remote_role="server",
    )
    ca_key, ca_name, ca_pem = _create_ca()

    agent_private_key = Ed25519PrivateKey.from_private_bytes(agent_keys.private_key_raw)
    client_certificate_pem = _signed_agent_certificate(
        ca_key=ca_key,
        ca_name=ca_name,
        agent_id=approved.agent_id,
        private_key=agent_private_key,
    )
    server_private_key = Ed25519PrivateKey.generate()
    server_certificate_pem = _signed_server_certificate(
        ca_key=ca_key,
        ca_name=ca_name,
        private_key=server_private_key,
    )
    server_certificate_path = remote_state / "manager-server.pem"
    server_private_key_path = remote_state / "manager-server-key.pem"
    server_ca_path = remote_state / "manager-server-ca.pem"
    server_certificate_path.write_bytes(server_certificate_pem)
    server_private_key_path.write_bytes(server_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    server_ca_path.write_bytes(ca_pem)
    for path in (server_certificate_path, server_private_key_path, server_ca_path):
        path.chmod(0o600)

    server_context = build_server_tls_context(
        certificate_path=server_certificate_path,
        private_key_path=server_private_key_path,
        client_ca_path=server_ca_path,
    )
    configure_outbound_agent_peer_profile(
        local_state,
        profile_id=PROFILE_ID,
        remote_manager_id=remote_manager_id,
        remote_agent_id=approved.agent_id,
        local_role="server",
        host="127.0.0.1",
        port=24786,
        server_hostname="localhost",
        client_certificate_pem=client_certificate_pem,
        client_private_key_pem=agent_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        server_ca_pem=ca_pem,
    )
    prepare_calls = _local_prepare_stub(monkeypatch)
    local_cancel_calls = _install_local_cancel(monkeypatch)
    from waterwall_manager import core_lifecycle

    candidate_prepared_at = int(datetime.now(UTC).timestamp())
    # The remote Manager's prepared candidate is a Manager-owned Server role.
    monkeypatch.setattr(
        core_lifecycle,
        "get_core_status",
        lambda: {
            "installed": True,
            "ownership": "manager_owned",
            "service": {
                "staged_candidate": {
                    "available": True,
                    "expired": False,
                    "candidate_id": REMOTE_CANDIDATE_ID,
                    "deployment_id": DEPLOYMENT_ID,
                    "local_role": "server",
                    "prepared_at": candidate_prepared_at,
                    "expires_at": candidate_prepared_at + 300,
                },
            },
        },
    )

    async def run_with_listener():
        listener = await start_agent_listener(
            remote_state,
            listen_host="127.0.0.1",
            listen_port=0,
            tls_context=server_context,
        )
        try:
            profile = coordinator.load_outbound_agent_peer_profile(local_state, PROFILE_ID)
            local_profile_port = listener.sockets[0].getsockname()[1]
            from dataclasses import replace
            profile = replace(profile, port=local_profile_port)

            # The fixed profile used by the coordinator is stored before the listener
            # starts; substitute only the ephemeral port in the controlled test.
            monkeypatch.setattr(
                coordinator,
                "load_outbound_agent_peer_profile",
                lambda *_args, **_kwargs: profile,
            )
            prepared = await prepare_two_host_deployment(
                local_state,
                deployment_id=DEPLOYMENT_ID,
                topology=TOPOLOGY,
                local_role="client",
                remote_profile_id=PROFILE_ID,
            )
            assert prepared["state"] == "prepared"
            assert prepared["local_manager_id"] != remote_manager_id

            cancelled = await cancel_two_host_deployment(local_state, DEPLOYMENT_ID)
            return prepared, cancelled
        finally:
            listener.close()
            await listener.wait_closed()

    # Remote dispatch needs a different staged candidate for the opposite role.
    result = asyncio.run(run_with_listener())
    prepared, cancelled = result
    assert prepared["state"] == "prepared"
    assert cancelled["state"] == "cancelled"
    assert set(local_cancel_calls) == {
        (LOCAL_CANDIDATE_ID, DEPLOYMENT_ID, LOCAL_TOKEN),
        (REMOTE_CANDIDATE_ID, DEPLOYMENT_ID, REMOTE_TOKEN),
    }
    assert len(prepare_calls) == 2
    assert {call["role"] for call in prepare_calls} == {"client", "server"}



def test_same_deployment_id_concurrent_prepare_is_serialized_before_candidate_creation(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    entered = threading.Event()
    release = threading.Event()
    calls = []

    def blocking_prepare(body):
        calls.append(body)
        entered.set()
        if not release.wait(timeout=5):
            raise AssertionError("test did not release the first prepare operation")
        now = int(datetime.now(UTC).timestamp())
        return {
            "prepared": True,
            "deployment_id": body["deployment_id"],
            "local_role": body["role"],
            "candidate_id": LOCAL_CANDIDATE_ID,
            "topology_sha256": topology_blueprint_sha256(TOPOLOGY),
            "config_sha256": LOCAL_CONFIG_HASH,
            "nodes_sha256": LOCAL_NODES_HASH,
            "waterwall_version": "1.6.96",
            "prepare_token": LOCAL_TOKEN,
            "prepared_at": now,
            "expires_at": now + 300,
        }

    from waterwall_manager import main

    monkeypatch.setattr(main, "manager_core_prepare_config", blocking_prepare)
    _fake_transport(monkeypatch)

    async def run():
        first = asyncio.create_task(prepare_two_host_deployment(
            local_state,
            deployment_id=DEPLOYMENT_ID,
            topology=TOPOLOGY,
            local_role="client",
            remote_profile_id=PROFILE_ID,
        ))
        assert await asyncio.to_thread(entered.wait, 3)
        second = asyncio.create_task(prepare_two_host_deployment(
            local_state,
            deployment_id=DEPLOYMENT_ID,
            topology=TOPOLOGY,
            local_role="client",
            remote_profile_id=PROFILE_ID,
        ))
        await asyncio.sleep(0.1)
        assert not second.done()
        release.set()
        first_result = await first
        with pytest.raises(AgentDeploymentCoordinatorError, match="already has"):
            await second
        return first_result

    result = asyncio.run(run())
    assert result["state"] == "prepared"
    assert len(calls) == 1


def test_concurrent_cancel_requests_only_dispatch_each_cleanup_once(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _local_prepare_stub(monkeypatch)
    _fake_transport(monkeypatch)
    local_cancel_calls = _install_local_cancel(monkeypatch)
    assert _run_prepare(local_state, local_role="client")["state"] == "prepared"

    async def run():
        cancellation_started = asyncio.Event()
        allow_cancellation = asyncio.Event()
        remote_cancel_calls = []

        async def controlled_exchange(profile, payload, *, timeout_seconds=20.0):
            assert payload["operation"] == "waterwall.config.prepare.cancel"
            remote_cancel_calls.append(payload["candidate_id"])
            cancellation_started.set()
            await allow_cancellation.wait()
            return {
                "deployment_protocol_version": 1,
                "manager_id": profile.remote_manager_id,
                "request_id": payload["request_id"],
                "operation": "waterwall.config.prepare.cancelled",
                "deployment_id": payload["deployment_id"],
                "candidate_id": payload["candidate_id"],
                "cancelled": True,
            }

        monkeypatch.setattr(coordinator, "exchange_deployment_request", controlled_exchange)
        first = asyncio.create_task(cancel_two_host_deployment(local_state, DEPLOYMENT_ID))
        await cancellation_started.wait()
        second = asyncio.create_task(cancel_two_host_deployment(local_state, DEPLOYMENT_ID))
        await asyncio.sleep(0.1)
        assert not second.done()
        allow_cancellation.set()
        return await first, await second, remote_cancel_calls

    first, second, remote_cancel_calls = asyncio.run(run())
    assert first["state"] == second["state"] == "cancelled"
    assert local_cancel_calls == [(LOCAL_CANDIDATE_ID, DEPLOYMENT_ID, LOCAL_TOKEN)]
    assert remote_cancel_calls == [REMOTE_CANDIDATE_ID]



def test_recovery_rebind_accepts_renewed_cert_and_ca_only_for_same_peer_identity(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    old_profile, identity = _make_remote_profile(
        local_state,
        remote_state,
        local_role="client",
    )
    _local_prepare_stub(monkeypatch)
    _fake_transport(monkeypatch)
    local_cancel_calls = _install_local_cancel(monkeypatch)

    prepared = asyncio.run(prepare_two_host_deployment(
        local_state,
        deployment_id=DEPLOYMENT_ID,
        topology=TOPOLOGY,
        local_role="client",
        remote_profile_id=PROFILE_ID,
    ))
    assert prepared["state"] == "prepared"

    replacement_ca_key, replacement_ca_name, replacement_ca_pem = _create_ca()
    renewed_certificate = _signed_agent_certificate(
        ca_key=replacement_ca_key,
        ca_name=replacement_ca_name,
        agent_id=old_profile.remote_agent_id,
        private_key=identity["agent_private_key"],
    )
    renewed_profile = configure_outbound_agent_peer_profile(
        local_state,
        profile_id="f73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        remote_manager_id=old_profile.remote_manager_id,
        remote_agent_id=old_profile.remote_agent_id,
        local_role=old_profile.local_role,
        host=old_profile.host,
        port=old_profile.port,
        server_hostname=old_profile.server_hostname,
        client_certificate_pem=renewed_certificate,
        client_private_key_pem=identity["agent_private_key"].private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        server_ca_pem=replacement_ca_pem,
    )
    assert renewed_profile.client_certificate_sha256 == old_profile.client_certificate_sha256
    assert renewed_profile.server_ca_sha256 != old_profile.server_ca_sha256

    # A certificate with the same Agent URI but a different enrolled key is not a renewal.
    wrong_key = Ed25519PrivateKey.generate()
    wrong_certificate = _signed_agent_certificate(
        ca_key=replacement_ca_key,
        ca_name=replacement_ca_name,
        agent_id=old_profile.remote_agent_id,
        private_key=wrong_key,
    )
    wrong_profile = configure_outbound_agent_peer_profile(
        local_state,
        profile_id="a73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        remote_manager_id=old_profile.remote_manager_id,
        remote_agent_id=old_profile.remote_agent_id,
        local_role=old_profile.local_role,
        host=old_profile.host,
        port=old_profile.port,
        server_hostname=old_profile.server_hostname,
        client_certificate_pem=wrong_certificate,
        client_private_key_pem=wrong_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        server_ca_pem=replacement_ca_pem,
    )
    with pytest.raises(AgentDeploymentCoordinatorError, match="preserve the exact"):
        rebind_two_host_deployment_profile(
            local_state,
            DEPLOYMENT_ID,
            wrong_profile.profile_id,
        )

    # An altered fixed endpoint must not be accepted, even with the same identity key.
    wrong_endpoint = configure_outbound_agent_peer_profile(
        local_state,
        profile_id="b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        remote_manager_id=old_profile.remote_manager_id,
        remote_agent_id=old_profile.remote_agent_id,
        local_role=old_profile.local_role,
        host="192.0.2.99",
        port=old_profile.port,
        server_hostname=old_profile.server_hostname,
        client_certificate_pem=renewed_certificate,
        client_private_key_pem=identity["agent_private_key"].private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        server_ca_pem=replacement_ca_pem,
    )
    with pytest.raises(AgentDeploymentCoordinatorError, match="preserve the exact"):
        rebind_two_host_deployment_profile(
            local_state,
            DEPLOYMENT_ID,
            wrong_endpoint.profile_id,
        )

    # Rebinding must not move a pending cleanup token to a different Manager
    # identity, even when the Agent certificate and enrolled key are unchanged.
    wrong_manager = configure_outbound_agent_peer_profile(
        local_state,
        profile_id="c73e8b02-7a17-4dc8-8ea9-04b4ab676a13",
        remote_manager_id="a73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        remote_agent_id=old_profile.remote_agent_id,
        local_role=old_profile.local_role,
        host=old_profile.host,
        port=old_profile.port,
        server_hostname=old_profile.server_hostname,
        client_certificate_pem=renewed_certificate,
        client_private_key_pem=identity["agent_private_key"].private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        server_ca_pem=replacement_ca_pem,
    )
    with pytest.raises(AgentDeploymentCoordinatorError, match="preserve the exact"):
        rebind_two_host_deployment_profile(
            local_state,
            DEPLOYMENT_ID,
            wrong_manager.profile_id,
        )

    # Likewise, the opposite endpoint role cannot inherit the original
    # Manager's outstanding candidate cancellation capability.
    wrong_role = configure_outbound_agent_peer_profile(
        local_state,
        profile_id="d73e8b02-7a17-4dc8-8ea9-04b4ab676a13",
        remote_manager_id=old_profile.remote_manager_id,
        remote_agent_id=old_profile.remote_agent_id,
        local_role="client",
        host=old_profile.host,
        port=old_profile.port,
        server_hostname=old_profile.server_hostname,
        client_certificate_pem=renewed_certificate,
        client_private_key_pem=identity["agent_private_key"].private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        server_ca_pem=replacement_ca_pem,
    )
    with pytest.raises(AgentDeploymentCoordinatorError, match="preserve the exact"):
        rebind_two_host_deployment_profile(
            local_state,
            DEPLOYMENT_ID,
            wrong_role.profile_id,
        )

    rebound = rebind_two_host_deployment_profile(
        local_state,
        DEPLOYMENT_ID,
        renewed_profile.profile_id,
    )
    assert rebound["peers"][1]["profile_id"] == renewed_profile.profile_id
    assert rebound["profile_rebindings"][-1]["from_profile_id"] == old_profile.profile_id
    assert rebound["profile_rebindings"][-1]["to_profile_id"] == renewed_profile.profile_id

    remote_cancel_profiles = []

    async def cancel_exchange(profile, payload, *, timeout_seconds=20.0):
        remote_cancel_profiles.append(profile.profile_id)
        assert payload["operation"] == "waterwall.config.prepare.cancel"
        return {
            "deployment_protocol_version": 1,
            "manager_id": profile.remote_manager_id,
            "request_id": payload["request_id"],
            "operation": "waterwall.config.prepare.cancelled",
            "deployment_id": payload["deployment_id"],
            "candidate_id": payload["candidate_id"],
            "cancelled": True,
        }

    monkeypatch.setattr(coordinator, "exchange_deployment_request", cancel_exchange)
    cancelled = asyncio.run(cancel_two_host_deployment(local_state, DEPLOYMENT_ID))
    assert cancelled["state"] == "cancelled"
    assert remote_cancel_profiles == [renewed_profile.profile_id]
    assert local_cancel_calls == [(LOCAL_CANDIDATE_ID, DEPLOYMENT_ID, LOCAL_TOKEN)]


def _install_full_deployment_fakes(monkeypatch, *, fail_local_activation=False, fail_remote_rollback=False):
    from waterwall_manager import core_lifecycle

    events = []
    calls = {"local_rollback": 0, "remote_rollback": 0, "remote_prepare_skips": []}
    local_results = {
        "commit": lambda candidate, deployment, role: {
            "committed": True, "candidate_id": candidate, "deployment_id": deployment,
            "local_role": role, "config_id": "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "config_sha256": LOCAL_CONFIG_HASH, "nodes_sha256": LOCAL_NODES_HASH,
            "service_active": False,
        },
        "verify": lambda candidate, deployment, role: {
            "verified": True, "candidate_id": candidate, "deployment_id": deployment,
            "local_role": role, "phase": "committed", "service_active": False,
        },
        "activate": lambda candidate, deployment, role: {
            "activated": True, "candidate_id": candidate, "deployment_id": deployment,
            "local_role": role, "service_active": True, "active_state": "active",
        },
        "health": lambda candidate, deployment, role: {
            "healthy": True, "candidate_id": candidate, "deployment_id": deployment,
            "local_role": role,
            "checks": {
                "manager_core_service": "active",
                "manager_owned_listener": {"status": "accepting", "port": 1080},
                "tcp_target": {"status": "reachable", "port": 9443},
            },
        },
        "rollback": lambda candidate, deployment, role: {
            "rolled_back": True, "candidate_id": candidate, "deployment_id": deployment,
            "local_role": role, "service_active": False,
            "previous_config_restored": False,
        },
    }

    def local_action(action):
        def run(candidate, deployment, role, token):
            events.append(("local", action, role))
            if action == "activate" and fail_local_activation:
                raise RuntimeError("simulated Core start failure")
            if action == "rollback":
                calls["local_rollback"] += 1
            return local_results[action](candidate, deployment, role)
        return run

    monkeypatch.setattr(core_lifecycle, "commit_prepared_core_config", local_action("commit"))
    monkeypatch.setattr(core_lifecycle, "verify_core_config_deployment", local_action("verify"))
    monkeypatch.setattr(core_lifecycle, "activate_core_config_deployment", local_action("activate"))
    monkeypatch.setattr(core_lifecycle, "probe_core_config_deployment_health", local_action("health"))
    monkeypatch.setattr(core_lifecycle, "rollback_core_config_deployment", local_action("rollback"))

    response_operations = {
        "waterwall.config.commit": "waterwall.config.committed",
        "waterwall.config.verify": "waterwall.config.verified",
        "waterwall.config.activate": "waterwall.config.activated",
        "waterwall.config.health": "waterwall.config.healthy",
        "waterwall.config.rollback": "waterwall.config.rolled_back",
    }

    async def exchange(profile, payload, *, timeout_seconds=20.0):
        operation = payload["operation"]
        events.append(("remote", operation, payload.get("local_role")))
        if operation == "waterwall.config.prepare":
            calls["remote_prepare_skips"].append(payload.get("skip_runtime_validation", False))
            now = int(datetime.now(UTC).timestamp())
            return {
                "deployment_protocol_version": 1,
                "manager_id": profile.remote_manager_id,
                "request_id": payload["request_id"],
                "operation": "waterwall.config.prepared",
                "receipt": {
                    "deployment_protocol_version": 1,
                    "request_id": payload["request_id"],
                    "deployment_id": payload["deployment_id"],
                    "candidate_id": REMOTE_CANDIDATE_ID,
                    "operation": "waterwall.config.prepared",
                    "local_role": profile.local_role,
                    "topology_sha256": topology_blueprint_sha256(TOPOLOGY),
                    "config_sha256": REMOTE_CONFIG_HASH,
                    "nodes_sha256": REMOTE_NODES_HASH,
                    "waterwall_version": "1.6.96",
                    "prepare_token": REMOTE_TOKEN,
                    "prepared_at": now,
                    "expires_at": now + 300,
                },
            }
        if operation == "waterwall.config.rollback":
            calls["remote_rollback"] += 1
            if fail_remote_rollback and calls["remote_rollback"] == 1:
                raise AgentPeerConnectionError("simulated rollback response outage")
        if operation not in response_operations:
            raise AssertionError(f"unexpected operation: {operation}")
        candidate = payload["candidate_id"]
        deployment = payload["deployment_id"]
        role = payload["local_role"]
        if operation == "waterwall.config.commit":
            result = {
                "committed": True, "candidate_id": candidate, "deployment_id": deployment,
                "local_role": role, "config_id": "a73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
                "config_sha256": REMOTE_CONFIG_HASH, "nodes_sha256": REMOTE_NODES_HASH,
                "service_active": False,
            }
        elif operation == "waterwall.config.verify":
            result = {
                "verified": True, "candidate_id": candidate, "deployment_id": deployment,
                "local_role": role, "phase": "committed", "service_active": False,
            }
        elif operation == "waterwall.config.activate":
            result = {
                "activated": True, "candidate_id": candidate, "deployment_id": deployment,
                "local_role": role, "service_active": True,
            }
        elif operation == "waterwall.config.health":
            result = {
                "healthy": True, "candidate_id": candidate, "deployment_id": deployment,
                "local_role": role,
                "checks": {
                    "manager_core_service": "active",
                    "manager_owned_listener": {"status": "accepting", "port": 9443},
                    "tcp_target": {"status": "reachable", "port": 443},
                },
            }
        else:
            result = {
                "rolled_back": True, "candidate_id": candidate, "deployment_id": deployment,
                "local_role": role, "service_active": False,
                "previous_config_restored": False,
            }
        return {
            "deployment_protocol_version": 1,
            "manager_id": profile.remote_manager_id,
            "request_id": payload["request_id"],
            "operation": response_operations[operation],
            "deployment_id": deployment,
            "candidate_id": candidate,
            "local_role": role,
            "result": result,
        }

    monkeypatch.setattr(coordinator, "exchange_deployment_request", exchange)
    return events, calls


@pytest.mark.parametrize("skip_runtime_validation", [False, True])
def test_full_two_host_deployment_commits_verifies_activates_and_health_checks_both_managers(
    tmp_path, monkeypatch, skip_runtime_validation
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    profile, _remote = _make_remote_profile(local_state, remote_state, local_role="client")
    local_prepare_calls = _local_prepare_stub(monkeypatch)
    events, calls = _install_full_deployment_fakes(monkeypatch)

    result = asyncio.run(coordinator.deploy_two_host_deployment(
        local_state,
        deployment_id=DEPLOYMENT_ID,
        topology=TOPOLOGY,
        local_role="client",
        remote_profile_id=PROFILE_ID,
        skip_runtime_validation=skip_runtime_validation,
    ))

    assert result["state"] == "active"
    assert result["runtime_validation_skipped"] is skip_runtime_validation
    assert local_prepare_calls[0].get("skip_runtime_validation", False) is skip_runtime_validation
    assert calls["remote_prepare_skips"] == [skip_runtime_validation]
    assert result["commit_performed"] is True
    assert len(result["health_checks"]) == 2
    assert {peer["state"] for peer in result["peers"]} == {"healthy"}
    assert all(peer["health"]["manager_core_service"] == "active" for peer in result["peers"])
    assert all("prepare_token" not in json.dumps(peer) for peer in result["peers"])
    remote_server_activation = events.index(("remote", "waterwall.config.activate", "server"))
    local_client_activation = events.index(("local", "activate", "client"))
    assert remote_server_activation < local_client_activation
    assert ("remote", "waterwall.config.commit", "server") in events
    assert ("local", "verify", "client") in events
    assert profile.remote_manager_id != result["local_manager_id"]


def test_activation_failure_automatically_rolls_back_both_exact_candidates(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _local_prepare_stub(monkeypatch)
    events, calls = _install_full_deployment_fakes(
        monkeypatch, fail_local_activation=True
    )

    result = asyncio.run(coordinator.deploy_two_host_deployment(
        local_state,
        deployment_id=DEPLOYMENT_ID,
        topology=TOPOLOGY,
        local_role="client",
        remote_profile_id=PROFILE_ID,
    ))

    assert result["state"] == "rolled_back"
    assert result["failure_phase"] == "activate"
    assert result["rollback_complete"] is True
    assert {peer["state"] for peer in result["peers"]} == {"rolled_back"}
    assert calls["local_rollback"] == 1
    assert calls["remote_rollback"] == 1
    assert events.index(("remote", "waterwall.config.activate", "server")) < events.index(("local", "activate", "client"))
    assert events.index(("local", "rollback", "client")) < events.index(("remote", "waterwall.config.rollback", "server"))
    assert "prepare_token" not in json.dumps(result)


def test_incomplete_automatic_rollback_can_be_retried_without_reverting_new_candidates(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _local_prepare_stub(monkeypatch)
    _events, calls = _install_full_deployment_fakes(
        monkeypatch, fail_local_activation=True, fail_remote_rollback=True
    )

    failed = asyncio.run(coordinator.deploy_two_host_deployment(
        local_state,
        deployment_id=DEPLOYMENT_ID,
        topology=TOPOLOGY,
        local_role="client",
        remote_profile_id=PROFILE_ID,
    ))
    assert failed["state"] == "rollback_required"
    assert failed["rollback_complete"] is False
    assert [peer["state"] for peer in failed["peers"]].count("rollback_required") == 1
    assert calls["local_rollback"] == 1
    assert calls["remote_rollback"] == 1

    recovered = asyncio.run(coordinator.rollback_two_host_deployment(local_state, DEPLOYMENT_ID))
    assert recovered["state"] == "rolled_back"
    assert recovered["rollback_complete"] is True
    assert {peer["state"] for peer in recovered["peers"]} == {"rolled_back"}
    assert calls["local_rollback"] == 1
    assert calls["remote_rollback"] == 2



def test_recovery_rebind_rejects_unknown_remote_outcomes(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    profile, identity_data = _make_remote_profile(
        local_state,
        remote_state,
        local_role="client",
    )
    _local_prepare_stub(monkeypatch)
    local_cancel_calls = _install_local_cancel(monkeypatch)
    _fake_transport(monkeypatch, prepare_error=AgentPeerConnectionError("network timeout"))
    result = asyncio.run(prepare_two_host_deployment(
        local_state,
        deployment_id=DEPLOYMENT_ID,
        topology=TOPOLOGY,
        local_role="client",
        remote_profile_id=PROFILE_ID,
    ))
    assert result["state"] == "partial_outcome_unknown"
    assert local_cancel_calls == [(LOCAL_CANDIDATE_ID, DEPLOYMENT_ID, LOCAL_TOKEN)]
    replacement_ca_key, replacement_ca_name, replacement_ca_pem = _create_ca()
    agent_private_key = identity_data["agent_private_key"]
    renewed_certificate = _signed_agent_certificate(
        ca_key=replacement_ca_key,
        ca_name=replacement_ca_name,
        agent_id=profile.remote_agent_id,
        private_key=agent_private_key,
    )
    replacement = configure_outbound_agent_peer_profile(
        local_state,
        profile_id="f73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        remote_manager_id=profile.remote_manager_id,
        remote_agent_id=profile.remote_agent_id,
        local_role=profile.local_role,
        host=profile.host,
        port=profile.port,
        server_hostname=profile.server_hostname,
        client_certificate_pem=renewed_certificate,
        client_private_key_pem=agent_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        server_ca_pem=replacement_ca_pem,
    )
    with pytest.raises(AgentDeploymentCoordinatorError, match="live, known remote candidate token"):
        rebind_two_host_deployment_profile(local_state, DEPLOYMENT_ID, replacement.profile_id)





def test_recovery_rebind_rejects_expired_remote_tokens(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _local_prepare_stub(monkeypatch)
    _fake_transport(monkeypatch)
    prepared = asyncio.run(prepare_two_host_deployment(
        local_state,
        deployment_id=DEPLOYMENT_ID,
        topology=TOPOLOGY,
        local_role="client",
        remote_profile_id=PROFILE_ID,
    ))
    assert prepared["state"] == "prepared"

    monkeypatch.setattr(coordinator.time, "time", lambda: 4_000_000_000)
    with pytest.raises(AgentDeploymentCoordinatorError, match="live, known remote candidate token"):
        rebind_two_host_deployment_profile(local_state, DEPLOYMENT_ID, PROFILE_ID)



def _run_multi_prepare(
    state: Path,
    *,
    local_role: str = "client",
    profile_id: str = PROFILE_ID,
):
    return asyncio.run(prepare_multi_tunnel_two_host_deployment(
        state,
        deployment_id=MULTI_DEPLOYMENT_ID,
        manifest=_multi_manifest(),
        local_role=local_role,
        remote_profile_id=profile_id,
    ))


def test_multi_tunnel_two_host_prepare_matches_manifest_and_persists_encrypted_role_receipts(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    local_manager_id = get_or_create_manager_id(local_state / "agents.sqlite3")
    _profile, remote = _make_remote_profile(local_state, remote_state, local_role="client")
    local_calls = _multi_local_prepare_stub(monkeypatch)
    remote_calls = _fake_multi_tunnel_transport(monkeypatch)

    result = _run_multi_prepare(local_state)

    assert result["deployment_protocol_version"] == 2
    assert result["state"] == "prepared"
    assert result["local_manager_id"] == local_manager_id
    assert result["local_manager_id"] != remote["remote_manager_id"]
    assert result["local_role"] == "client"
    assert result["manifest_sha256"] == multi_tunnel_manifest_sha256(_multi_manifest())
    assert result["tunnel_count"] == 2
    assert result["runtime_validation_required"] is True
    assert result["runtime_validation_performed"] is False
    assert result["commit_performed"] is False
    assert {peer["local_role"] for peer in result["peers"]} == {"client", "server"}
    assert {peer["manager_id"] for peer in result["peers"]} == {
        local_manager_id, remote["remote_manager_id"],
    }
    assert len(remote_calls) == 1
    assert remote_calls[0][1] == "waterwall.multi_tunnel.prepare"
    assert local_calls == [{
        "deployment_id": MULTI_DEPLOYMENT_ID,
        "manifest": _multi_manifest(),
        "local_role": "client",
    }]
    receipts = [peer["receipt"] for peer in result["peers"]]
    assert all(isinstance(receipt, dict) for receipt in receipts)
    assert all("prepare_token" not in receipt for receipt in receipts)
    assert {receipt["generation_sha256"] for receipt in receipts} == {"3" * 64, "6" * 64}
    # Different CPU architectures may legitimately have different binaries. Both exact
    # installed-build fingerprints are retained and compared per Manager, not equated.
    assert {receipt["waterwall_binary_sha256"] for receipt in receipts} == {"5" * 64, "8" * 64}

    record_path = local_state / "agent-multi-tunnel-deployments" / MULTI_DEPLOYMENT_ID / "record.bin"
    assert record_path.is_file()
    encrypted = record_path.read_bytes()
    assert LOCAL_MULTI_TOKEN.encode() not in encrypted
    assert REMOTE_MULTI_TOKEN.encode() not in encrypted
    assert not (local_state / "agent-deployments" / MULTI_DEPLOYMENT_ID).exists()
    stored = get_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    assert stored["state"] == "prepared"
    assert all("prepare_token" not in str(peer["receipt"]) for peer in stored["peers"])


def test_multi_tunnel_two_host_cancel_uses_both_exact_generation_capabilities(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    remote_calls = _fake_multi_tunnel_transport(monkeypatch)
    local_cancels = _install_local_multi_tunnel_cancel(monkeypatch)

    prepared = _run_multi_prepare(local_state)
    cancelled = asyncio.run(cancel_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID))

    assert prepared["state"] == "prepared"
    assert cancelled["state"] == "cancelled"
    assert cancelled["cleanup_required"] is False
    assert cancelled["commit_performed"] is False
    assert local_cancels == [(LOCAL_MULTI_CANDIDATE_ID, MULTI_DEPLOYMENT_ID, LOCAL_MULTI_TOKEN)]
    assert [call[1] for call in remote_calls] == [
        "waterwall.multi_tunnel.prepare",
        "waterwall.multi_tunnel.prepare.cancel",
    ]
    assert all("prepare_token" not in str(peer["receipt"]) for peer in cancelled["peers"])
    assert "prepare_token" not in json.dumps(cancelled)


def test_multi_tunnel_two_host_manifest_mismatch_cancels_both_candidates(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    remote_calls = _fake_multi_tunnel_transport(monkeypatch, manifest_digest="9" * 64)
    local_cancels = _install_local_multi_tunnel_cancel(monkeypatch)

    result = _run_multi_prepare(local_state)

    assert result["state"] == "cancelled_after_partial_prepare"
    assert result["pair_error"] == "manifest_digest_mismatch"
    assert result["cleanup_required"] is False
    assert local_cancels == [(LOCAL_MULTI_CANDIDATE_ID, MULTI_DEPLOYMENT_ID, LOCAL_MULTI_TOKEN)]
    assert [call[1] for call in remote_calls] == [
        "waterwall.multi_tunnel.prepare",
        "waterwall.multi_tunnel.prepare.cancel",
    ]


def test_multi_tunnel_two_host_remote_outage_cancels_local_and_marks_remote_unknown(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    remote_calls = _fake_multi_tunnel_transport(
        monkeypatch,
        prepare_error=AgentPeerConnectionError("simulated peer outage"),
    )
    local_cancels = _install_local_multi_tunnel_cancel(monkeypatch)

    result = _run_multi_prepare(local_state)

    assert result["state"] == "partial_outcome_unknown"
    assert result["cleanup_required"] is False
    assert local_cancels == [(LOCAL_MULTI_CANDIDATE_ID, MULTI_DEPLOYMENT_ID, LOCAL_MULTI_TOKEN)]
    remote_peer = next(peer for peer in result["peers"] if peer["peer_type"] == "remote")
    assert remote_peer["state"] == "outcome_unknown"
    assert remote_calls == [(
        PROFILE_ID,
        "waterwall.multi_tunnel.prepare",
        remote_calls[0][2],
    )]


def test_multi_tunnel_two_host_version_mismatch_cancels_both(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="server")
    _multi_local_prepare_stub(monkeypatch)
    remote_calls = _fake_multi_tunnel_transport(monkeypatch, version="1.6.95")
    local_cancels = _install_local_multi_tunnel_cancel(monkeypatch, role="server")

    result = asyncio.run(prepare_multi_tunnel_two_host_deployment(
        local_state,
        deployment_id=MULTI_DEPLOYMENT_ID,
        manifest=_multi_manifest(),
        local_role="server",
        remote_profile_id=PROFILE_ID,
    ))

    assert result["state"] == "cancelled_after_partial_prepare"
    assert result["pair_error"] == "core_version_mismatch"
    assert local_cancels == [(LOCAL_MULTI_CANDIDATE_ID, MULTI_DEPLOYMENT_ID, LOCAL_MULTI_TOKEN)]
    assert [call[1] for call in remote_calls] == [
        "waterwall.multi_tunnel.prepare",
        "waterwall.multi_tunnel.prepare.cancel",
    ]


def test_multi_tunnel_two_host_prepare_reserves_deployment_id_before_second_prepare(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    _fake_multi_tunnel_transport(monkeypatch)

    _run_multi_prepare(local_state)
    with pytest.raises(AgentDeploymentCoordinatorError, match="already has"):
        _run_multi_prepare(local_state)




def test_multi_tunnel_two_host_local_receipt_mismatch_is_unknown_not_failed(tmp_path, monkeypatch):
    from waterwall_manager import main

    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    now = int(datetime.now(UTC).timestamp())
    monkeypatch.setattr(
        main,
        "manager_core_tunnels_prepare",
        lambda _body: {
            "prepared": True,
            "candidate_files_staged": True,
            "active_core_files_changed": False,
            "core_service_changed": False,
            "peer_contacted": False,
            "runtime_validation_required": True,
            "runtime_validation_performed": False,
            "candidate": {
                "candidate_id": "not-a-canonical-uuid",
                "deployment_id": MULTI_DEPLOYMENT_ID,
                "generation_id": LOCAL_MULTI_GENERATION_ID,
                "local_role": "client",
                "manifest_sha256": multi_tunnel_manifest_sha256(_multi_manifest()),
                "generation_sha256": "3" * 64,
                "core_config_sha256": "4" * 64,
                "tunnel_count": 2,
                "waterwall_version": "1.6.96",
                "waterwall_binary_sha256": "5" * 64,
                "prepare_token": LOCAL_MULTI_TOKEN,
                "prepared_at": now,
                "expires_at": now + 300,
            },
        },
    )
    remote_calls = _fake_multi_tunnel_transport(monkeypatch)

    result = _run_multi_prepare(local_state)

    assert result["state"] == "partial_outcome_unknown"
    assert result["pair_error"] == "local_prepare_outcome_unknown"
    assert result["commit_performed"] is False
    assert result["runtime_validation_performed"] is False
    assert "unknown" in result["note"].lower()
    local_peer = next(peer for peer in result["peers"] if peer["peer_type"] == "local")
    remote_peer = next(peer for peer in result["peers"] if peer["peer_type"] == "remote")
    assert local_peer["state"] == "outcome_unknown"
    assert local_peer["error_code"] == "local_prepare_outcome_unknown"
    assert remote_peer["state"] == "not_contacted"
    assert remote_calls == []
    assert "prepare_token" not in json.dumps(result)

    stored = get_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    assert stored["state"] == "partial_outcome_unknown"


def test_multi_tunnel_two_host_definitive_local_api_rejection_is_prepare_failed(tmp_path, monkeypatch):
    from fastapi import HTTPException

    from waterwall_manager import main

    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    local_calls = []

    def reject(body):
        local_calls.append(body)
        raise HTTPException(status_code=409, detail="safe local preflight rejection")

    monkeypatch.setattr(main, "manager_core_tunnels_prepare", reject)
    remote_calls = _fake_multi_tunnel_transport(monkeypatch)

    result = _run_multi_prepare(local_state)

    assert len(local_calls) == 1
    assert result["state"] == "prepare_failed"
    assert result["pair_error"] == "local_prepare_rejected"
    assert result["commit_performed"] is False
    local_peer = next(peer for peer in result["peers"] if peer["peer_type"] == "local")
    assert local_peer["state"] == "failed"
    assert local_peer["error_code"] == "local_prepare_rejected"
    assert remote_calls == []


def _multi_lifecycle_fake_result(peer, action):
    receipt = peer["receipt"]
    result = {
        "candidate_id": receipt["candidate_id"],
        "deployment_id": receipt["deployment_id"],
        "generation_id": receipt["generation_id"],
        "local_role": receipt["local_role"],
        "action": action,
        "manifest_sha256": receipt["manifest_sha256"],
        "generation_sha256": receipt["generation_sha256"],
        "core_config_sha256": receipt["core_config_sha256"],
    }
    if action == "commit":
        result.update(committed=True, state="committed", service_active=False)
    elif action == "verify":
        result.update(verified=True, phase="committed", service_active=False)
    elif action == "activate":
        result.update(activated=True, service_active=True, active_state="active")
    elif action == "health":
        result.update(
            healthy=True,
            checks={
                "manager_core_service": "active",
                "tcp_listeners": [{"status": "accepting"}],
                "tcp_connectors": [{"status": "reachable"}],
            },
        )
    elif action == "rollback":
        result.update(rolled_back=True, service_active=False, service_state="stopped")
    else:
        raise AssertionError(action)
    return result


def _install_multi_lifecycle_fakes(monkeypatch, *, fail_at=None, fail_remote_rollback=False):
    events = []

    async def apply(state_root, record, peer, action, *, timeout_seconds):
        del state_root, record, timeout_seconds
        key = (peer["peer_type"], action, peer["local_role"])
        events.append(key)
        if fail_at == key:
            raise AgentDeploymentCoordinatorError("simulated lifecycle failure")
        if fail_remote_rollback and key == ("remote", "rollback", "server"):
            raise AgentPeerConnectionError("simulated rollback outage")
        return _multi_lifecycle_fake_result(peer, action)

    monkeypatch.setattr(coordinator, "_apply_multi_tunnel_deployment_peer_action", apply)
    return events


def test_multi_tunnel_two_host_deploy_commits_verifies_server_first_and_checks_both_managers(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    _fake_multi_tunnel_transport(monkeypatch)
    _run_multi_prepare(local_state)
    events = _install_multi_lifecycle_fakes(monkeypatch)

    result = asyncio.run(
        deploy_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    )

    assert result["state"] == "active"
    assert result["commit_performed"] is True
    assert result["rollback_complete"] is False
    assert result["runtime_validation_performed"] is True
    assert {peer["state"] for peer in result["peers"]} == {"healthy"}
    assert all("prepare_token" not in json.dumps(peer) for peer in result["peers"])
    assert "prepare_token" not in json.dumps(result)
    assert [event[1] for event in events[:4]] == ["commit", "commit", "verify", "verify"]
    server_activate = events.index(("remote", "activate", "server"))
    client_activate = events.index(("local", "activate", "client"))
    assert server_activate < client_activate
    assert events.index(("remote", "health", "server")) < events.index(("local", "health", "client"))
    stored = get_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    assert stored["state"] == "active"
    assert all("prepare_token" not in json.dumps(peer) for peer in stored["peers"])
    assert all(peer["lifecycle"]["commit"]["action"] == "commit" for peer in stored["peers"])


def test_multi_tunnel_two_host_commit_failure_rolls_back_both_exact_generations(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    _fake_multi_tunnel_transport(monkeypatch)
    _run_multi_prepare(local_state)
    events = _install_multi_lifecycle_fakes(
        monkeypatch, fail_at=("remote", "commit", "server")
    )

    result = asyncio.run(
        deploy_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    )

    assert result["state"] == "rolled_back"
    assert result["failure_phase"] == "commit"
    assert result["rollback_complete"] is True
    assert {peer["state"] for peer in result["peers"]} == {"rolled_back"}
    assert events.count(("local", "rollback", "client")) == 1
    assert events.count(("remote", "rollback", "server")) == 1
    assert "prepare_token" not in json.dumps(result)


def test_multi_tunnel_two_host_lost_remote_commit_response_rolls_back_exact_generations_and_recovers(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    _fake_multi_tunnel_transport(monkeypatch)
    _run_multi_prepare(local_state)

    events = []
    remote_commit_applied = False
    remote_rollback_attempts = 0

    async def lose_remote_commit_response(state_root, record, peer, action, *, timeout_seconds):
        nonlocal remote_commit_applied, remote_rollback_attempts
        del state_root, record, timeout_seconds
        event = (peer["peer_type"], action, peer["local_role"])
        events.append(event)
        if event == ("remote", "commit", "server"):
            # The remote Manager applies Commit, but the acknowledgement is lost.
            remote_commit_applied = True
            raise AgentPeerConnectionError("simulated lost response after remote commit")
        if event == ("remote", "rollback", "server"):
            remote_rollback_attempts += 1
            if remote_rollback_attempts == 1:
                raise AgentPeerConnectionError("simulated remote rollback outage")
        return _multi_lifecycle_fake_result(peer, action)

    async def lose_remote_cancel_response(*_args, **_kwargs):
        raise AgentPeerConnectionError("simulated remote cancellation outage")

    monkeypatch.setattr(
        coordinator, "_apply_multi_tunnel_deployment_peer_action", lose_remote_commit_response
    )
    monkeypatch.setattr(
        coordinator, "_cancel_remote_multi_tunnel_candidate", lose_remote_cancel_response
    )

    failed = asyncio.run(
        deploy_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    )

    assert remote_commit_applied is True
    assert failed["state"] == "rollback_required"
    assert failed["failure_phase"] == "commit"
    assert failed["rollback_complete"] is False
    local_peer = next(peer for peer in failed["peers"] if peer["peer_type"] == "local")
    remote_peer = next(peer for peer in failed["peers"] if peer["peer_type"] == "remote")
    assert local_peer["rollback_state"] == "rolled_back"
    assert remote_peer["rollback_state"] == "rollback_required"
    assert events.count(("local", "rollback", "client")) == 1
    assert events.count(("remote", "rollback", "server")) == 1
    assert "prepare_token" not in json.dumps(failed)

    async def recover_remote_rollback(state_root, record, peer, action, *, timeout_seconds):
        del state_root, record, timeout_seconds
        events.append((peer["peer_type"], action, peer["local_role"]))
        return _multi_lifecycle_fake_result(peer, action)

    monkeypatch.setattr(
        coordinator, "_apply_multi_tunnel_deployment_peer_action", recover_remote_rollback
    )
    recovered = asyncio.run(
        rollback_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    )

    assert recovered["state"] == "rolled_back"
    assert recovered["rollback_complete"] is True
    assert {peer["state"] for peer in recovered["peers"]} == {"rolled_back"}
    assert events.count(("local", "rollback", "client")) == 1
    assert events.count(("remote", "rollback", "server")) == 2
    assert events.count(("remote", "commit", "server")) == 1
    assert "prepare_token" not in json.dumps(recovered)


def test_multi_tunnel_two_host_rollback_required_can_be_retried_without_reverting_completed_peer(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    _fake_multi_tunnel_transport(monkeypatch)
    _run_multi_prepare(local_state)
    events = _install_multi_lifecycle_fakes(
        monkeypatch,
        fail_at=("local", "health", "client"),
        fail_remote_rollback=True,
    )
    async def fail_remote_cancel(*_args, **_kwargs):
        raise AgentPeerConnectionError("simulated remote cancel outage")
    monkeypatch.setattr(coordinator, "_cancel_remote_multi_tunnel_candidate", fail_remote_cancel)

    failed = asyncio.run(
        deploy_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    )

    assert failed["state"] == "rollback_required"
    assert failed["rollback_complete"] is False
    assert [peer["rollback_state"] for peer in failed["peers"]].count("rollback_required") == 1
    assert events.count(("local", "rollback", "client")) == 1
    assert events.count(("remote", "rollback", "server")) == 1

    monkeypatch.setattr(
        coordinator,
        "_apply_multi_tunnel_deployment_peer_action",
        _install_retry_multi_lifecycle_fake(events),
    )
    recovered = asyncio.run(
        rollback_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    )
    assert recovered["state"] == "rolled_back"
    assert recovered["rollback_complete"] is True
    assert [peer["rollback_state"] for peer in recovered["peers"]] == ["rolled_back", "rolled_back"]
    assert events.count(("local", "rollback", "client")) == 1
    assert events.count(("remote", "rollback", "server")) == 2


def _install_retry_multi_lifecycle_fake(events):
    async def apply(state_root, record, peer, action, *, timeout_seconds):
        del state_root, record, timeout_seconds
        events.append((peer["peer_type"], action, peer["local_role"]))
        return _multi_lifecycle_fake_result(peer, action)
    return apply


def test_multi_tunnel_remote_apply_request_carries_exact_generation_and_validates_receipt(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    profile, _remote = _make_remote_profile(local_state, remote_state, local_role="client")
    receipt = {
        "deployment_id": MULTI_DEPLOYMENT_ID,
        "candidate_id": REMOTE_MULTI_CANDIDATE_ID,
        "generation_id": REMOTE_MULTI_GENERATION_ID,
        "local_role": "server",
        "manifest_sha256": multi_tunnel_manifest_sha256(_multi_manifest()),
        "generation_sha256": "6" * 64,
        "core_config_sha256": "7" * 64,
        "prepare_token": REMOTE_MULTI_TOKEN,
        "expires_at": int(datetime.now(UTC).timestamp()) + 300,
    }
    captured = {}

    async def exchange(actual_profile, payload, *, timeout_seconds):
        captured.update(profile_id=actual_profile.profile_id, payload=payload, timeout=timeout_seconds)
        return {
            "deployment_protocol_version": 2,
            "manager_id": profile.remote_manager_id,
            "request_id": payload["request_id"],
            "operation": "waterwall.multi_tunnel.committed",
            "receipt": {
                **{key: receipt[key] for key in (
                    "candidate_id", "deployment_id", "generation_id", "local_role",
                    "manifest_sha256", "generation_sha256", "core_config_sha256",
                )},
                "committed": True,
                "state": "committed",
                "service_active": False,
            },
        }

    monkeypatch.setattr(coordinator, "exchange_deployment_request", exchange)
    result = asyncio.run(
        coordinator._apply_remote_multi_tunnel_deployment_action(
            profile, receipt, MULTI_DEPLOYMENT_ID, "server", "commit", timeout_seconds=8.0
        )
    )

    assert result["action"] == "commit"
    assert captured["profile_id"] == profile.profile_id
    payload = captured["payload"]
    assert payload["operation"] == "waterwall.multi_tunnel.commit"
    assert payload["deployment_id"] == MULTI_DEPLOYMENT_ID
    assert payload["candidate_id"] == REMOTE_MULTI_CANDIDATE_ID
    assert payload["generation_id"] == REMOTE_MULTI_GENERATION_ID
    assert payload["manifest_sha256"] == receipt["manifest_sha256"]
    assert payload["generation_sha256"] == receipt["generation_sha256"]
    assert payload["prepare_token"] == REMOTE_MULTI_TOKEN
    assert payload["expires_at"] - payload["issued_at"] <= 60
    assert result["core_config_sha256"] == "7" * 64


def test_multi_tunnel_remote_apply_rejects_receipt_for_different_generation(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    _profile, _remote = _make_remote_profile(local_state, remote_state, local_role="client")
    receipt = {
        "deployment_id": MULTI_DEPLOYMENT_ID,
        "candidate_id": REMOTE_MULTI_CANDIDATE_ID,
        "generation_id": REMOTE_MULTI_GENERATION_ID,
        "local_role": "server",
        "manifest_sha256": multi_tunnel_manifest_sha256(_multi_manifest()),
        "generation_sha256": "6" * 64,
        "core_config_sha256": "7" * 64,
        "prepare_token": REMOTE_MULTI_TOKEN,
        "expires_at": int(datetime.now(UTC).timestamp()) + 300,
    }

    async def exchange(_profile, payload, *, timeout_seconds):
        del timeout_seconds
        return {
            "deployment_protocol_version": 2,
            "manager_id": _profile.remote_manager_id,
            "request_id": payload["request_id"],
            "operation": "waterwall.multi_tunnel.committed",
            "receipt": {
                "candidate_id": receipt["candidate_id"],
                "deployment_id": receipt["deployment_id"],
                "generation_id": "00000000-0000-4000-8000-000000000001",
                "local_role": receipt["local_role"],
                "manifest_sha256": receipt["manifest_sha256"],
                "generation_sha256": receipt["generation_sha256"],
                "core_config_sha256": receipt["core_config_sha256"],
                "committed": True,
                "service_active": False,
            },
        }

    monkeypatch.setattr(coordinator, "exchange_deployment_request", exchange)
    with pytest.raises(AgentDeploymentCoordinatorError, match="exact prepared generation"):
        asyncio.run(
            coordinator._apply_remote_multi_tunnel_deployment_action(
                _profile, receipt, MULTI_DEPLOYMENT_ID, "server", "commit", timeout_seconds=8.0
            )
        )


def test_v2_encrypted_record_namespace_preserves_v1_aad_and_roundtrips_both_versions(tmp_path):
    state = _state_directory(tmp_path, "manager-state")
    deployment_id = MULTI_DEPLOYMENT_ID
    v1_record = {
        "schema_version": 1,
        "deployment_id": deployment_id,
        "state": "prepared",
    }
    v2_record = {
        "schema_version": 1,
        "protocol_version": 2,
        "deployment_id": deployment_id,
        "state": "prepared",
    }

    assert coordinator._record_aad(deployment_id, protocol_version=1) == (
        b"waterwall-manager-agent-deployment-v1\x00" + deployment_id.encode("ascii")
    )
    assert coordinator._record_aad(deployment_id, protocol_version=2) == (
        b"waterwall-manager-agent-multi-tunnel-deployment-v2\x00" + deployment_id.encode("ascii")
    )
    assert coordinator._record_aad(deployment_id, protocol_version=1) != coordinator._record_aad(
        deployment_id, protocol_version=2
    )

    encoded_v1 = coordinator._encode_record(state, deployment_id, v1_record, protocol_version=1)
    encoded_v2 = coordinator._encode_record(state, deployment_id, v2_record, protocol_version=2)
    assert encoded_v1.startswith(coordinator._RECORD_PREFIX)
    assert encoded_v2.startswith(coordinator._MULTI_TUNNEL_RECORD_PREFIX)
    assert coordinator._decode_record(state, deployment_id, encoded_v1, protocol_version=1) == v1_record
    assert coordinator._decode_record(state, deployment_id, encoded_v2, protocol_version=2) == v2_record
    with pytest.raises(AgentDeploymentCoordinatorError):
        coordinator._decode_record(state, deployment_id, encoded_v1, protocol_version=2)
    with pytest.raises(AgentDeploymentCoordinatorError):
        coordinator._decode_record(state, deployment_id, encoded_v2, protocol_version=1)


def test_unknown_status_requests_use_a_bounded_deployment_lock_table(tmp_path):
    local_state = _state_directory(tmp_path, "local-manager-state")

    for index in range(512):
        deployment_id = str(uuid.UUID(int=index + 1))
        with pytest.raises(
            AgentDeploymentCoordinatorError,
            match="Deployment coordinator record was not found",
        ):
            get_two_host_deployment(local_state, deployment_id)

    lock_files = tuple(local_state.glob(".deployment-lock-*.lock"))
    assert lock_files
    assert len(lock_files) <= coordinator._DEPLOYMENT_LOCK_SLOTS
    assert len({path.name for path in lock_files}) == len(lock_files)




def test_multi_tunnel_two_host_verify_failure_rolls_back_both_exact_generations(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    _fake_multi_tunnel_transport(monkeypatch)
    _run_multi_prepare(local_state)
    events = _install_multi_lifecycle_fakes(
        monkeypatch, fail_at=("remote", "verify", "server")
    )

    result = asyncio.run(
        deploy_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    )

    assert result["state"] == "rolled_back"
    assert result["failure_phase"] == "verify"
    assert result["commit_performed"] is True
    assert result["rollback_complete"] is True
    assert {peer["state"] for peer in result["peers"]} == {"rolled_back"}
    assert events == [
        ("local", "commit", "client"),
        ("remote", "commit", "server"),
        ("local", "verify", "client"),
        ("remote", "verify", "server"),
        ("local", "rollback", "client"),
        ("remote", "rollback", "server"),
    ]
    assert all(
        peer["lifecycle"]["rollback"]["rolled_back"] is True
        for peer in result["peers"]
    )
    assert "prepare_token" not in json.dumps(result)



def test_multi_tunnel_two_host_health_failure_rolls_back_both_exact_generations(
    tmp_path, monkeypatch
):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    _fake_multi_tunnel_transport(monkeypatch)
    _run_multi_prepare(local_state)
    events = _install_multi_lifecycle_fakes(
        monkeypatch, fail_at=("remote", "health", "server")
    )

    result = asyncio.run(
        deploy_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    )

    assert result["state"] == "rolled_back"
    assert result["failure_phase"] == "health"
    assert result["commit_performed"] is True
    assert result["rollback_complete"] is True
    assert {peer["state"] for peer in result["peers"]} == {"rolled_back"}
    assert events == [
        ("local", "commit", "client"),
        ("remote", "commit", "server"),
        ("local", "verify", "client"),
        ("remote", "verify", "server"),
        ("remote", "activate", "server"),
        ("local", "activate", "client"),
        ("remote", "health", "server"),
        ("local", "rollback", "client"),
        ("remote", "rollback", "server"),
    ]
    assert all(
        peer["lifecycle"]["rollback"]["rolled_back"] is True
        for peer in result["peers"]
    )
    assert "prepare_token" not in json.dumps(result)


def test_multi_tunnel_unknown_remote_rollback_receipt_stays_retryable(tmp_path, monkeypatch):
    local_state = _state_directory(tmp_path, "local-manager-state")
    remote_state = _state_directory(tmp_path, "remote-manager-state")
    get_or_create_manager_id(local_state / "agents.sqlite3")
    _make_remote_profile(local_state, remote_state, local_role="client")
    _multi_local_prepare_stub(monkeypatch)
    _fake_multi_tunnel_transport(monkeypatch)
    _run_multi_prepare(local_state)
    prepared = get_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    remote_receipt = next(
        peer["receipt"] for peer in prepared["peers"] if peer["peer_type"] == "remote"
    )

    events = []
    invalid_remote_rollback = True

    def apply_local(receipt, deployment_id, role, action):
        del deployment_id, role
        events.append(("local", action))
        if action == "health":
            raise AgentDeploymentCoordinatorError("simulated local health failure")
        return _multi_lifecycle_fake_result({"receipt": receipt}, action)

    async def exchange_remote(profile, payload, *, timeout_seconds):
        del timeout_seconds
        action = next(
            name
            for name, (request_operation, _response_operation)
            in coordinator._MULTI_TUNNEL_APPLY_OPERATIONS.items()
            if request_operation == payload["operation"]
        )
        events.append(("remote", action))
        response_receipt = {
            key: remote_receipt[key]
            for key in (
                "candidate_id",
                "deployment_id",
                "generation_id",
                "local_role",
                "manifest_sha256",
                "generation_sha256",
                "core_config_sha256",
            )
        }
        if action == "commit":
            response_receipt.update(committed=True, service_active=False)
        elif action == "verify":
            response_receipt.update(verified=True, phase="committed", service_active=False)
        elif action == "activate":
            response_receipt.update(activated=True, service_active=True)
        elif action == "health":
            response_receipt.update(
                healthy=True,
                checks={
                    "manager_core_service": "active",
                    "tcp_listeners": [{"status": "accepting"}],
                    "tcp_connectors": [{"status": "reachable"}],
                },
            )
        elif action == "rollback":
            response_receipt.update(
                rolled_back=True, service_active=False, service_state="stopped"
            )
            if invalid_remote_rollback:
                response_receipt["generation_id"] = "00000000-0000-4000-8000-000000000001"

        return {
            "deployment_protocol_version": 2,
            "manager_id": profile.remote_manager_id,
            "request_id": payload["request_id"],
            "operation": coordinator._MULTI_TUNNEL_APPLY_OPERATIONS[action][1],
            "receipt": response_receipt,
        }

    async def fail_remote_cancel(*_args, **_kwargs):
        raise AgentPeerConnectionError("simulated ambiguous committed candidate")

    monkeypatch.setattr(
        coordinator, "_apply_local_multi_tunnel_deployment_action", apply_local
    )
    monkeypatch.setattr(coordinator, "exchange_deployment_request", exchange_remote)
    monkeypatch.setattr(
        coordinator, "_cancel_remote_multi_tunnel_candidate", fail_remote_cancel
    )

    failed = asyncio.run(
        deploy_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    )

    assert failed["state"] == "rollback_required"
    assert failed["failure_phase"] == "health"
    assert failed["rollback_complete"] is False
    local_peer = next(peer for peer in failed["peers"] if peer["peer_type"] == "local")
    remote_peer = next(peer for peer in failed["peers"] if peer["peer_type"] == "remote")
    assert local_peer["rollback_state"] == "rolled_back"
    assert remote_peer["rollback_state"] == "rollback_required"
    assert ("remote", "rollback") in events
    assert "prepare_token" not in json.dumps(failed)

    invalid_remote_rollback = False
    recovered = asyncio.run(
        rollback_multi_tunnel_two_host_deployment(local_state, MULTI_DEPLOYMENT_ID)
    )

    assert recovered["state"] == "rolled_back"
    assert recovered["rollback_complete"] is True
    assert [
        peer["rollback_state"] for peer in recovered["peers"]
    ] == ["rolled_back", "rolled_back"]
    assert events.count(("local", "rollback")) == 1
    assert events.count(("remote", "rollback")) == 2
    assert "prepare_token" not in json.dumps(recovered)
