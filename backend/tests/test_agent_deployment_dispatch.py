from __future__ import annotations

import json

import pytest

from waterwall_manager.agents.deployment_protocol import parse_prepare_deployment_request
from waterwall_manager.agents.dispatch import (
    AgentDispatchError,
    dispatch_authenticated_agent_deployment_request,
    dispatch_authenticated_agent_multi_tunnel_deployment_request,
)
from waterwall_manager.agents.registry import AgentPeer
from waterwall_manager.agents.transport import AuthenticatedAgentDeploymentRequest

NOW = 1_800_000_000
REQUEST_ID = "a41cc101-1c9a-4f66-9a42-3de33af5a0bc"
DEPLOYMENT_ID = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
AGENT_ID = "c73e8b02-7a17-4dc8-8ea9-04b4ab676a12"


def _peer(status: str = "approved") -> AgentPeer:
    return AgentPeer(
        agent_id=AGENT_ID,
        manager_id="d73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        fingerprint="sha256:" + "a" * 64,
        display_name="paired-peer",
        status=status,
        created_at=NOW,
        approved_at=NOW if status == "approved" else None,
        revoked_at=None,
    )


def _authenticated(*, skip_runtime_validation: bool = False):
    payload = {
        "deployment_protocol_version": 1,
        "request_id": REQUEST_ID,
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.config.prepare",
        "local_role": "server",
        "topology": {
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
        },
    }
    if skip_runtime_validation:
        payload["skip_runtime_validation"] = True
    request = parse_prepare_deployment_request(json.dumps(payload).encode(), now_epoch=NOW)
    return AuthenticatedAgentDeploymentRequest(peer=_peer(), request=request)


def test_approved_peer_without_explicit_deployment_grant_is_denied(monkeypatch, tmp_path):
    from waterwall_manager import main
    from waterwall_manager.agents import registry

    monkeypatch.setattr(registry, "has_agent_deployment_permission", lambda *_: False)
    monkeypatch.setattr(
        main,
        "manager_core_prepare_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("prepare must not run")),
    )
    with pytest.raises(AgentDispatchError, match="not explicitly authorized"):
        dispatch_authenticated_agent_deployment_request(
            _authenticated(), database_path=str(tmp_path / "agents.sqlite3")
        )


@pytest.mark.parametrize("skip_runtime_validation", [False, True])
def test_dispatch_uses_local_prepare_boundary_and_returns_validated_minimal_receipt(
    monkeypatch, tmp_path, skip_runtime_validation
):
    from waterwall_manager import main
    from waterwall_manager.agents import registry

    monkeypatch.setattr(registry, "has_agent_deployment_permission", lambda *_: True)
    captured = []
    staged = {
        "prepared": True,
        "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "deployment_id": DEPLOYMENT_ID,
        "local_role": "server",
        "topology_sha256": "1" * 64,
        "config_sha256": "2" * 64,
        "nodes_sha256": "3" * 64,
        "waterwall_version": "1.6.96",
        "prepare_token": "A" * 43,
        "prepared_at": NOW,
        "expires_at": NOW + 300,
    }
    monkeypatch.setattr(main, "manager_core_prepare_config", lambda body: captured.append(body) or staged)
    response = dispatch_authenticated_agent_deployment_request(
        _authenticated(skip_runtime_validation=skip_runtime_validation),
        database_path=str(tmp_path / "agents.sqlite3"),
    )

    assert captured[0]["role"] == "server"
    assert captured[0]["skip_runtime_validation"] is skip_runtime_validation
    assert captured[0]["deployment_id"] == DEPLOYMENT_ID
    assert response["operation"] == "waterwall.config.prepared"
    assert response["receipt"]["candidate_id"] == staged["candidate_id"]
    assert response["receipt"]["prepare_token"] == staged["prepare_token"]
    assert "config" not in response
    assert "nodes" not in response


def test_pending_peer_is_denied_before_permission_check(monkeypatch, tmp_path):
    from waterwall_manager.agents import registry

    monkeypatch.setattr(
        registry,
        "has_agent_deployment_permission",
        lambda *_: (_ for _ in ()).throw(AssertionError("permission lookup must not run")),
    )
    authenticated = _authenticated()
    pending = AuthenticatedAgentDeploymentRequest(peer=_peer("pending_approval"), request=authenticated.request)
    with pytest.raises(AgentDispatchError, match="not approved"):
        dispatch_authenticated_agent_deployment_request(
            pending, database_path=str(tmp_path / "agents.sqlite3")
        )


def test_dispatch_rejects_non_authenticated_deployment_request(tmp_path):
    with pytest.raises(AgentDispatchError, match="authenticated Agent deployment request"):
        dispatch_authenticated_agent_deployment_request(
            _authenticated().request, database_path=str(tmp_path / "agents.sqlite3")
        )



def test_cancel_dispatch_uses_only_candidate_id_and_one_time_token(monkeypatch, tmp_path):
    from waterwall_manager.agents import registry
    from waterwall_manager.agents.deployment_protocol import parse_prepare_deployment_request
    from waterwall_manager.agents.transport import AuthenticatedAgentDeploymentRequest

    candidate_id = "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    token = "A" * 43
    payload = {
        "deployment_protocol_version": 1,
        "request_id": "b41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.config.prepare.cancel",
        "candidate_id": candidate_id,
        "prepare_token": token,
    }
    request = parse_prepare_deployment_request(json.dumps(payload).encode(), now_epoch=NOW)
    authenticated = AuthenticatedAgentDeploymentRequest(peer=_peer(), request=request)
    from waterwall_manager import core_lifecycle

    monkeypatch.setattr(registry, "has_agent_deployment_permission", lambda *_: True)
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
                    "candidate_id": candidate_id,
                    "deployment_id": DEPLOYMENT_ID,
                    "local_role": "server",
                    "prepared_at": NOW,
                    "expires_at": NOW + 300,
                },
            },
        },
    )
    calls = []
    monkeypatch.setattr(
        "waterwall_manager.core_lifecycle.discard_prepared_core_config",
        lambda candidate, deployment, capability: calls.append((candidate, deployment, capability))
        or {"candidate_id": candidate, "deployment_id": deployment, "discarded": True},
    )

    response = dispatch_authenticated_agent_deployment_request(
        authenticated, database_path=str(tmp_path / "agents.sqlite3")
    )

    assert calls == [(candidate_id, DEPLOYMENT_ID, token)]
    assert response["operation"] == "waterwall.config.prepare.cancelled"
    assert response["candidate_id"] == candidate_id
    assert "prepare_token" not in response



def test_peer_permission_is_bound_to_the_requested_local_role(monkeypatch, tmp_path):
    from waterwall_manager import main
    from waterwall_manager.agents import registry

    calls = []
    monkeypatch.setattr(
        registry,
        "has_agent_deployment_permission",
        lambda _database, _agent, role: calls.append(role) or role == "server",
    )
    monkeypatch.setattr(
        main,
        "manager_core_prepare_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("wrong role must not stage")),
    )
    # The helper request asks for server by default; change only the requested role.
    authenticated = _authenticated()
    payload = authenticated.request.model_dump(mode="json")
    payload["local_role"] = "client"
    request = parse_prepare_deployment_request(json.dumps(payload).encode(), now_epoch=NOW)
    denied = AuthenticatedAgentDeploymentRequest(peer=_peer(), request=request)

    with pytest.raises(AgentDispatchError, match="not explicitly authorized"):
        dispatch_authenticated_agent_deployment_request(
            denied, database_path=str(tmp_path / "agents.sqlite3")
        )
    assert calls == ["client"]



@pytest.mark.parametrize(
    ("operation", "function_name", "response_operation", "result"),
    [
        ("waterwall.config.commit", "commit_prepared_core_config", "waterwall.config.committed", {
            "committed": True, "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "deployment_id": DEPLOYMENT_ID, "local_role": "server", "config_id": "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "config_sha256": "1" * 64, "nodes_sha256": "2" * 64,
        }),
        ("waterwall.config.verify", "verify_core_config_deployment", "waterwall.config.verified", {
            "verified": True, "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "deployment_id": DEPLOYMENT_ID, "local_role": "server", "phase": "committed", "service_active": False,
        }),
        ("waterwall.config.activate", "activate_core_config_deployment", "waterwall.config.activated", {
            "activated": True, "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "deployment_id": DEPLOYMENT_ID, "local_role": "server", "service_active": True, "active_state": "active",
        }),
        ("waterwall.config.health", "probe_core_config_deployment_health", "waterwall.config.healthy", {
            "healthy": True, "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "deployment_id": DEPLOYMENT_ID, "local_role": "server",
            "checks": {"manager_core_service": "active",
                       "manager_owned_listener": {"status": "accepting", "port": 9443},
                       "tcp_target": {"status": "reachable", "port": 443}},
        }),
        ("waterwall.config.rollback", "rollback_core_config_deployment", "waterwall.config.rolled_back", {
            "rolled_back": True, "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "deployment_id": DEPLOYMENT_ID, "local_role": "server", "service_active": False,
        }),
    ],
)
def test_owner_bound_apply_operations_dispatch_only_to_core_lifecycle(
    monkeypatch, tmp_path, operation, function_name, response_operation, result
):
    from waterwall_manager.agents import registry
    from waterwall_manager.agents.deployment_protocol import parse_prepare_deployment_request
    from waterwall_manager.agents.transport import AuthenticatedAgentDeploymentRequest

    candidate_id = "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    token = "A" * 43
    payload = {
        "deployment_protocol_version": 1,
        "request_id": "b41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": operation,
        "candidate_id": candidate_id,
        "local_role": "server",
        "prepare_token": token,
    }
    request = parse_prepare_deployment_request(json.dumps(payload).encode(), now_epoch=NOW)
    authenticated = AuthenticatedAgentDeploymentRequest(peer=_peer(), request=request)
    monkeypatch.setattr(registry, "has_agent_deployment_permission", lambda _db, _agent, role: role == "server")
    from waterwall_manager import core_lifecycle
    calls = []
    monkeypatch.setattr(
        core_lifecycle,
        function_name,
        lambda candidate, deployment, role, capability: calls.append(
            (candidate, deployment, role, capability)
        ) or result,
    )

    response = dispatch_authenticated_agent_deployment_request(
        authenticated, database_path=str(tmp_path / "agents.sqlite3")
    )
    assert calls == [(candidate_id, DEPLOYMENT_ID, "server", token)]
    assert response["operation"] == response_operation
    assert response["candidate_id"] == candidate_id
    assert response["local_role"] == "server"
    assert response["result"] == result
    assert token not in json.dumps(response)


def test_apply_dispatch_requires_role_specific_grant(monkeypatch, tmp_path):
    from waterwall_manager.agents import registry
    from waterwall_manager.agents.deployment_protocol import parse_prepare_deployment_request
    from waterwall_manager.agents.transport import AuthenticatedAgentDeploymentRequest

    payload = {
        "deployment_protocol_version": 1,
        "request_id": "b41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.config.activate",
        "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "local_role": "server",
        "prepare_token": "A" * 43,
    }
    request = parse_prepare_deployment_request(json.dumps(payload).encode(), now_epoch=NOW)
    authenticated = AuthenticatedAgentDeploymentRequest(peer=_peer(), request=request)
    calls = []
    monkeypatch.setattr(
        registry, "has_agent_deployment_permission",
        lambda _db, _agent, role: calls.append(role) or role == "client",
    )
    with pytest.raises(AgentDispatchError, match="not explicitly authorized"):
        dispatch_authenticated_agent_deployment_request(
            authenticated, database_path=str(tmp_path / "agents.sqlite3")
        )
    assert calls == ["server"]



def test_dispatch_rechecks_live_role_grant_after_transport_authentication(
    monkeypatch, tmp_path
):
    from waterwall_manager import main
    from waterwall_manager.agents import registry

    database = tmp_path / "agents.sqlite3"
    invitation = registry.issue_pairing_invitation(database, now_epoch=NOW)
    keys = registry.generate_agent_keypair()
    signature = registry.sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    pending = registry.complete_pairing(
        database,
        token=invitation.token,
        display_name="dispatch-revocation-peer",
        public_key=keys.public_key,
        proof_signature=signature,
        now_epoch=NOW + 1,
    )
    approved = registry.approve_agent(database, pending.agent_id, now_epoch=NOW + 2)
    assert registry.set_agent_deployment_permission(
        database,
        approved.agent_id,
        enabled=True,
        local_role="server",
        now_epoch=NOW + 3,
    )

    # Model a request that completed mTLS authentication while the grant
    # was active, then lost that grant before the dispatch boundary.
    authenticated = AuthenticatedAgentDeploymentRequest(
        peer=approved,
        request=_authenticated().request,
    )
    assert registry.set_agent_deployment_permission(
        database,
        approved.agent_id,
        enabled=False,
        local_role="server",
        now_epoch=NOW + 4,
    ) is False

    prepare_calls = []
    monkeypatch.setattr(
        main,
        "manager_core_prepare_config",
        lambda payload: prepare_calls.append(payload) or {"prepared": True},
    )

    with pytest.raises(AgentDispatchError, match="not explicitly authorized"):
        dispatch_authenticated_agent_deployment_request(
            authenticated, database_path=str(database)
        )

    assert prepare_calls == []



@pytest.mark.parametrize(
    ("operation", "function_name"),
    [
        ("waterwall.config.commit", "commit_prepared_core_config"),
        ("waterwall.config.verify", "verify_core_config_deployment"),
        ("waterwall.config.activate", "activate_core_config_deployment"),
        ("waterwall.config.health", "probe_core_config_deployment_health"),
        ("waterwall.config.rollback", "rollback_core_config_deployment"),
    ],
)
def test_apply_dispatch_rechecks_revoked_live_role_grant_before_core_operation(
    monkeypatch, tmp_path, operation, function_name
):
    from waterwall_manager import core_lifecycle
    from waterwall_manager.agents import registry

    database = tmp_path / "agents.sqlite3"
    invitation = registry.issue_pairing_invitation(database, now_epoch=NOW)
    keys = registry.generate_agent_keypair()
    signature = registry.sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    pending = registry.complete_pairing(
        database,
        token=invitation.token,
        display_name="revoked-apply-peer",
        public_key=keys.public_key,
        proof_signature=signature,
        now_epoch=NOW + 1,
    )
    approved = registry.approve_agent(database, pending.agent_id, now_epoch=NOW + 2)
    assert registry.set_agent_deployment_permission(
        database,
        approved.agent_id,
        enabled=True,
        local_role="server",
        now_epoch=NOW + 3,
    )

    payload = {
        "deployment_protocol_version": 1,
        "request_id": "d41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": operation,
        "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "local_role": "server",
        "prepare_token": "A" * 43,
    }
    request = parse_prepare_deployment_request(
        json.dumps(payload).encode(),
        now_epoch=NOW,
    )
    authenticated = AuthenticatedAgentDeploymentRequest(peer=approved, request=request)

    # Revoke the grant after authentication but before the lifecycle dispatch.
    assert registry.set_agent_deployment_permission(
        database,
        approved.agent_id,
        enabled=False,
        local_role="server",
        now_epoch=NOW + 4,
    ) is False

    core_calls = []
    monkeypatch.setattr(
        core_lifecycle,
        function_name,
        lambda *args: core_calls.append((function_name, args)),
    )

    with pytest.raises(AgentDispatchError, match="not explicitly authorized"):
        dispatch_authenticated_agent_deployment_request(
            authenticated,
            database_path=str(database),
        )

    assert core_calls == []


def _multi_authenticated(
    *,
    operation: str = "waterwall.multi_tunnel.prepare",
    local_role: str = "server",
):
    from waterwall_manager.agents.deployment_protocol import parse_multi_tunnel_deployment_request
    from waterwall_manager.agents.transport import AuthenticatedAgentMultiTunnelDeploymentRequest

    payload = {
        "deployment_protocol_version": 2,
        "request_id": "c41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": operation,
        "local_role": local_role,
    }
    if operation == "waterwall.multi_tunnel.prepare":
        payload["manifest"] = {
            "manifest_version": 1,
            "tunnels": [
                {"name": "Telegram", "design_sha256": "a" * 64},
                {"name": "Web", "design_sha256": "b" * 64},
            ],
        }
    else:
        payload.update({
            "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "generation_id": "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30",
            "manifest_sha256": "a" * 64,
            "generation_sha256": "b" * 64,
            "prepare_token": "A" * 43,
        })
    request = parse_multi_tunnel_deployment_request(
        json.dumps(payload).encode(),
        now_epoch=NOW,
    )
    return AuthenticatedAgentMultiTunnelDeploymentRequest(peer=_peer(), request=request)



def test_multi_tunnel_dispatch_rechecks_live_role_grant_after_transport_authentication(
    monkeypatch, tmp_path
):
    from waterwall_manager import main
    from waterwall_manager.agents import registry
    from waterwall_manager.agents.transport import AuthenticatedAgentMultiTunnelDeploymentRequest

    database = tmp_path / "agents.sqlite3"
    invitation = registry.issue_pairing_invitation(database, now_epoch=NOW)
    keys = registry.generate_agent_keypair()
    signature = registry.sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    pending = registry.complete_pairing(
        database,
        token=invitation.token,
        display_name="multi-dispatch-revocation-peer",
        public_key=keys.public_key,
        proof_signature=signature,
        now_epoch=NOW + 1,
    )
    approved = registry.approve_agent(database, pending.agent_id, now_epoch=NOW + 2)
    assert registry.set_agent_deployment_permission(
        database,
        approved.agent_id,
        enabled=True,
        local_role="server",
        now_epoch=NOW + 3,
    )

    # The authenticated request represents an mTLS session accepted while
    # the exact role grant was active. Revoke that grant before dispatch.
    parsed = _multi_authenticated(local_role="server")
    authenticated = AuthenticatedAgentMultiTunnelDeploymentRequest(
        peer=approved,
        request=parsed.request,
    )
    assert registry.set_agent_deployment_permission(
        database,
        approved.agent_id,
        enabled=False,
        local_role="server",
        now_epoch=NOW + 4,
    ) is False

    prepare_calls = []
    monkeypatch.setattr(
        main,
        "manager_core_tunnels_prepare",
        lambda payload: prepare_calls.append(payload) or {"prepared": True},
    )

    with pytest.raises(AgentDispatchError, match="not explicitly authorized"):
        dispatch_authenticated_agent_multi_tunnel_deployment_request(
            authenticated, database_path=str(database)
        )

    assert prepare_calls == []



def _multi_candidate_receipt():
    return {
        "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "deployment_id": DEPLOYMENT_ID,
        "generation_id": "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30",
        "local_role": "server",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "b" * 64,
        "core_config_sha256": "c" * 64,
        "tunnel_count": 2,
        "waterwall_version": "1.6.96",
        "waterwall_binary_sha256": "d" * 64,
        "prepare_token": "A" * 43,
        "prepared_at": NOW,
        "expires_at": NOW + 300,
    }


def test_multi_tunnel_v2_prepare_dispatches_only_to_local_prepare_api_and_returns_validated_receipt(
    monkeypatch, tmp_path
):
    from waterwall_manager import main
    from waterwall_manager.agents import registry

    monkeypatch.setattr(registry, "has_agent_deployment_permission", lambda *_: True)
    captured = []
    candidate = _multi_candidate_receipt()
    monkeypatch.setattr(
        main,
        "manager_core_tunnels_prepare",
        lambda body: captured.append(body) or {
            "prepared": True,
            "candidate": candidate,
            "resolution": {"resolved": True, "tunnel_count": 2},
            "runtime_validation_required": True,
            "runtime_validation_performed": False,
        },
    )

    response = dispatch_authenticated_agent_multi_tunnel_deployment_request(
        _multi_authenticated(),
        database_path=str(tmp_path / "agents.sqlite3"),
    )

    assert captured == [{
        "deployment_id": DEPLOYMENT_ID,
        "manifest": {
            "manifest_version": 1,
            "tunnels": [
                {"name": "Telegram", "design_sha256": "a" * 64},
                {"name": "Web", "design_sha256": "b" * 64},
            ],
        },
        "local_role": "server",
    }]
    assert response["deployment_protocol_version"] == 2
    assert response["operation"] == "waterwall.multi_tunnel.prepared"
    assert response["manager_id"]
    assert response["receipt"]["candidate_id"] == candidate["candidate_id"]
    assert response["receipt"]["generation_sha256"] == "b" * 64
    assert response["receipt"]["waterwall_binary_sha256"] == "d" * 64
    assert response["receipt"]["prepare_token"] == "A" * 43
    assert response["runtime_validation_required"] is True
    assert response["runtime_validation_performed"] is False
    assert "config" not in response
    assert "nodes" not in json.dumps(response)


def test_multi_tunnel_v2_prepare_requires_exact_role_grant(monkeypatch, tmp_path):
    from waterwall_manager import main
    from waterwall_manager.agents import registry

    checked_roles = []
    monkeypatch.setattr(
        registry,
        "has_agent_deployment_permission",
        lambda _db, _agent, role: checked_roles.append(role) or False,
    )
    monkeypatch.setattr(
        main,
        "manager_core_tunnels_prepare",
        lambda *_: (_ for _ in ()).throw(AssertionError("unauthorized peer must not stage")),
    )

    with pytest.raises(AgentDispatchError, match="not explicitly authorized"):
        dispatch_authenticated_agent_multi_tunnel_deployment_request(
            _multi_authenticated(local_role="client"),
            database_path=str(tmp_path / "agents.sqlite3"),
        )
    assert checked_roles == ["client"]


def test_multi_tunnel_v2_cancel_checks_exact_generation_before_discard(monkeypatch, tmp_path):
    from waterwall_manager import core_lifecycle
    from waterwall_manager.agents import registry

    monkeypatch.setattr(registry, "has_agent_deployment_permission", lambda *_: True)
    request = _multi_authenticated(operation="waterwall.multi_tunnel.prepare.cancel")
    candidate_status = {
        "available": True,
        "expired": False,
        "cleanup_pending": False,
        "candidate_id": request.request.candidate_id,
        "deployment_id": request.request.deployment_id,
        "generation_id": request.request.generation_id,
        "local_role": request.request.local_role,
        "tunnel_count": 2,
        "manifest_sha256": request.request.manifest_sha256,
        "generation_sha256": request.request.generation_sha256,
    }
    monkeypatch.setattr(core_lifecycle, "get_core_status", lambda: {
        "installed": True,
        "ownership": "manager_owned",
        "service": {"staged_multi_tunnel_candidate": candidate_status},
    })
    calls = []
    monkeypatch.setattr(
        core_lifecycle,
        "discard_prepared_core_multi_tunnel_candidate",
        lambda candidate, deployment, token: calls.append((candidate, deployment, token)) or {
            "candidate_id": candidate,
            "deployment_id": deployment,
            "generation_id": request.request.generation_id,
            "local_role": request.request.local_role,
            "generation_sha256": request.request.generation_sha256,
            "manifest_sha256": request.request.manifest_sha256,
            "discarded": True,
            "already_discarded": False,
        },
    )

    response = dispatch_authenticated_agent_multi_tunnel_deployment_request(
        request,
        database_path=str(tmp_path / "agents.sqlite3"),
    )

    assert calls == [(
        request.request.candidate_id,
        request.request.deployment_id,
        request.request.prepare_token,
    )]
    assert response["operation"] == "waterwall.multi_tunnel.prepare.cancelled"
    assert response["candidate_id"] == request.request.candidate_id
    assert response["generation_id"] == request.request.generation_id
    assert response["manifest_sha256"] == request.request.manifest_sha256
    assert response["generation_sha256"] == request.request.generation_sha256
    assert response["cancelled"] is True
    assert "prepare_token" not in response


def test_multi_tunnel_v2_cancel_rejects_mismatched_generation_without_discard(monkeypatch, tmp_path):
    from waterwall_manager import core_lifecycle
    from waterwall_manager.agents import registry

    monkeypatch.setattr(registry, "has_agent_deployment_permission", lambda *_: True)
    request = _multi_authenticated(operation="waterwall.multi_tunnel.prepare.cancel")
    candidate_status = {
        "candidate_id": request.request.candidate_id,
        "deployment_id": request.request.deployment_id,
        "generation_id": request.request.generation_id,
        "local_role": request.request.local_role,
        "manifest_sha256": request.request.manifest_sha256,
        "generation_sha256": "f" * 64,
    }
    monkeypatch.setattr(core_lifecycle, "get_core_status", lambda: {
        "installed": True,
        "ownership": "manager_owned",
        "service": {"staged_multi_tunnel_candidate": candidate_status},
    })
    monkeypatch.setattr(
        core_lifecycle,
        "discard_prepared_core_multi_tunnel_candidate",
        lambda *_: (_ for _ in ()).throw(AssertionError("mismatched generation must not be discarded")),
    )

    with pytest.raises(AgentDispatchError, match="does not match the exact staged"):
        dispatch_authenticated_agent_multi_tunnel_deployment_request(
            request,
            database_path=str(tmp_path / "agents.sqlite3"),
        )



def test_multi_tunnel_v2_cancel_retries_exact_tombstone_after_response_loss(monkeypatch, tmp_path):
    from waterwall_manager import core_lifecycle
    from waterwall_manager.agents import registry

    monkeypatch.setattr(registry, "has_agent_deployment_permission", lambda *_: True)
    request = _multi_authenticated(operation="waterwall.multi_tunnel.prepare.cancel")
    monkeypatch.setattr(core_lifecycle, "get_core_status", lambda: {
        "installed": True,
        "ownership": "manager_owned",
        "service": {
            "staged_multi_tunnel_candidate": {
                "available": False,
                "expired": False,
                "cleanup_pending": False,
                "candidate_id": None,
                "deployment_id": None,
                "generation_id": None,
                "local_role": None,
                "manifest_sha256": None,
                "generation_sha256": None,
            },
        },
    })
    calls = []
    monkeypatch.setattr(
        core_lifecycle,
        "discard_prepared_core_multi_tunnel_candidate",
        lambda candidate, deployment, token: calls.append((candidate, deployment, token)) or {
            "candidate_id": candidate,
            "deployment_id": deployment,
            "generation_id": request.request.generation_id,
            "local_role": request.request.local_role,
            "generation_sha256": request.request.generation_sha256,
            "manifest_sha256": request.request.manifest_sha256,
            "discarded": True,
            "already_discarded": True,
        },
    )

    response = dispatch_authenticated_agent_multi_tunnel_deployment_request(
        request,
        database_path=str(tmp_path / "agents.sqlite3"),
    )

    assert response["cancelled"] is True
    assert response["already_cancelled"] is True
    assert response["generation_id"] == request.request.generation_id
    assert calls == [(
        request.request.candidate_id,
        request.request.deployment_id,
        request.request.prepare_token,
    )]



@pytest.mark.parametrize(
    ("operation", "function_name", "response_operation", "result_fields"),
    [
        ("waterwall.multi_tunnel.commit", "commit_prepared_core_multi_tunnel_candidate", "waterwall.multi_tunnel.committed", {"committed": True, "state": "committed", "service_active": False}),
        ("waterwall.multi_tunnel.verify", "verify_core_multi_tunnel_deployment", "waterwall.multi_tunnel.verified", {"verified": True, "phase": "committed", "service_active": False}),
        ("waterwall.multi_tunnel.activate", "activate_core_multi_tunnel_deployment", "waterwall.multi_tunnel.activated", {"activated": True, "service_active": True}),
        ("waterwall.multi_tunnel.health", "probe_core_multi_tunnel_deployment_health", "waterwall.multi_tunnel.healthy", {"healthy": True, "checks": {"manager_core_service": "active", "tcp_listeners": [], "tcp_connectors": []}}),
        ("waterwall.multi_tunnel.rollback", "rollback_core_multi_tunnel_deployment", "waterwall.multi_tunnel.rolled_back", {"rolled_back": True, "service_active": False, "service_state": "stopped"}),
    ],
)
def test_multi_tunnel_v2_apply_dispatch_binds_receipt_to_exact_generation(
    monkeypatch, tmp_path, operation, function_name, response_operation, result_fields
):
    from waterwall_manager import core_lifecycle
    from waterwall_manager.agents import registry

    monkeypatch.setattr(registry, "has_agent_deployment_permission", lambda *_: True)
    request = _multi_authenticated(operation=operation)
    called = []

    def apply(
        candidate_id, deployment_id, local_role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    ):
        called.append((
            candidate_id, deployment_id, local_role, prepare_token,
            generation_id, manifest_sha256, generation_sha256,
        ))
        assert generation_id == request.request.generation_id
        assert manifest_sha256 == request.request.manifest_sha256
        assert generation_sha256 == request.request.generation_sha256
        return {
            **_multi_candidate_receipt(),
            **result_fields,
        }

    monkeypatch.setattr(core_lifecycle, function_name, apply)
    response = dispatch_authenticated_agent_multi_tunnel_deployment_request(
        request,
        database_path=str(tmp_path / "agents.sqlite3"),
    )

    assert called == [(
        request.request.candidate_id,
        request.request.deployment_id,
        request.request.local_role,
        request.request.prepare_token,
        request.request.generation_id,
        request.request.manifest_sha256,
        request.request.generation_sha256,
    )]
    assert response["operation"] == response_operation
    assert response["deployment_protocol_version"] == 2
    assert response["request_id"] == request.request.request_id
    receipt = response["receipt"]
    assert receipt["candidate_id"] == request.request.candidate_id
    assert receipt["deployment_id"] == request.request.deployment_id
    assert receipt["generation_id"] == request.request.generation_id
    assert receipt["local_role"] == request.request.local_role
    assert receipt["manifest_sha256"] == request.request.manifest_sha256
    assert receipt["generation_sha256"] == request.request.generation_sha256
    assert receipt["core_config_sha256"] == "c" * 64
    assert "prepare_token" not in json.dumps(response)


def test_multi_tunnel_v2_apply_dispatch_rejects_receipt_for_different_generation(monkeypatch, tmp_path):
    from waterwall_manager import core_lifecycle
    from waterwall_manager.agents import registry

    monkeypatch.setattr(registry, "has_agent_deployment_permission", lambda *_: True)
    request = _multi_authenticated(operation="waterwall.multi_tunnel.activate")
    monkeypatch.setattr(
        core_lifecycle,
        "activate_core_multi_tunnel_deployment",
        lambda *_: {
            **_multi_candidate_receipt(),
            "generation_id": "00000000-0000-4000-8000-000000000001",
            "activated": True,
            "service_active": True,
            "active_state": "active",
        },
    )
    with pytest.raises(AgentDispatchError, match="different multi-tunnel generation"):
        dispatch_authenticated_agent_multi_tunnel_deployment_request(
            request,
            database_path=str(tmp_path / "agents.sqlite3"),
        )


def test_cancel_dispatch_requires_grant_for_the_actual_staged_role(monkeypatch, tmp_path):
    from waterwall_manager import core_lifecycle
    from waterwall_manager.agents import registry
    from waterwall_manager.agents.deployment_protocol import parse_prepare_deployment_request
    from waterwall_manager.agents.transport import AuthenticatedAgentDeploymentRequest

    candidate_id = "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    payload = {
        "deployment_protocol_version": 1,
        "request_id": "d41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.config.prepare.cancel",
        "candidate_id": candidate_id,
        "prepare_token": "B" * 43,
    }
    request = parse_prepare_deployment_request(json.dumps(payload).encode(), now_epoch=NOW)
    authenticated = AuthenticatedAgentDeploymentRequest(peer=_peer(), request=request)
    monkeypatch.setattr(
        registry,
        "has_agent_deployment_permission",
        lambda _database, _agent, role: role == "client",
    )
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
                    "candidate_id": candidate_id,
                    "deployment_id": DEPLOYMENT_ID,
                    "local_role": "server",
                    "prepared_at": NOW,
                    "expires_at": NOW + 300,
                },
            },
        },
    )
    discard_calls = []
    monkeypatch.setattr(
        core_lifecycle,
        "discard_prepared_core_config",
        lambda *args: discard_calls.append(args)
        or {"candidate_id": candidate_id, "deployment_id": DEPLOYMENT_ID, "discarded": True},
    )

    with pytest.raises(AgentDispatchError, match="not explicitly authorized"):
        dispatch_authenticated_agent_deployment_request(
            authenticated,
            database_path=str(tmp_path / "agents.sqlite3"),
        )

    assert discard_calls == []


def test_cancel_dispatch_keeps_token_bound_tombstone_retry_compatible(monkeypatch, tmp_path):
    from waterwall_manager import core_lifecycle
    from waterwall_manager.agents import registry
    from waterwall_manager.agents.deployment_protocol import parse_prepare_deployment_request
    from waterwall_manager.agents.transport import AuthenticatedAgentDeploymentRequest

    candidate_id = "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    newer_candidate_id = "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    payload = {
        "deployment_protocol_version": 1,
        "request_id": "e41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.config.prepare.cancel",
        "candidate_id": candidate_id,
        "prepare_token": "D" * 43,
    }
    request = parse_prepare_deployment_request(json.dumps(payload).encode(), now_epoch=NOW)
    authenticated = AuthenticatedAgentDeploymentRequest(peer=_peer(), request=request)
    checked_roles = []
    monkeypatch.setattr(
        registry,
        "has_agent_deployment_permission",
        lambda _database, _agent, role: checked_roles.append(role) or role == "client",
    )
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
                    "candidate_id": newer_candidate_id,
                    "deployment_id": "c73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
                    "local_role": "server",
                    "prepared_at": NOW + 1,
                    "expires_at": NOW + 301,
                },
            },
        },
    )
    discard_calls = []
    monkeypatch.setattr(
        core_lifecycle,
        "discard_prepared_core_config",
        lambda candidate, deployment, token: discard_calls.append((candidate, deployment, token))
        or {
            "candidate_id": candidate,
            "deployment_id": deployment,
            "discarded": True,
            "already_discarded": True,
        },
    )

    response = dispatch_authenticated_agent_deployment_request(
        authenticated,
        database_path=str(tmp_path / "agents.sqlite3"),
    )

    assert checked_roles == ["client"]
    assert discard_calls == [(candidate_id, DEPLOYMENT_ID, "D" * 43)]
    assert response["operation"] == "waterwall.config.prepare.cancelled"
    assert response["cancelled"] is True



@pytest.mark.parametrize(
    ("operation", "function_name"),
    [
        ("waterwall.multi_tunnel.commit", "commit_prepared_core_multi_tunnel_candidate"),
        ("waterwall.multi_tunnel.verify", "verify_core_multi_tunnel_deployment"),
        ("waterwall.multi_tunnel.activate", "activate_core_multi_tunnel_deployment"),
        ("waterwall.multi_tunnel.health", "probe_core_multi_tunnel_deployment_health"),
        ("waterwall.multi_tunnel.rollback", "rollback_core_multi_tunnel_deployment"),
    ],
)
def test_multi_tunnel_v2_apply_dispatch_rechecks_revoked_live_role_grant_before_core_operation(
    monkeypatch, tmp_path, operation, function_name
):
    from waterwall_manager import core_lifecycle
    from waterwall_manager.agents import registry
    from waterwall_manager.agents.transport import AuthenticatedAgentMultiTunnelDeploymentRequest

    database = tmp_path / "agents.sqlite3"
    invitation = registry.issue_pairing_invitation(database, now_epoch=NOW)
    keys = registry.generate_agent_keypair()
    signature = registry.sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    pending = registry.complete_pairing(
        database,
        token=invitation.token,
        display_name="revoked-multi-apply-peer",
        public_key=keys.public_key,
        proof_signature=signature,
        now_epoch=NOW + 1,
    )
    approved = registry.approve_agent(database, pending.agent_id, now_epoch=NOW + 2)
    assert registry.set_agent_deployment_permission(
        database,
        approved.agent_id,
        enabled=True,
        local_role="server",
        now_epoch=NOW + 3,
    )

    # Model an mTLS-authenticated request, then revoke its exact role grant
    # before the Multi-Tunnel lifecycle dispatch boundary.
    parsed = _multi_authenticated(operation=operation, local_role="server")
    authenticated = AuthenticatedAgentMultiTunnelDeploymentRequest(
        peer=approved,
        request=parsed.request,
    )
    assert registry.set_agent_deployment_permission(
        database,
        approved.agent_id,
        enabled=False,
        local_role="server",
        now_epoch=NOW + 4,
    ) is False

    core_calls = []
    monkeypatch.setattr(
        core_lifecycle,
        function_name,
        lambda *args: core_calls.append((function_name, args)),
    )

    with pytest.raises(AgentDispatchError, match="not explicitly authorized"):
        dispatch_authenticated_agent_multi_tunnel_deployment_request(
            authenticated,
            database_path=str(database),
        )

    assert core_calls == []
