import base64
import json
import os

from fastapi.testclient import TestClient

from waterwall_manager import auth, main
from waterwall_manager.agents.registry import (
    complete_pairing,
    generate_agent_keypair,
    sign_enrollment_proof,
)

client = TestClient(main.app)
PANEL_PATH = "/abcdefghijklmnopqrstuvwxyz123456"


def private_state_dir(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    os.chmod(state_dir, 0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state_dir))
    return state_dir


def test_agent_registry_api_issues_one_time_invitation_and_lists_pending_peer(
    tmp_path, monkeypatch
):
    state_dir = private_state_dir(tmp_path, monkeypatch)
    invitation = client.post(
        "/api/agents/pairing-invitations", json={"ttl_seconds": 300}
    )
    assert invitation.status_code == 200
    payload = invitation.json()
    assert payload["token"].startswith("wwm1.")
    assert payload["expires_at"] - payload["created_at"] == 300

    keypair = generate_agent_keypair()
    signature = sign_enrollment_proof(
        keypair.private_key_raw,
        payload["manager_id"],
        payload["token"],
        keypair.public_key,
    )
    peer = complete_pairing(
        state_dir / "agents.sqlite3",
        token=payload["token"],
        display_name="edge-node-1",
        public_key=keypair.public_key,
        proof_signature=signature,
    )

    listed = client.get("/api/agents?status=pending_approval")
    assert listed.status_code == 200
    assert listed.json()["agents"] == [
        {
            "agent_id": peer.agent_id,
            "manager_id": payload["manager_id"],
            "fingerprint": peer.fingerprint,
            "display_name": "edge-node-1",
            "status": "pending_approval",
            "created_at": peer.created_at,
            "approved_at": None,
            "revoked_at": None,
        }
    ]
    assert keypair.public_key not in listed.text
    assert keypair.private_key_raw.hex() not in listed.text


def test_agent_admin_api_approves_and_revokes_peer(tmp_path, monkeypatch):
    state_dir = private_state_dir(tmp_path, monkeypatch)
    invitation = client.post("/api/agents/pairing-invitations", json={}).json()
    keypair = generate_agent_keypair()
    signature = sign_enrollment_proof(
        keypair.private_key_raw,
        invitation["manager_id"],
        invitation["token"],
        keypair.public_key,
    )
    peer = complete_pairing(
        state_dir / "agents.sqlite3",
        token=invitation["token"],
        display_name="edge-node-2",
        public_key=keypair.public_key,
        proof_signature=signature,
    )

    approved = client.post(f"/api/agents/{peer.agent_id}/approve")
    assert approved.status_code == 200
    assert approved.json()["agent"]["status"] == "approved"

    revoked = client.post(f"/api/agents/{peer.agent_id}/revoke")
    assert revoked.status_code == 200
    assert revoked.json()["agent"]["status"] == "revoked"



def test_panel_one_time_code_api_connects_two_managers_automatically(tmp_path, monkeypatch):
    from waterwall_manager.agent_pairing_exchange import dispatch_pairing_bootstrap

    receiving_state = private_state_dir(tmp_path, monkeypatch)
    monkeypatch.setattr(main.app.state, "_test_auth_bypass", True, raising=False)
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {"action": "enable-start"}},
    )

    invitation = client.post(
        "/api/agents/pairing-invitations",
        json={
            "ttl_seconds": 300,
            "listener": {
                "listen_host": "127.0.0.1",
                "listen_port": 24786,
                "advertised_host": "192.0.2.93",
                "endpoint_role": "server",
            },
        },
    )
    assert invitation.status_code == 200
    code = invitation.json()["code"]
    assert code.startswith("WWM1.")
    assert invitation.json()["listener_active"] is True

    joining_state = tmp_path / "joining"
    joining_state.mkdir(mode=0o700)
    os.chmod(joining_state, 0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(joining_state))

    def direct_test_transport(invitation_payload, request_bundle):
        envelope = json.dumps({
            "protocol_version": 1,
            "operation": "agent.pairing.bootstrap",
            "request_bundle": request_bundle,
        }).encode("utf-8")
        return dispatch_pairing_bootstrap(receiving_state, envelope)["response_bundle"]

    monkeypatch.setattr(main, "exchange_pairing_bootstrap", direct_test_transport)
    connected = client.post(
        "/api/agents/pairing/connect",
        json={"code": code, "display_name": "manager-joining"},
    )
    assert connected.status_code == 200
    assert connected.json()["status"] == "connected"
    assert connected.json()["endpoint_role"] == "server"

    profile_list = client.get("/api/agents/outbound-peers")
    assert profile_list.status_code == 200
    assert len(profile_list.json()["profiles"]) == 1
    assert profile_list.json()["profiles"][0]["remote_role"] == "server"

    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(receiving_state))
    approved = client.get("/api/agents?status=approved")
    assert approved.status_code == 200
    assert len(approved.json()["agents"]) == 1
    agent_id = approved.json()["agents"][0]["agent_id"]
    permission = client.get(f"/api/agents/{agent_id}/deployment-permission")
    assert permission.status_code == 200
    assert permission.json()["server_role_authorized"] is True


def test_panel_copy_paste_pairing_api_round_trip(tmp_path, monkeypatch):
    receiving_state = private_state_dir(tmp_path, monkeypatch)
    monkeypatch.setattr(main.app.state, "_test_auth_bypass", True, raising=False)
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {"action": "enable-start"}},
    )

    invitation_response = client.post(
        "/api/agents/pairing-invitations",
        json={
            "ttl_seconds": 600,
            "listener": {
                "listen_host": "0.0.0.0",
                "listen_port": 24786,
                "advertised_host": "192.0.2.91",
                "endpoint_role": "server",
            },
        },
    )
    assert invitation_response.status_code == 200
    invitation_bundle = invitation_response.json()["bundle"]
    assert invitation_response.json()["listener_active"] is True

    origin_state = tmp_path / "origin"
    origin_state.mkdir(mode=0o700)
    os.chmod(origin_state, 0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(origin_state))
    request_response = client.post(
        "/api/agents/pairing/start",
        json={
            "invitation_bundle": json.dumps(invitation_bundle),
            "display_name": "iran-vps",
        },
    )
    assert request_response.status_code == 200
    request_bundle = request_response.json()["bundle"]
    assert "PRIVATE KEY" not in request_response.text

    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(receiving_state))
    accepted = client.post(
        "/api/agents/pairing/accept",
        json={"request_bundle": json.dumps(request_bundle)},
    )
    assert accepted.status_code == 200
    agent_id = accepted.json()["agent"]["agent_id"]
    assert accepted.json()["agent"]["status"] == "pending_approval"

    approved = client.post(f"/api/agents/{agent_id}/approve")
    assert approved.status_code == 200
    assert approved.json()["granted_local_role"] == "server"
    assert client.get(f"/api/agents/{agent_id}/deployment-permission").json()["server_role_authorized"] is True

    connection_response = client.post(f"/api/agents/{agent_id}/connection-bundle")
    assert connection_response.status_code == 200
    assert "PRIVATE KEY" not in connection_response.text

    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(origin_state))
    imported = client.post(
        "/api/agents/outbound-peers/import",
        json={"response_bundle": json.dumps(connection_response.json())},
    )
    assert imported.status_code == 200
    assert imported.json()["status"] == "connected"
    assert imported.json()["endpoint"]["host"] == "192.0.2.91"


def test_agent_registry_api_fails_closed_without_private_state_dir(monkeypatch):
    monkeypatch.delenv("WATERWALL_MANAGER_STATE_DIR", raising=False)
    response = client.get("/api/agents")
    assert response.status_code == 503
    assert "not configured" in response.json()["detail"]


def test_agent_invitation_rejects_invalid_ttl(tmp_path, monkeypatch):
    private_state_dir(tmp_path, monkeypatch)
    assert client.post(
        "/api/agents/pairing-invitations", json={"ttl_seconds": True}
    ).status_code == 422
    assert client.post(
        "/api/agents/pairing-invitations", json={"ttl_seconds": 29}
    ).status_code == 422

def test_agent_admin_routes_require_admin_session_and_csrf(tmp_path, monkeypatch):
    private_state_dir(tmp_path, monkeypatch)
    monkeypatch.setattr(main.app.state, "_test_auth_bypass", False, raising=False)
    monkeypatch.setenv("WATERWALL_MANAGER_ALLOWED_HOSTS", "testserver")
    monkeypatch.delenv("WATERWALL_MANAGER_PORT", raising=False)
    monkeypatch.setenv("WATERWALL_MANAGER_BASE_PATH", PANEL_PATH)
    monkeypatch.setenv("WATERWALL_MANAGER_ADMIN_USERNAME", "admin_user")
    monkeypatch.setenv(
        "WATERWALL_MANAGER_ADMIN_PASSWORD_HASH",
        auth.hash_password("a-very-long-admin-password-2026"),
    )
    monkeypatch.setenv(
        "WATERWALL_MANAGER_SESSION_SECRET",
        base64.urlsafe_b64encode(b"agent-api-test-secret-material-123456").decode("ascii"),
    )
    client.cookies.clear()

    assert client.get(f"{PANEL_PATH}/api/agents").status_code == 401
    login = client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_user", "password": "a-very-long-admin-password-2026"},
    )
    assert login.status_code == 200
    assert client.post(
        f"{PANEL_PATH}/api/agents/pairing-invitations", json={}
    ).status_code == 403
    response = client.post(
        f"{PANEL_PATH}/api/agents/pairing-invitations",
        json={},
        headers={"x-csrf-token": login.json()["csrf_token"]},
    )
    assert response.status_code == 200
    assert response.json()["token"].startswith("wwm1.")



def test_agent_deployment_permission_requires_approved_peer_and_can_be_revoked(
    tmp_path, monkeypatch
):
    state_dir = private_state_dir(tmp_path, monkeypatch)
    invitation = client.post("/api/agents/pairing-invitations", json={}).json()
    keypair = generate_agent_keypair()
    signature = sign_enrollment_proof(
        keypair.private_key_raw,
        invitation["manager_id"],
        invitation["token"],
        keypair.public_key,
    )
    peer = complete_pairing(
        state_dir / "agents.sqlite3",
        token=invitation["token"],
        display_name="prepare-only-peer",
        public_key=keypair.public_key,
        proof_signature=signature,
    )

    denied = client.post(
        f"/api/agents/{peer.agent_id}/deployment-permission",
        json={"enabled": True, "local_role": "server"},
    )
    assert denied.status_code == 409

    assert client.post(f"/api/agents/{peer.agent_id}/approve").status_code == 200
    granted = client.post(
        f"/api/agents/{peer.agent_id}/deployment-permission",
        json={"enabled": True, "local_role": "server"},
    )
    assert granted.status_code == 200
    assert granted.json()["deployment_prepare_authorized"] is True
    assert granted.json()["local_role"] == "server"
    assert granted.json()["scope"] == [
        "waterwall.config.prepare",
        "waterwall.config.prepare.cancel",
        "waterwall.config.commit",
        "waterwall.config.verify",
        "waterwall.config.activate",
        "waterwall.config.health",
        "waterwall.config.rollback",
    ]
    assert client.get(
        f"/api/agents/{peer.agent_id}/deployment-permission"
    ).json()["server_role_authorized"] is True
    assert client.get(
        f"/api/agents/{peer.agent_id}/deployment-permission"
    ).json()["client_role_authorized"] is False

    revoked = client.post(
        f"/api/agents/{peer.agent_id}/deployment-permission",
        json={"enabled": False, "local_role": "server"},
    )
    assert revoked.status_code == 200
    assert revoked.json()["deployment_prepare_authorized"] is False
    assert revoked.json()["local_role"] == "server"
