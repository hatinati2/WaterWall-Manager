import base64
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
