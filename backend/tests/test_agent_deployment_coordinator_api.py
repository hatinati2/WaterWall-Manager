from __future__ import annotations

from fastapi.testclient import TestClient

from waterwall_manager import main

client = TestClient(main.app)

def test_outbound_peer_profiles_are_listed_without_credential_paths(monkeypatch, tmp_path):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))
    profile = object()
    monkeypatch.setattr(main, "list_outbound_agent_peer_profiles", lambda _path: (profile,))
    monkeypatch.setattr(
        main,
        "public_outbound_agent_peer_profile",
        lambda _profile: {
            "profile_id": "c73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "remote_manager_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "remote_agent_id": "a73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "remote_role": "server",
            "host": "192.0.2.10",
            "port": 24786,
            "server_hostname": "client-manager.example.test",
            "trust_mode": "private_ca",
            "client_certificate_sha256": "sha256:" + "a" * 64,
            "client_certificate_not_after": 1_900_000_000,
        },
    )
    response = client.get("/api/agents/outbound-peers")
    assert response.status_code == 200
    assert response.json()["profiles"][0]["remote_role"] == "server"
    assert "private_key_path" not in response.text
    assert "certificate_path" not in response.text


def test_two_host_prepare_api_accepts_local_role_remote_profile_and_topology(monkeypatch, tmp_path):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))
    captured = []

    async def fake_prepare(state_directory, **kwargs):
        captured.append((state_directory, kwargs))
        return {
            "deployment_id": kwargs["deployment_id"],
            "state": "prepared",
            "topology_sha256": "a" * 64,
            "created_at": 1_800_000_000,
            "expires_at": 1_800_000_300,
            "peers": [],
            "cleanup_required": False,
            "commit_performed": False,
        }

    monkeypatch.setattr(main, "prepare_two_host_deployment", fake_prepare)
    body = {
        "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "topology": {"template": "tcp-forward"},
        "local_role": "client",
        "remote_profile_id": "d73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
    }
    response = client.post("/api/core/config/deployment/prepare", json=body)
    assert response.status_code == 200
    assert response.json()["state"] == "prepared"
    assert captured[0][0] == state
    assert captured[0][1]["local_role"] == body["local_role"]
    assert captured[0][1]["remote_profile_id"] == body["remote_profile_id"]
    assert captured[0][1]["skip_runtime_validation"] is False
    assert "topology" in captured[0][1]

    rejected = client.post(
        "/api/core/config/deployment/prepare",
        json={**body, "host": "attacker.example.test"},
    )
    assert rejected.status_code == 422


def test_two_host_deploy_api_runs_complete_compensating_workflow(monkeypatch, tmp_path):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))
    captured = []

    async def fake_deploy(state_directory, **kwargs):
        captured.append((state_directory, kwargs))
        return {
            "deployment_id": kwargs["deployment_id"],
            "state": "active",
            "topology_sha256": "a" * 64,
            "created_at": 1_800_000_000,
            "expires_at": 1_800_000_300,
            "commit_performed": True,
            "rollback_complete": False,
            "health_checks": [
                {"peer_type": "local", "local_role": "client", "state": "healthy",
                 "health": {"manager_core_service": "active"}},
                {"peer_type": "remote", "local_role": "server", "state": "healthy",
                 "health": {"manager_core_service": "active"}},
            ],
            "peers": [],
        }

    monkeypatch.setattr(main, "deploy_two_host_deployment", fake_deploy)
    body = {
        "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "topology": {"template": "tcp-forward"},
        "local_role": "client",
        "remote_profile_id": "d73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "skip_runtime_validation": True,
    }
    response = client.post("/api/core/config/deployment/deploy", json=body)
    assert response.status_code == 200
    assert response.json()["state"] == "active"
    assert len(response.json()["health_checks"]) == 2
    assert captured[0][0] == state
    assert captured[0][1]["local_role"] == "client"
    assert captured[0][1]["remote_profile_id"] == body["remote_profile_id"]
    assert captured[0][1]["skip_runtime_validation"] is True

    invalid_flag = client.post(
        "/api/core/config/deployment/deploy",
        json={**body, "skip_runtime_validation": "true"},
    )
    assert invalid_flag.status_code == 422

    rejected = client.post(
        "/api/core/config/deployment/deploy",
        json={**body, "host": "attacker.example.test"},
    )
    assert rejected.status_code == 422


def test_two_host_deploy_api_reports_compensating_rollback_or_incomplete_recovery(
    monkeypatch, tmp_path
):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))

    async def fake_deploy(*_args, **_kwargs):
        return {
            "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "state": "rollback_required",
            "failure_phase": "activate",
            "commit_performed": True,
            "rollback_complete": False,
            "peers": [{"state": "rollback_required"}],
        }

    monkeypatch.setattr(main, "deploy_two_host_deployment", fake_deploy)
    response = client.post(
        "/api/core/config/deployment/deploy",
        json={
            "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "topology": {"template": "tcp-forward"},
            "local_role": "client",
            "remote_profile_id": "d73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        },
    )
    assert response.status_code == 503
    assert response.json()["state"] == "rollback_required"


def test_two_host_rollback_api_retries_only_incomplete_rollback(monkeypatch, tmp_path):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))
    captured = []

    async def fake_rollback(state_directory, deployment_id):
        captured.append((state_directory, deployment_id))
        return {
            "deployment_id": deployment_id,
            "state": "rolled_back",
            "rollback_complete": True,
            "peers": [{"state": "rolled_back"}],
        }

    monkeypatch.setattr(main, "rollback_two_host_deployment", fake_rollback)
    deployment_id = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    response = client.post(f"/api/core/config/deployments/{deployment_id}/rollback")
    assert response.status_code == 200
    assert response.json()["state"] == "rolled_back"
    assert captured == [(state, deployment_id)]



def test_two_host_prepare_api_returns_partial_failure_without_secrets(monkeypatch, tmp_path):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))

    async def fake_prepare(*_args, **_kwargs):
        return {
            "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "state": "partial_outcome_unknown",
            "topology_sha256": "a" * 64,
            "created_at": 1_800_000_000,
            "expires_at": 1_800_000_300,
            "peers": [{"state": "outcome_unknown", "receipt": None}],
            "unknown_remote_outcomes": ["d73e8b02-7a17-4dc8-8ea9-04b4ab676a12"],
            "unknown_peer_outcomes": [
                {"peer_type": "remote", "manager_id": "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12", "local_role": "server"}
            ],
            "cleanup_required": False,
            "commit_performed": False,
            "note": "The candidate will expire automatically.",
        }

    monkeypatch.setattr(main, "prepare_two_host_deployment", fake_prepare)
    response = client.post(
        "/api/core/config/deployment/prepare",
        json={
            "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "topology": {"any": "dict"},
            "local_role": "client",
            "remote_profile_id": "d73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        },
    )
    assert response.status_code == 502
    assert response.json()["state"] == "partial_outcome_unknown"
    assert "prepare_token" not in response.text


def test_two_host_status_and_cancel_routes_never_return_prepare_tokens(monkeypatch, tmp_path):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))

    monkeypatch.setattr(
        main,
        "get_two_host_deployment",
        lambda *_args: {
            "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "state": "prepared",
            "topology_sha256": "a" * 64,
            "created_at": 1_800_000_000,
            "expires_at": 1_800_000_300,
            "peers": [{"receipt": {"candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12"}}],
        },
    )
    async def fake_cancel(*_args):
        return {
            "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "state": "cancelled",
            "topology_sha256": "a" * 64,
            "created_at": 1_800_000_000,
            "expires_at": 1_800_000_300,
            "peers": [],
            "cleanup_required": False,
            "commit_performed": False,
        }

    monkeypatch.setattr(main, "cancel_two_host_deployment", fake_cancel)
    deployment_id = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    status = client.get(f"/api/core/config/deployments/{deployment_id}")
    cancelled = client.post(f"/api/core/config/deployments/{deployment_id}/cancel")
    assert status.status_code == 200
    assert cancelled.status_code == 200
    assert "prepare_token" not in status.text
    assert "prepare_token" not in cancelled.text


def test_two_host_recovery_profile_endpoint_accepts_only_profile_id(monkeypatch, tmp_path):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))
    captured = []

    def fake_rebind(state_directory, deployment_id, remote_profile_id):
        captured.append((state_directory, deployment_id, remote_profile_id))
        return {
            "deployment_id": deployment_id,
            "state": "cleanup_required",
            "profile_rebindings": [{
                "from_profile_id": "c73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
                "to_profile_id": remote_profile_id,
                "at": 1_800_000_000,
            }],
            "peers": [],
        }

    monkeypatch.setattr(main, "rebind_two_host_deployment_profile", fake_rebind)
    deployment_id = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    profile_id = "d73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    response = client.post(
        f"/api/core/config/deployments/{deployment_id}/recovery-peer",
        json={"remote_profile_id": profile_id},
    )
    assert response.status_code == 200
    assert captured == [(state, deployment_id, profile_id)]
    assert "prepare_token" not in response.text

    rejected = client.post(
        f"/api/core/config/deployments/{deployment_id}/recovery-peer",
        json={"remote_profile_id": profile_id, "host": "attacker.example.test"},
    )
    assert rejected.status_code == 422



def _multi_manifest():
    return {
        "manifest_version": 1,
        "tunnels": [
            {"name": "Telegram", "design_sha256": "1" * 64},
            {"name": "Service B", "design_sha256": "2" * 64},
        ],
    }


def test_multi_tunnel_two_host_prepare_api_accepts_manifest_role_and_peer_profile(monkeypatch, tmp_path):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))
    captured = []

    async def fake_prepare(state_directory, **kwargs):
        captured.append((state_directory, kwargs))
        return {
            "deployment_protocol_version": 2,
            "deployment_id": kwargs["deployment_id"],
            "state": "prepared",
            "local_role": kwargs["local_role"],
            "manifest_sha256": "a" * 64,
            "tunnel_count": 2,
            "peers": [],
            "runtime_validation_required": True,
            "runtime_validation_performed": False,
            "commit_performed": False,
            "cleanup_required": False,
        }

    monkeypatch.setattr(main, "prepare_multi_tunnel_two_host_deployment", fake_prepare)
    body = {
        "deployment_id": "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "manifest": _multi_manifest(),
        "local_role": "client",
        "remote_profile_id": "d73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "timeout_seconds": 12,
    }
    response = client.post("/api/core/multi-tunnel/deployment/prepare", json=body)
    assert response.status_code == 200
    assert response.json()["state"] == "prepared"
    assert response.json()["runtime_validation_required"] is True
    assert response.json()["runtime_validation_performed"] is False
    assert response.json()["commit_performed"] is False
    assert captured == [(
        state,
        {
            "deployment_id": body["deployment_id"],
            "manifest": body["manifest"],
            "local_role": "client",
            "remote_profile_id": body["remote_profile_id"],
            "timeout_seconds": 12.0,
        },
    )]

    rejected = client.post(
        "/api/core/multi-tunnel/deployment/prepare",
        json={**body, "host": "attacker.example.test"},
    )
    assert rejected.status_code == 422

    rejected_runtime_skip = client.post(
        "/api/core/multi-tunnel/deployment/prepare",
        json={**body, "skip_runtime_validation": True},
    )
    assert rejected_runtime_skip.status_code == 422


def test_multi_tunnel_two_host_prepare_api_reports_partial_peer_outcome_without_tokens(
    monkeypatch, tmp_path
):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))

    async def fake_prepare(*_args, **_kwargs):
        return {
            "deployment_protocol_version": 2,
            "deployment_id": "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "state": "partial_outcome_unknown",
            "manifest_sha256": "a" * 64,
            "tunnel_count": 2,
            "peers": [
                {"peer_type": "local", "state": "cancelled", "receipt": {"candidate_id": "a" * 36}},
                {"peer_type": "remote", "state": "outcome_unknown", "receipt": None},
            ],
            "unknown_peer_outcomes": [{"peer_type": "remote", "local_role": "server"}],
            "runtime_validation_required": True,
            "runtime_validation_performed": False,
            "commit_performed": False,
        }

    monkeypatch.setattr(main, "prepare_multi_tunnel_two_host_deployment", fake_prepare)
    response = client.post(
        "/api/core/multi-tunnel/deployment/prepare",
        json={
            "deployment_id": "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "manifest": _multi_manifest(),
            "local_role": "client",
            "remote_profile_id": "d73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        },
    )
    assert response.status_code == 502
    assert response.json()["state"] == "partial_outcome_unknown"
    assert "prepare_token" not in response.text


def test_multi_tunnel_two_host_status_and_cancel_routes_are_sanitized(monkeypatch, tmp_path):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))
    deployment_id = "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    captured = []

    monkeypatch.setattr(
        main,
        "get_multi_tunnel_two_host_deployment",
        lambda path, identifier: captured.append(("status", path, identifier)) or {
            "deployment_protocol_version": 2,
            "deployment_id": identifier,
            "state": "prepared",
            "peers": [{"receipt": {"candidate_id": "a" * 36}}],
            "runtime_validation_required": True,
            "runtime_validation_performed": False,
            "commit_performed": False,
        },
    )

    async def fake_cancel(path, identifier):
        captured.append(("cancel", path, identifier))
        return {
            "deployment_protocol_version": 2,
            "deployment_id": identifier,
            "state": "cancelled",
            "peers": [{"state": "cancelled", "receipt": {"candidate_id": "a" * 36}}],
            "cleanup_required": False,
            "runtime_validation_required": True,
            "runtime_validation_performed": False,
            "commit_performed": False,
        }

    monkeypatch.setattr(main, "cancel_multi_tunnel_two_host_deployment", fake_cancel)

    status = client.get(f"/api/core/multi-tunnel/deployments/{deployment_id}")
    cancelled = client.post(f"/api/core/multi-tunnel/deployments/{deployment_id}/cancel")
    assert status.status_code == 200
    assert cancelled.status_code == 200
    assert cancelled.json()["state"] == "cancelled"
    assert "prepare_token" not in status.text + cancelled.text
    assert captured == [("status", state, deployment_id), ("cancel", state, deployment_id)]


def test_multi_tunnel_two_host_cancel_api_reports_incomplete_cleanup(monkeypatch, tmp_path):
    state = tmp_path / "manager-state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))

    async def fake_cancel(*_args, **_kwargs):
        return {
            "deployment_protocol_version": 2,
            "deployment_id": "f73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "state": "cleanup_required",
            "cleanup_required": True,
            "peers": [{"state": "cleanup_required", "receipt": None}],
            "commit_performed": False,
        }

    monkeypatch.setattr(main, "cancel_multi_tunnel_two_host_deployment", fake_cancel)
    response = client.post(
        "/api/core/multi-tunnel/deployments/f73e8b02-7a17-4dc8-8ea9-04b4ab676a12/cancel"
    )
    assert response.status_code == 503
    assert response.json()["state"] == "cleanup_required"
