from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from waterwall_manager import main as main_module
from waterwall_manager.main import app
from waterwall_manager.multi_tunnel_generation import (
    MultiTunnelResolutionError,
    public_multi_tunnel_resolution,
    resolve_local_multi_tunnel_manifest,
)
from waterwall_manager.tunnel_store import create_tunnel_design, tunnel_design_sha256

client = TestClient(app)


def _design(secret: str, suffix: str = "one", *, valid_pair: bool = True) -> dict:
    client_exit = f"encrypt-client-{suffix}"
    server_exit = f"encrypt-server-{suffix}"
    return {
        "format": "WWM-ADVANCED-GRAPH",
        "version": 1,
        "endpoints": {
            "client": {"id": f"client-{suffix}", "label": f"Client {suffix}"},
            "server": {"id": f"server-{suffix}", "label": f"Server {suffix}"},
        },
        "client_config": {
            "name": f"client-config-{suffix}",
            "config-version": 1,
            "nodes": [
                {
                    "name": f"client-entry-{suffix}",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": client_exit,
                },
                {
                    "name": client_exit,
                    "type": "EncryptionClient",
                    "settings": {"password": secret},
                    "next": f"client-relay-{suffix}",
                },
                {
                    "name": f"client-relay-{suffix}",
                    "type": "TcpConnector",
                    "settings": {"address": "198.51.100.40", "port": 9443},
                },
            ],
        },
        "server_config": {
            "name": f"server-config-{suffix}",
            "config-version": 1,
            "nodes": [
                {
                    "name": f"server-entry-{suffix}",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 9443},
                    "next": server_exit,
                },
                {
                    "name": server_exit,
                    "type": "EncryptionServer",
                    "settings": {"password": secret},
                    "next": f"server-local-{suffix}",
                },
                {
                    "name": f"server-local-{suffix}",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 443},
                },
            ],
        },
        "pairs": [
            {
                "client_node": client_exit if valid_pair else "missing-client-node",
                "server_node": server_exit,
            }
        ],
    }


def _manifest_for(*items: tuple[str, dict]) -> dict:
    return {
        "manifest_version": 1,
        "tunnels": [
            {"name": name, "design_sha256": tunnel_design_sha256(document)}
            for name, document in items
        ],
    }


def _save(database, name: str, role: str, document: dict, now: int = 1000) -> dict:
    return create_tunnel_design(
        database,
        name=name,
        local_role=role,
        design=document,
        now_epoch=now,
    )


def test_local_manifest_resolution_compiles_all_entries_for_selected_role(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    first = _design("private-secret-one", "one")
    second = _design("private-secret-two", "two")
    _save(database, "First tunnel", "server", first)
    _save(database, "Second tunnel", "server", second, now=1001)
    manifest = _manifest_for(("First tunnel", first), ("Second tunnel", second))

    result = resolve_local_multi_tunnel_manifest(database, manifest, "server")

    assert result["resolved"] is True
    assert result["local_role"] == "server"
    assert result["tunnel_count"] == 2
    assert len(result["manifest_sha256"]) == 64
    assert len(result["generation_sha256"]) == 64
    assert all(item["local_role"] == "server" for item in result["tunnels"])
    assert all(item["node_count"] == 3 for item in result["tunnels"])
    assert all(
        item["config"]["nodes"][1]["settings"]["password"].startswith("private-secret")
        for item in result["tunnels"]
    )


def test_public_resolution_redacts_graphs_ids_and_credentials(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    document = _design("must-not-leak-this-secret")
    _save(database, "Private tunnel", "client", document)
    result = resolve_local_multi_tunnel_manifest(
        database,
        _manifest_for(("Private tunnel", document)),
        "client",
    )

    public = public_multi_tunnel_resolution(result)

    assert public["resolved"] is True
    assert public["core_files_written"] is False
    assert public["core_service_changed"] is False
    assert public["peer_contacted"] is False
    assert "config" not in public
    assert "tunnel_id" not in public["tunnels"][0]
    assert "must-not-leak-this-secret" not in str(public)
    assert "client_config" not in str(public)
    assert "server_config" not in str(public)


def test_local_resolution_rejects_missing_drafts_and_fingerprint_mismatch(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    document = _design("private-secret")
    _save(database, "Known tunnel", "client", document)

    with pytest.raises(MultiTunnelResolutionError) as missing:
        resolve_local_multi_tunnel_manifest(database, _manifest_for(("Missing tunnel", document)), "client")
    assert missing.value.code == "saved_design_not_found"

    altered = _design("different-secret")
    with pytest.raises(MultiTunnelResolutionError) as mismatch:
        resolve_local_multi_tunnel_manifest(database, _manifest_for(("Known tunnel", altered)), "client")
    assert mismatch.value.code == "design_fingerprint_mismatch"


def test_local_resolution_rejects_duplicate_saved_matches_and_role_mismatch(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    document = _design("private-secret")
    _save(database, "Repeated name", "server", document, now=1000)
    _save(database, "Repeated name", "server", document, now=1001)

    with pytest.raises(MultiTunnelResolutionError) as ambiguous:
        resolve_local_multi_tunnel_manifest(database, _manifest_for(("Repeated name", document)), "server")
    assert ambiguous.value.code == "saved_design_ambiguous"

    other_database = tmp_path / "other.sqlite3"
    _save(other_database, "Role mismatch", "client", document)
    with pytest.raises(MultiTunnelResolutionError) as mismatch:
        resolve_local_multi_tunnel_manifest(
            other_database,
            _manifest_for(("Role mismatch", document)),
            "server",
        )
    assert mismatch.value.code == "saved_design_role_mismatch"


def test_local_resolution_rejects_graphs_that_fail_pair_compilation(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    invalid = _design("private-secret", valid_pair=False)
    _save(database, "Invalid pair", "client", invalid)

    with pytest.raises(MultiTunnelResolutionError) as failure:
        resolve_local_multi_tunnel_manifest(database, _manifest_for(("Invalid pair", invalid)), "client")
    assert failure.value.code == "design_validation_failed"


def test_local_generation_digest_is_stable_when_manifest_entry_order_changes(tmp_path):
    tmp_path.chmod(0o700)
    database = tmp_path / "tunnels.sqlite3"
    first = _design("private-secret-one", "one")
    second = _design("private-secret-two", "two")
    _save(database, "First tunnel", "server", first)
    _save(database, "Second tunnel", "server", second, now=1001)

    forward = _manifest_for(("First tunnel", first), ("Second tunnel", second))
    reverse = {"manifest_version": 1, "tunnels": list(reversed(forward["tunnels"]))}
    first_result = resolve_local_multi_tunnel_manifest(database, forward, "server")
    second_result = resolve_local_multi_tunnel_manifest(database, reverse, "server")

    assert first_result["manifest_sha256"] == second_result["manifest_sha256"]
    assert first_result["generation_sha256"] == second_result["generation_sha256"]


def test_local_resolve_api_returns_only_redacted_metadata_and_never_touches_core(monkeypatch, tmp_path):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))
    document = _design("api-private-secret")
    saved = create_tunnel_design(
        tmp_path / "tunnels.sqlite3",
        name="API tunnel",
        local_role="server",
        design=document,
        now_epoch=1000,
    )
    manifest = _manifest_for(("API tunnel", document))

    def unexpected(*_args, **_kwargs):
        raise AssertionError("manifest resolution must not call Core lifecycle operations")

    monkeypatch.setattr(main_module, "register_core_tunnel", unexpected)
    monkeypatch.setattr(main_module, "run_core_service_action", unexpected)
    response = client.post(
        "/api/core/tunnels/resolve",
        json={"manifest": manifest, "local_role": "server"},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["resolved"] is True
    assert payload["tunnel_count"] == 1
    assert payload["tunnels"][0]["name"] == "API tunnel"
    assert '"config":' not in response.text
    assert saved["tunnel_id"] not in response.text
    assert "api-private-secret" not in response.text
    assert payload["core_files_written"] is False


def test_multi_tunnel_prepare_api_returns_receipt_without_graphs_or_side_effects(monkeypatch, tmp_path):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))
    document = _design("never-return-this-password")
    config = document["server_config"]
    resolved = {
        "resolved": True,
        "local_role": "server",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "b" * 64,
        "tunnel_count": 1,
        "tunnels": [{
            "name": "Prepared API tunnel",
            "tunnel_id": "00000000-0000-4000-8000-000000000123",
            "local_role": "server",
            "design_sha256": "c" * 64,
            "config_sha256": "d" * 64,
            "node_count": 2,
            "config": config,
        }],
    }
    receipt = {
        "candidate_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
        "deployment_id": "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
        "generation_id": "a85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
        "local_role": "server",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "b" * 64,
        "core_config_sha256": "e" * 64,
        "tunnel_count": 1,
        "waterwall_version": "1.6.96",
        "prepare_token": "A" * 43,
        "prepared_at": 1800000000,
        "expires_at": 1800000300,
    }
    captured = []
    monkeypatch.setattr(main_module, "resolve_local_multi_tunnel_manifest", lambda *_args: resolved)
    monkeypatch.setattr(
        main_module,
        "prepare_core_multi_tunnel_candidate",
        lambda *args: captured.append(args) or receipt,
    )

    response = client.post(
        "/api/core/tunnels/prepare",
        json={
            "deployment_id": receipt["deployment_id"],
            "manifest": {"manifest_version": 1, "tunnels": [{"name": "Prepared API tunnel", "design_sha256": "c" * 64}]},
            "local_role": "server",
            "ttl_seconds": 300,
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["prepared"] is True
    assert payload["candidate"]["candidate_id"] == receipt["candidate_id"]
    assert payload["candidate"]["prepare_token"] == "A" * 43
    assert payload["resolution"]["tunnels"][0]["name"] == "Prepared API tunnel"
    assert payload["resolution"]["core_files_written"] is False
    assert payload["resolution"]["runtime_validation_required"] is True
    assert payload["resolution"]["runtime_validation_performed"] is False
    assert payload["candidate_files_staged"] is True
    assert payload["active_core_files_changed"] is False
    assert payload["runtime_validation_required"] is True
    assert payload["runtime_validation_performed"] is False
    assert payload["core_service_changed"] is False
    assert payload["peer_contacted"] is False
    assert '"config":' not in response.text
    assert "never-return-this-password" not in response.text
    assert captured == [(
        resolved["tunnels"],
        "server",
        receipt["deployment_id"],
        "a" * 64,
        "b" * 64,
        300,
    )]


def test_multi_tunnel_prepare_api_rejects_bad_fields_and_ttl(monkeypatch):
    called = False

    def unexpected(*_args, **_kwargs):
        nonlocal called
        called = True
        raise AssertionError("invalid requests must not reach local staging")

    monkeypatch.setattr(main_module, "resolve_local_multi_tunnel_manifest", unexpected)
    base = {
        "deployment_id": "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
        "manifest": {"manifest_version": 1, "tunnels": []},
        "local_role": "client",
    }
    assert client.post("/api/core/tunnels/prepare", json={**base, "extra": True}).status_code == 422
    assert client.post("/api/core/tunnels/prepare", json={**base, "ttl_seconds": True}).status_code == 422
    assert client.post("/api/core/tunnels/prepare", json={**base, "ttl_seconds": 29}).status_code == 422
    assert called is False


def test_multi_tunnel_candidate_discard_api_is_exact_and_redacted(monkeypatch):
    candidate_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    captured = []
    monkeypatch.setattr(
        main_module,
        "discard_prepared_core_multi_tunnel_candidate",
        lambda *args: captured.append(args) or {
            "candidate_id": candidate_id,
            "deployment_id": deployment_id,
            "discarded": True,
            "already_discarded": False,
        },
    )
    response = client.post(
        f"/api/core/tunnels/candidates/{candidate_id}/discard",
        json={"deployment_id": deployment_id, "prepare_token": "A" * 43},
    )
    assert response.status_code == 200
    assert response.json()["discarded"] is True
    assert response.json()["active_core_changed"] is False
    assert response.json()["core_service_changed"] is False
    assert response.json()["peer_contacted"] is False
    assert captured == [(candidate_id, deployment_id, "A" * 43)]

    invalid = client.post(
        f"/api/core/tunnels/candidates/{candidate_id}/discard",
        json={"deployment_id": deployment_id, "prepare_token": "A" * 43, "extra": "blocked"},
    )
    assert invalid.status_code == 422


def test_local_resolve_api_rejects_extra_fields_and_invalid_manifest(monkeypatch, tmp_path):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))

    extra = client.post(
        "/api/core/tunnels/resolve",
        json={"manifest": _manifest_for(("Example", _design("secret"))), "local_role": "client", "path": "/tmp/x"},
    )
    assert extra.status_code == 422

    invalid = client.post(
        "/api/core/tunnels/resolve",
        json={"manifest": {"manifest_version": 1, "tunnels": []}, "local_role": "client"},
    )
    assert invalid.status_code == 422



def _verified_runtime_candidate(manifest_digest: str, generation_digest: str, config: dict) -> dict:
    item = {
        "tunnel_id": "00000000-0000-4000-8000-000000000123",
        "name": "Prepared API tunnel",
        "role": "server",
        "design_sha256": "c" * 64,
        "config_sha256": "d" * 64,
        "node_count": len(config["nodes"]),
    }
    return {
        "verified": True,
        "candidate_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
        "deployment_id": "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
        "generation_id": "a85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
        "local_role": "server",
        "manifest_sha256": manifest_digest,
        "generation_sha256": generation_digest,
        "core_config_sha256": "e" * 64,
        "manifest_file_sha256": "f" * 64,
        "tunnel_count": 1,
        "waterwall_version": "1.6.96",
        "waterwall_binary_sha256": "9" * 64,
        "prepared_at": 1800000000,
        "expires_at": 1800000300,
        "tunnels": [item],
    }


def test_multi_tunnel_runtime_validation_api_binds_manifest_and_candidate_before_and_after_sandbox(
    monkeypatch, tmp_path
):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    candidate_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    token = "A" * 43
    design = _design("never-return-runtime-password")
    config = design["server_config"]
    manifest = {
        "manifest_version": 1,
        "tunnels": [{"name": "Prepared API tunnel", "design_sha256": "c" * 64}],
    }
    resolved = {
        "resolved": True,
        "local_role": "server",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "b" * 64,
        "tunnel_count": 1,
        "tunnels": [{
            "name": "Prepared API tunnel",
            "tunnel_id": "00000000-0000-4000-8000-000000000123",
            "local_role": "server",
            "design_sha256": "c" * 64,
            "config_sha256": "d" * 64,
            "node_count": len(config["nodes"]),
            "config": config,
        }],
    }
    verified = _verified_runtime_candidate("a" * 64, "b" * 64, config)
    verify_calls = []
    runtime_calls = []

    monkeypatch.setattr(
        main_module,
        "verify_prepared_core_multi_tunnel_candidate",
        lambda *args: verify_calls.append(args) or verified,
    )
    monkeypatch.setattr(main_module, "resolve_local_multi_tunnel_manifest", lambda *_args: resolved)

    def runtime(items, *, expected_waterwall_version, expected_binary_sha256):
        runtime_calls.append((items, expected_waterwall_version, expected_binary_sha256))
        return {
            "status": "startup_window_passed",
            "available": True,
            "runtime_validation_attempted": True,
            "runtime_validation_performed": True,
            "runtime_validation_passed": True,
            "waterwall_version": expected_waterwall_version,
            "core_build_fingerprint": {
                "algorithm": "sha256",
                "binary_sha256": expected_binary_sha256,
                "waterwall_version": expected_waterwall_version,
                "platform": {"system": "Linux", "machine": "x86_64", "python_platform": "linux"},
            },
            "tunnel_count": 1,
            "tunnels": [{"name": "Prepared API tunnel", "startup_status": "observed_in_combined_generation_startup"}],
        }

    monkeypatch.setattr(main_module, "validate_runtime_multi_tunnel", runtime)
    response = client.post(
        f"/api/core/tunnels/candidates/{candidate_id}/runtime-validate",
        json={"deployment_id": deployment_id, "manifest": manifest, "prepare_token": token},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["candidate"]["candidate_id"] == candidate_id
    assert payload["candidate"]["generation_id"] == verified["generation_id"]
    assert payload["runtime_validation_passed"] is True
    assert payload["runtime_validation_performed"] is True
    assert payload["runtime_validation_required"] is True
    assert payload["active_core_files_changed"] is False
    assert payload["core_service_changed"] is False
    assert payload["peer_contacted"] is False
    assert payload["commit_performed"] is False
    assert verify_calls == [
        (candidate_id, deployment_id, token),
        (candidate_id, deployment_id, token),
    ]
    assert runtime_calls[0][1:] == ("1.6.96", "9" * 64)
    assert runtime_calls[0][0][0]["config"] == config
    assert token not in response.text
    assert "never-return-runtime-password" not in response.text
    assert '"config":' not in response.text


def test_multi_tunnel_runtime_validation_api_rejects_manifest_drift_before_sandbox(
    monkeypatch, tmp_path
):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))
    candidate_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    design = _design("never-return-runtime-password")
    config = design["server_config"]
    verified = _verified_runtime_candidate("a" * 64, "b" * 64, config)
    verified_calls = []

    monkeypatch.setattr(
        main_module,
        "verify_prepared_core_multi_tunnel_candidate",
        lambda *args: verified_calls.append(args) or verified,
    )
    monkeypatch.setattr(
        main_module,
        "resolve_local_multi_tunnel_manifest",
        lambda *_args: {
            "manifest_sha256": "a" * 64,
            "generation_sha256": "0" * 64,
            "tunnel_count": 1,
            "tunnels": [{
                "name": "Prepared API tunnel",
                "tunnel_id": "00000000-0000-4000-8000-000000000123",
                "local_role": "server",
                "design_sha256": "c" * 64,
                "config_sha256": "d" * 64,
                "node_count": len(config["nodes"]),
                "config": config,
            }],
        },
    )
    monkeypatch.setattr(
        main_module,
        "validate_runtime_multi_tunnel",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("runtime must not run")),
    )
    response = client.post(
        f"/api/core/tunnels/candidates/{candidate_id}/runtime-validate",
        json={
            "deployment_id": deployment_id,
            "manifest": {
                "manifest_version": 1,
                "tunnels": [{"name": "Prepared API tunnel", "design_sha256": "c" * 64}],
            },
            "prepare_token": "A" * 43,
        },
    )

    assert response.status_code == 409
    assert len(verified_calls) == 1


def test_multi_tunnel_runtime_validation_api_rejects_candidate_changed_during_sandbox(
    monkeypatch, tmp_path
):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))
    candidate_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    design = _design("never-return-runtime-password")
    config = design["server_config"]
    manifest = {
        "manifest_version": 1,
        "tunnels": [{"name": "Prepared API tunnel", "design_sha256": "c" * 64}],
    }
    resolved = {
        "manifest_sha256": "a" * 64,
        "generation_sha256": "b" * 64,
        "tunnel_count": 1,
        "tunnels": [{
            "name": "Prepared API tunnel",
            "tunnel_id": "00000000-0000-4000-8000-000000000123",
            "local_role": "server",
            "design_sha256": "c" * 64,
            "config_sha256": "d" * 64,
            "node_count": len(config["nodes"]),
            "config": config,
        }],
    }
    before = _verified_runtime_candidate("a" * 64, "b" * 64, config)
    after = {**before, "waterwall_binary_sha256": "8" * 64}
    verify_calls = iter([before, after])
    monkeypatch.setattr(
        main_module,
        "verify_prepared_core_multi_tunnel_candidate",
        lambda *_args: next(verify_calls),
    )
    monkeypatch.setattr(main_module, "resolve_local_multi_tunnel_manifest", lambda *_args: resolved)
    monkeypatch.setattr(
        main_module,
        "validate_runtime_multi_tunnel",
        lambda *_args, **_kwargs: {
            "status": "startup_window_passed",
            "runtime_validation_performed": True,
            "runtime_validation_passed": True,
        },
    )

    response = client.post(
        f"/api/core/tunnels/candidates/{candidate_id}/runtime-validate",
        json={"deployment_id": deployment_id, "manifest": manifest, "prepare_token": "A" * 43},
    )

    assert response.status_code == 409
    assert "changed during runtime validation" in response.text


def test_multi_tunnel_runtime_validation_api_rejects_extra_fields(monkeypatch, tmp_path):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(
        main_module,
        "verify_prepared_core_multi_tunnel_candidate",
        lambda *_args: (_ for _ in ()).throw(AssertionError("invalid body must not verify candidate")),
    )
    response = client.post(
        "/api/core/tunnels/candidates/d85f5a46-f4e2-42d2-8d85-5f5c2a665c44/runtime-validate",
        json={
            "deployment_id": "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
            "manifest": {"manifest_version": 1, "tunnels": []},
            "prepare_token": "A" * 43,
            "skip_runtime_validation": True,
        },
    )
    assert response.status_code == 422




def test_two_host_multi_tunnel_runtime_validation_api_is_prepare_only_and_sanitized(monkeypatch, tmp_path):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    captured = []

    async def fake_validate(state_directory, identifier, *, timeout_seconds=20.0):
        captured.append((state_directory, identifier, timeout_seconds))
        return {
            "deployment_protocol_version": 2,
            "deployment_id": identifier,
            "state": "runtime_validated",
            "peers": [
                {"peer_type": "local", "runtime_validation": {"status": "passed"}},
                {"peer_type": "remote", "runtime_validation": {"status": "passed"}},
            ],
            "runtime_validation_required": True,
            "runtime_validation_performed": True,
            "runtime_validation_passed": True,
            "commit_performed": False,
        }

    monkeypatch.setattr(main_module, "validate_multi_tunnel_two_host_runtime", fake_validate)
    response = client.post(
        f"/api/core/multi-tunnel/deployments/{deployment_id}/runtime-validate",
        json={"timeout_seconds": 9},
    )
    assert response.status_code == 200
    assert response.json()["state"] == "runtime_validated"
    assert response.json()["runtime_validation_passed"] is True
    assert response.json()["commit_performed"] is False
    assert captured == [(tmp_path, deployment_id, 9.0)]

    invalid = client.post(
        f"/api/core/multi-tunnel/deployments/{deployment_id}/runtime-validate",
        json={"skip_runtime_validation": True},
    )
    assert invalid.status_code == 422


def test_two_host_multi_tunnel_runtime_validation_api_reports_incomplete_without_commit(
    monkeypatch, tmp_path
):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))

    async def fake_validate(*_args, **_kwargs):
        return {
            "deployment_protocol_version": 2,
            "deployment_id": "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
            "state": "runtime_validation_incomplete",
            "peers": [{"runtime_validation": {"status": "passed"}}, {"runtime_validation": {"status": "outcome_unknown"}}],
            "runtime_validation_required": True,
            "runtime_validation_performed": False,
            "runtime_validation_passed": False,
            "commit_performed": False,
        }

    monkeypatch.setattr(main_module, "validate_multi_tunnel_two_host_runtime", fake_validate)
    response = client.post(
        "/api/core/multi-tunnel/deployments/5a43a2e8-faf3-4312-9ee9-04b4ab676a12/runtime-validate",
        json={},
    )
    assert response.status_code == 502
    assert response.json()["state"] == "runtime_validation_incomplete"
    assert response.json()["commit_performed"] is False

