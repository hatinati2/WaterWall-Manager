from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

import waterwall_manager.main as main_module
from waterwall_manager.agents.deployment_coordinator import AgentPeerConnectionError
from waterwall_manager.main import app

client = TestClient(app)
PROFILE_ID = "d73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
REMOTE_MANAGER_ID = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
REMOTE_AGENT_ID = "c73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
REQUEST_ID = "a41cc101-1c9a-4f66-9a42-3de33af5a0bc"


@pytest.fixture(autouse=True)
def allow_api_tests_without_login():
    state = app.state._state
    had_previous_value = "_test_auth_bypass" in state
    previous_value = state.get("_test_auth_bypass")
    state["_test_auth_bypass"] = True
    try:
        yield
    finally:
        if had_previous_value:
            state["_test_auth_bypass"] = previous_value
        else:
            state.pop("_test_auth_bypass", None)


def _probe_result(*, digest: str = "a" * 64, version: str = "1.46.96") -> dict:
    platform = {"system": "Linux", "machine": "x86_64", "python_platform": "linux"}
    return {
        "status": "ready",
        "binary": {"path": "/private/manager-owned/Waterwall", "sha256": digest},
        "probe": {
            "status": "success",
            "version": version,
            "stdout": "private-probe-stdout-sentinel",
            "stderr": "",
        },
        "platform": platform,
        "capabilities": {
            "binary_fingerprint": "sha256_computed",
            "version_probe": "documented_and_probed",
        },
        "build_fingerprint": {
            "algorithm": "sha256",
            "sha256": digest,
            "version": version,
            "platform": platform,
        },
    }


def _profile():
    return SimpleNamespace(
        profile_id=PROFILE_ID,
        remote_manager_id=REMOTE_MANAGER_ID,
        remote_agent_id=REMOTE_AGENT_ID,
    )


def _setup(monkeypatch, *, remote_result=None, response_manager_id=REMOTE_MANAGER_ID):
    profile = _profile()
    monkeypatch.setattr(main_module.uuid, "uuid4", lambda: REQUEST_ID)
    monkeypatch.setattr(main_module, "_manager_state_directory", lambda: "/private/state")
    monkeypatch.setattr(
        main_module,
        "load_outbound_agent_peer_profile",
        lambda _state, profile_id: profile if profile_id == PROFILE_ID else (_ for _ in ()).throw(
            main_module.AgentPeerProfileError("not found")
        ),
    )
    local_result = _probe_result()
    monkeypatch.setattr(main_module, "probe_manager_owned_waterwall_binary", lambda: local_result)
    exchange = AsyncMock(return_value={
        "protocol_version": 1,
        "request_id": REQUEST_ID,
        "operation": "waterwall.runtime.probe",
        "manager_id": response_manager_id,
        "result": _probe_result() if remote_result is None else remote_result,
    })
    monkeypatch.setattr(main_module, "exchange_deployment_request", exchange)
    return exchange, local_result


def test_remote_probe_compares_both_fixed_managers_and_returns_only_safe_fingerprint(monkeypatch):
    exchange, _ = _setup(monkeypatch)

    response = client.post(f"/api/agents/outbound-peers/{PROFILE_ID}/runtime-probe")

    assert response.status_code == 200
    payload = response.json()
    assert payload["read_only"] is True
    assert payload["peer"] == {
        "profile_id": PROFILE_ID,
        "remote_manager_id": REMOTE_MANAGER_ID,
        "remote_agent_id": REMOTE_AGENT_ID,
    }
    assert payload["comparison"] == {
        "status": "identical_build_identity",
        "version_match": True,
        "binary_sha256_match": True,
        "platform_match": True,
        "exact_build_identity_match": True,
        "node_support": "unknown",
    }
    assert payload["local_core"]["node_support"] == "unknown"
    assert payload["remote_core"]["core_build_fingerprint"]["binary_sha256"] == "a" * 64
    assert "/private" not in response.text
    assert "private-probe-stdout-sentinel" not in response.text

    call = exchange.await_args
    assert call is not None
    profile, request = call.args
    assert profile.profile_id == PROFILE_ID
    assert request["protocol_version"] == 1
    assert request["operation"] == "waterwall.runtime.probe"
    assert request["args"] == {}
    assert request["expires_at"] - request["issued_at"] == 30
    assert request["request_id"] == REQUEST_ID
    assert set(request) == {
        "protocol_version", "request_id", "issued_at", "expires_at", "operation", "args",
    }


@pytest.mark.parametrize(
    ("remote_result", "expected_status", "expected_binary_match"),
    [
        (_probe_result(version="1.46.97"), "version_mismatch", False),
        (_probe_result(digest="b" * 64), "version_match", False),
    ],
)
def test_remote_probe_reports_version_and_per_host_binary_identity(
    monkeypatch, remote_result, expected_status, expected_binary_match,
):
    _setup(monkeypatch, remote_result=remote_result)

    response = client.post(f"/api/agents/outbound-peers/{PROFILE_ID}/runtime-probe")

    assert response.status_code == 200
    assert response.json()["comparison"]["status"] == expected_status
    assert response.json()["comparison"]["version_match"] is (expected_status == "version_match")
    assert response.json()["comparison"]["binary_sha256_match"] is expected_binary_match
    assert response.json()["comparison"]["exact_build_identity_match"] is False
    assert response.json()["comparison"]["node_support"] == "unknown"


def test_remote_probe_does_not_trust_a_different_manager_identity(monkeypatch):
    _setup(monkeypatch, response_manager_id="00000000-0000-4000-8000-000000000001")

    response = client.post(f"/api/agents/outbound-peers/{PROFILE_ID}/runtime-probe")

    assert response.status_code == 502
    assert "identity" in response.json()["detail"].lower()


def test_remote_probe_rejects_unexpected_response_fields(monkeypatch):
    exchange, _ = _setup(monkeypatch)
    exchange.return_value["unexpected"] = "value"

    response = client.post(f"/api/agents/outbound-peers/{PROFILE_ID}/runtime-probe")

    assert response.status_code == 502


def test_remote_probe_marks_missing_remote_core_as_not_comparable(monkeypatch):
    _setup(monkeypatch, remote_result={"status": "not_found", "binary": {"configured_or_candidate_path": "/secret"}})

    response = client.post(f"/api/agents/outbound-peers/{PROFILE_ID}/runtime-probe")

    assert response.status_code == 200
    payload = response.json()
    assert payload["remote_core"]["status"] == "unavailable"
    assert payload["comparison"]["status"] == "not_comparable"
    assert "/secret" not in response.text


def test_remote_probe_returns_gateway_error_when_mtls_exchange_fails(monkeypatch):
    exchange, _ = _setup(monkeypatch)
    exchange.side_effect = AgentPeerConnectionError("private connection detail")

    response = client.post(f"/api/agents/outbound-peers/{PROFILE_ID}/runtime-probe")

    assert response.status_code == 502
    assert "private connection detail" not in response.text


def test_remote_probe_returns_not_found_for_unknown_fixed_profile(monkeypatch):
    monkeypatch.setattr(main_module, "_manager_state_directory", lambda: "/private/state")
    monkeypatch.setattr(
        main_module,
        "load_outbound_agent_peer_profile",
        lambda *_args: (_ for _ in ()).throw(main_module.AgentPeerProfileError("private storage detail")),
    )

    response = client.post(f"/api/agents/outbound-peers/{PROFILE_ID}/runtime-probe")

    assert response.status_code == 404
    assert "private storage detail" not in response.text


def test_remote_probe_does_not_claim_node_support_even_when_builds_match(monkeypatch):
    _setup(monkeypatch)

    response = client.post(f"/api/agents/outbound-peers/{PROFILE_ID}/runtime-probe")

    assert response.status_code == 200
    assert response.json()["comparison"]["node_support"] == "unknown"
    assert any("do not prove" in item for item in response.json()["limitations"])
