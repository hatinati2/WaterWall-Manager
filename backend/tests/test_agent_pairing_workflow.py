from __future__ import annotations

import json
import stat
import uuid
from pathlib import Path

from waterwall_manager.agent_pairing import (
    accept_pairing_request,
    create_connection_response_bundle,
    create_invitation_bundle,
    create_pairing_request,
    grant_incoming_pairing_role,
    import_connection_response_bundle,
)
from waterwall_manager.agents.registry import (
    approve_agent,
    has_agent_deployment_permission,
)


def _private_state(path: Path) -> Path:
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def test_two_panel_pairing_round_trip_keeps_private_key_local(tmp_path, monkeypatch):
    origin_state = _private_state(tmp_path / "origin")
    receiving_state = _private_state(tmp_path / "receiving")
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {"action": "enable-start"}},
    )

    invitation = create_invitation_bundle(
        receiving_state,
        ttl_seconds=600,
        listen_host="0.0.0.0",
        listen_port=24786,
        advertised_host="192.0.2.90",
        endpoint_role="server",
    )
    assert invitation["format"] == "waterwall-manager-invitation"
    assert stat.S_IMODE((receiving_state / "agent-listener.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((receiving_state / "agent-pairing").stat().st_mode) == 0o700

    request_bundle = create_pairing_request(
        origin_state,
        invitation_bundle_text=json.dumps(invitation),
        display_name="iran-vps",
    )
    assert request_bundle["format"] == "waterwall-manager-pairing-request"
    local_key_path = origin_state / "agent-identity" / "agent-key.pem"
    local_private_key = local_key_path.read_bytes()
    assert stat.S_IMODE(local_key_path.stat().st_mode) == 0o600
    assert "PRIVATE KEY" not in json.dumps(request_bundle)

    # The outer signature also covers the deployment role and listener
    # address, so editing either field must fail before consuming the invite.
    for field, altered in (
        ("endpoint_role", "client"),
        ("listener", {"host": "192.0.2.91", "port": 24786, "server_name": "192.0.2.91"}),
    ):
        altered_bundle = dict(request_bundle)
        altered_bundle[field] = altered
        try:
            accept_pairing_request(
                receiving_state,
                request_bundle_text=json.dumps(altered_bundle),
            )
        except ValueError as exc:
            assert "modified" in str(exc).lower()
        else:
            raise AssertionError(f"Tampered {field} was accepted")

    accepted = accept_pairing_request(
        receiving_state,
        request_bundle_text=json.dumps(request_bundle),
    )
    assert accepted["status"] == "pending_approval"
    assert accepted["endpoint_role"] == "server"

    approved = approve_agent(receiving_state / "agents.sqlite3", accepted["agent_id"])
    assert approved.status == "approved"
    assert grant_incoming_pairing_role(
        receiving_state,
        agent_id=accepted["agent_id"],
    ) == "server"
    assert has_agent_deployment_permission(
        receiving_state / "agents.sqlite3",
        accepted["agent_id"],
        "server",
    )

    response_bundle = create_connection_response_bundle(
        receiving_state,
        agent_id=accepted["agent_id"],
    )
    response_text = json.dumps(response_bundle)

    # A response from a different Manager must not be accepted, even when it
    # carries a certificate that is otherwise internally consistent.
    wrong_manager_response = dict(response_bundle)
    wrong_manager_response["manager_id"] = str(uuid.uuid4())
    try:
        import_connection_response_bundle(
            origin_state,
            response_bundle_text=json.dumps(wrong_manager_response),
        )
    except ValueError as exc:
        assert "does not match" in str(exc).lower()
    else:
        raise AssertionError("A response from a different Manager was accepted")
    assert response_bundle["format"] == "waterwall-manager-pairing-response"
    assert "PRIVATE KEY" not in response_text
    assert "-----BEGIN CERTIFICATE-----" in response_bundle["certificate_pem"]
    assert "-----BEGIN CERTIFICATE-----" in response_bundle["server_ca_pem"]

    imported = import_connection_response_bundle(
        origin_state,
        response_bundle_text=response_text,
    )
    assert imported["status"] == "connected"
    assert imported["endpoint"] == {
        "host": "192.0.2.90",
        "port": 24786,
        "server_name": "192.0.2.90",
    }
    assert imported["endpoint_role"] == "server"
    assert local_key_path.read_bytes() == local_private_key
    assert not (receiving_state / "agent-identity" / "agent-key.pem").exists()


def test_pairing_request_cannot_be_accepted_by_the_wrong_manager(tmp_path, monkeypatch):
    origin_state = _private_state(tmp_path / "origin")
    receiving_state = _private_state(tmp_path / "receiving")
    other_state = _private_state(tmp_path / "other")
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {}},
    )

    invitation = create_invitation_bundle(
        receiving_state,
        ttl_seconds=600,
        listen_host="0.0.0.0",
        listen_port=24786,
        advertised_host="192.0.2.90",
        endpoint_role="server",
    )
    request_bundle = create_pairing_request(
        origin_state,
        invitation_bundle_text=json.dumps(invitation),
        display_name="origin-vps",
    )
    try:
        accept_pairing_request(other_state, request_bundle_text=json.dumps(request_bundle))
    except ValueError as exc:
        assert "different Manager" in str(exc)
    else:
        raise AssertionError("A request for another Manager was accepted")


def test_pairing_rejects_tampered_signature(tmp_path, monkeypatch):
    origin_state = _private_state(tmp_path / "origin")
    receiving_state = _private_state(tmp_path / "receiving")
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {}},
    )
    invitation = create_invitation_bundle(
        receiving_state,
        ttl_seconds=600,
        listen_host="0.0.0.0",
        listen_port=24786,
        advertised_host="192.0.2.90",
        endpoint_role="server",
    )
    request_bundle = create_pairing_request(
        origin_state,
        invitation_bundle_text=json.dumps(invitation),
        display_name="origin-vps",
    )
    request_bundle["request"]["proof_signature"] = "A" * 86
    try:
        accept_pairing_request(receiving_state, request_bundle_text=json.dumps(request_bundle))
    except ValueError as exc:
        assert "signature" in str(exc).lower()
    else:
        raise AssertionError("A request with a tampered Ed25519 proof was accepted")
