from __future__ import annotations

import json

import pytest

from waterwall_manager.agents import dispatch
from waterwall_manager.agents.dispatch import (
    MAX_AGENT_RESPONSE_BYTES,
    AgentDispatchError,
    dispatch_authenticated_agent_request,
)
from waterwall_manager.agents.protocol import AgentProtocolError, parse_agent_request
from waterwall_manager.agents.registry import AgentPeer
from waterwall_manager.agents.transport import AuthenticatedAgentRequest

NOW = 1_800_000_000
REQUEST_ID = "a41cc101-1c9a-4f66-9a42-3de33af5a0bc"
UNIT = "waterwall-manager-core.service"
PEER = AgentPeer(
    agent_id="6e92cc72-8398-4f29-80ad-0b448f3dc244",
    manager_id="2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30",
    fingerprint="sha256:" + "a" * 64,
    display_name="test-peer",
    status="approved",
    created_at=NOW,
    approved_at=NOW,
    revoked_at=None,
)
SERVICE = {
    "unit": UNIT,
    "inspection_status": "read",
    "control_group": "/system.slice/waterwall-manager-core.service",
    "config_path": "/etc/waterwall-manager-core/core.json",
}


def make_request(operation: str, args: dict[str, object] | None = None):
    payload = {
        "protocol_version": 1,
        "request_id": REQUEST_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": operation,
        "args": args or {},
    }
    return parse_agent_request(json.dumps(payload).encode(), now_epoch=NOW)


def dispatch_request(request):
    authenticated = AuthenticatedAgentRequest(peer=PEER, request=request)
    return dispatch_authenticated_agent_request(authenticated)


def test_dispatch_agent_ping_returns_protocol_envelope() -> None:
    response = dispatch_request(make_request("agent.ping"))

    assert response == {
        "protocol_version": 1,
        "request_id": REQUEST_ID,
        "operation": "agent.ping",
        "result": {
            "status": "ok",
            "available": True,
            "read_only": True,
            "protocol_version": 1,
        },
    }


@pytest.mark.parametrize(
    ("operation", "dependency", "expected"),
    [
        ("host.metrics.read", "collect_host_metrics", {"status": "partial"}),
        ("waterwall.runtime.probe", "probe_manager_owned_waterwall_binary", {"status": "not_found"}),
        ("waterwall.services.discover", "discover_manager_core_service", {"status": "not_found"}),
    ],
)
def test_dispatches_host_read_only_operations(monkeypatch, operation, dependency, expected) -> None:
    monkeypatch.setattr(dispatch, dependency, lambda: expected)

    response = dispatch_request(make_request(operation))

    assert response["operation"] == operation
    assert response["result"] == expected


def test_dispatches_service_config_inspection_only_after_discovery(monkeypatch) -> None:
    monkeypatch.setattr(
        dispatch,
        "discover_manager_core_service",
        lambda: {"services": [SERVICE]},
    )
    inspected: list[dict] = []
    monkeypatch.setattr(
        dispatch,
        "inspect_service_config",
        lambda service: inspected.append(service) or {"available": True, "secrets_redacted": True},
    )

    response = dispatch_request(
        make_request("waterwall.service.config.inspect", {"unit": UNIT})
    )

    assert inspected == [SERVICE]
    assert response["result"] == {"available": True, "secrets_redacted": True}


def test_dispatches_service_metrics_using_discovered_cgroup_only(monkeypatch) -> None:
    monkeypatch.setattr(
        dispatch,
        "discover_manager_core_service",
        lambda: {"services": [SERVICE]},
    )
    seen: list[str | None] = []
    monkeypatch.setattr(
        dispatch,
        "collect_service_cgroup_metrics",
        lambda control_group: seen.append(control_group) or {"status": "complete"},
    )

    response = dispatch_request(
        make_request("waterwall.service.metrics.read", {"unit": UNIT})
    )

    assert seen == [SERVICE["control_group"]]
    assert response["result"] == {"status": "complete"}


def test_dispatches_service_port_observation_from_redacted_config(monkeypatch) -> None:
    monkeypatch.setattr(
        dispatch,
        "discover_manager_core_service",
        lambda: {"services": [SERVICE]},
    )
    config_report = {"unit": UNIT, "available": True, "secrets_redacted": True}
    monkeypatch.setattr(dispatch, "inspect_service_config", lambda service: config_report)
    observed: list[dict] = []
    monkeypatch.setattr(
        dispatch,
        "observe_listener_ports",
        lambda report: observed.append(report) or {"status": "complete", "listeners": []},
    )

    response = dispatch_request(
        make_request("waterwall.service.ports.observe", {"unit": UNIT})
    )

    assert observed == [config_report]
    assert response["result"]["status"] == "complete"


@pytest.mark.parametrize(
    "services",
    [
        [],
        [{"unit": UNIT, "inspection_status": "denied", "control_group": "/unsafe"}],
        [{"unit": "other.service", "inspection_status": "read", "control_group": "/other"}],
    ],
)
def test_unit_scoped_operations_fail_closed_when_service_is_not_discovered(
    monkeypatch, services
) -> None:
    monkeypatch.setattr(
        dispatch,
        "discover_manager_core_service",
        lambda: {"services": services},
    )

    with pytest.raises(AgentDispatchError, match="not discovered"):
        dispatch_request(
            make_request("waterwall.service.metrics.read", {"unit": UNIT})
        )


def test_rejects_unavailable_discovery_response(monkeypatch) -> None:
    monkeypatch.setattr(
        dispatch,
        "discover_manager_core_service",
        lambda: {"status": "unavailable"},
    )

    with pytest.raises(AgentDispatchError, match="discovery is unavailable"):
        dispatch_request(
            make_request("waterwall.service.config.inspect", {"unit": UNIT})
        )


def test_rejects_oversized_operation_result(monkeypatch) -> None:
    monkeypatch.setattr(
        dispatch,
        "collect_host_metrics",
        lambda: {"large": "x" * MAX_AGENT_RESPONSE_BYTES},
    )

    with pytest.raises(AgentDispatchError, match="exceeds the protocol limit"):
        dispatch_request(make_request("host.metrics.read"))


def test_does_not_expose_raw_paths_or_commands_in_dispatch_inputs() -> None:
    with pytest.raises(AgentProtocolError):
        make_request(
            "waterwall.service.metrics.read",
            {"unit": UNIT, "control_group": "/system.slice/other.service"},
        )


def test_rejects_raw_request_without_transport_authentication() -> None:
    with pytest.raises(AgentDispatchError, match="authenticated Agent request"):
        dispatch_authenticated_agent_request(make_request("agent.ping"))


def test_rejects_non_approved_peer() -> None:
    pending_peer = AgentPeer(
        agent_id=PEER.agent_id,
        manager_id=PEER.manager_id,
        fingerprint=PEER.fingerprint,
        display_name=PEER.display_name,
        status="pending_approval",
        created_at=NOW,
        approved_at=None,
        revoked_at=None,
    )
    authenticated = AuthenticatedAgentRequest(
        peer=pending_peer,
        request=make_request("agent.ping"),
    )

    with pytest.raises(AgentDispatchError, match="not approved"):
        dispatch_authenticated_agent_request(authenticated)


def test_multi_tunnel_cancel_checks_nested_manager_owned_role_before_discard(
    monkeypatch,
) -> None:
    import waterwall_manager.agents.registry as registry
    from waterwall_manager import core_lifecycle
    from waterwall_manager.agents.deployment_protocol import parse_multi_tunnel_deployment_request
    from waterwall_manager.agents.transport import AuthenticatedAgentMultiTunnelDeploymentRequest

    deployment_id = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    candidate_id = "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    generation_id = "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30"
    manifest_sha256 = "a" * 64
    generation_sha256 = "b" * 64
    payload = {
        "deployment_protocol_version": 2,
        "request_id": "c41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": deployment_id,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.multi_tunnel.prepare.cancel",
        "candidate_id": candidate_id,
        "generation_id": generation_id,
        "local_role": "client",
        "manifest_sha256": manifest_sha256,
        "generation_sha256": generation_sha256,
        "prepare_token": "C" * 43,
    }
    request = parse_multi_tunnel_deployment_request(
        json.dumps(payload).encode(),
        now_epoch=NOW,
    )
    authenticated = AuthenticatedAgentMultiTunnelDeploymentRequest(
        peer=PEER,
        request=request,
    )
    monkeypatch.setattr(
        registry,
        "get_or_create_manager_id",
        lambda _database: PEER.manager_id,
    )
    monkeypatch.setattr(
        registry,
        "has_agent_deployment_permission",
        lambda _database, _agent_id, local_role: local_role == "client",
    )
    monkeypatch.setattr(
        core_lifecycle,
        "get_core_status",
        lambda: {
            "installed": True,
            "ownership": "manager_owned",
            "service": {
                "staged_multi_tunnel_candidate": {
                    "available": True,
                    "expired": False,
                    "cleanup_pending": False,
                    "candidate_id": candidate_id,
                    "deployment_id": deployment_id,
                    "generation_id": generation_id,
                    "local_role": "server",
                    "tunnel_count": 2,
                    "manifest_sha256": manifest_sha256,
                    "generation_sha256": generation_sha256,
                },
            },
        },
    )
    discard_calls: list[tuple[str, str, str]] = []
    monkeypatch.setattr(
        core_lifecycle,
        "discard_prepared_core_multi_tunnel_candidate",
        lambda candidate, deployment, token: discard_calls.append(
            (candidate, deployment, token)
        ) or {
            "candidate_id": candidate,
            "deployment_id": deployment,
            "generation_id": generation_id,
            "local_role": "server",
            "manifest_sha256": manifest_sha256,
            "generation_sha256": generation_sha256,
            "discarded": True,
            "already_discarded": False,
        },
    )

    with pytest.raises(AgentDispatchError, match="exact staged multi-tunnel generation"):
        dispatch.dispatch_authenticated_agent_multi_tunnel_deployment_request(
            authenticated,
            database_path="/unused/agents.sqlite3",
        )

    assert discard_calls == []
