"""Dispatch authenticated Agent protocol v1 requests to bounded local read-only inspectors.

This module deliberately has no generic command, path, environment, or service
lifecycle interface. Network callers must authenticate the TLS peer and enforce
request replay protection before invoking the dispatcher.
"""
from __future__ import annotations

import json
from typing import Any

from waterwall_manager.agents.deployment_protocol import (
    ApplyPreparedDeploymentRequest,
    CancelPreparedDeploymentRequest,
    CancelPreparedMultiTunnelDeploymentRequest,
    PrepareDeploymentRequest,
    PrepareMultiTunnelDeploymentRequest,
    ValidatePreparedMultiTunnelDeploymentRequest,
    validate_prepared_deployment_receipt,
    validate_prepared_multi_tunnel_deployment_receipt,
)
from waterwall_manager.agents.protocol import (
    PROTOCOL_VERSION,
    AgentPingRequest,
    AgentRequest,
    HostMetricsReadRequest,
    WaterwallRuntimeProbeRequest,
    WaterwallServiceConfigInspectRequest,
    WaterwallServiceMetricsReadRequest,
    WaterwallServicePortsObserveRequest,
    WaterwallServicesDiscoverRequest,
)
from waterwall_manager.agents.registry import AgentRegistryError
from waterwall_manager.agents.transport import (
    AuthenticatedAgentDeploymentRequest,
    AuthenticatedAgentMultiTunnelDeploymentRequest,
    AuthenticatedAgentRequest,
)
from waterwall_manager.config_inspector import inspect_service_config
from waterwall_manager.host_metrics import collect_host_metrics
from waterwall_manager.port_observer import observe_listener_ports
from waterwall_manager.runtime_probe import probe_manager_owned_waterwall_binary
from waterwall_manager.service_cgroup_metrics import collect_service_cgroup_metrics
from waterwall_manager.service_discovery import discover_manager_core_service

MAX_AGENT_RESPONSE_BYTES = 256 * 1024


class AgentDispatchError(ValueError):
    """Raised when an Agent operation cannot be safely dispatched."""


def _discovered_service(unit: str) -> dict[str, Any]:
    """Resolve a caller-selected unit only from the bounded WaterWall discovery result."""
    discovery = discover_manager_core_service()
    services = discovery.get("services") if isinstance(discovery, dict) else None
    if not isinstance(services, list):
        raise AgentDispatchError("WaterWall service discovery is unavailable.")

    service = next(
        (
            item
            for item in services
            if isinstance(item, dict)
            and item.get("unit") == unit
            and item.get("inspection_status") == "read"
        ),
        None,
    )
    if service is None:
        raise AgentDispatchError("The requested WaterWall service was not discovered.")
    return service


def _check_response_size(response: dict[str, Any]) -> None:
    """Fail closed when a local result cannot fit in the protocol response budget."""
    try:
        encoded = json.dumps(
            response,
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise AgentDispatchError("The read-only operation produced an invalid response.") from None

    if len(encoded) > MAX_AGENT_RESPONSE_BYTES:
        raise AgentDispatchError("The read-only operation response exceeds the protocol limit.")


def dispatch_authenticated_agent_request(
    authenticated: AuthenticatedAgentRequest,
) -> dict[str, Any]:
    """Dispatch one request returned by the certificate/replay-checking transport.

    Requiring the transport result keeps raw parsed requests out of this boundary.
    All unit-scoped operations resolve the unit through local WaterWall service
    discovery; request data is never interpreted as a path or command.
    """
    if not isinstance(authenticated, AuthenticatedAgentRequest):
        raise AgentDispatchError("An authenticated Agent request is required.")
    if authenticated.peer.status != "approved":
        raise AgentDispatchError("The Agent peer is not approved.")

    request: AgentRequest = authenticated.request
    if isinstance(request, AgentPingRequest):
        result: dict[str, Any] = {
            "status": "ok",
            "available": True,
            "read_only": True,
            "protocol_version": PROTOCOL_VERSION,
        }
    elif isinstance(request, HostMetricsReadRequest):
        result = collect_host_metrics()
    elif isinstance(request, WaterwallRuntimeProbeRequest):
        result = probe_manager_owned_waterwall_binary()
    elif isinstance(request, WaterwallServicesDiscoverRequest):
        result = discover_manager_core_service()
    elif isinstance(request, WaterwallServiceConfigInspectRequest):
        service = _discovered_service(request.args.unit)
        result = inspect_service_config(service)
    elif isinstance(request, WaterwallServiceMetricsReadRequest):
        service = _discovered_service(request.args.unit)
        result = collect_service_cgroup_metrics(service.get("control_group"))
    elif isinstance(request, WaterwallServicePortsObserveRequest):
        service = _discovered_service(request.args.unit)
        config_report = inspect_service_config(service)
        result = observe_listener_ports(config_report)
    else:
        raise AgentDispatchError("The Agent operation is not supported.")

    response = {
        "protocol_version": PROTOCOL_VERSION,
        "request_id": request.request_id,
        "operation": request.operation,
        "result": result,
    }
    _check_response_size(response)
    return response



def dispatch_authenticated_agent_deployment_request(
    authenticated: AuthenticatedAgentDeploymentRequest,
    *,
    database_path: str,
) -> dict[str, Any]:
    """Dispatch only the explicit owner-bound deployment capabilities for this approved peer.

    Local preparation is delegated to the same Manager panel validation path,
    which rebuilds both graphs and stages only this Manager's selected role.
    Every write is bound to the peer's exact local role, deployment UUID, candidate UUID
    and one-time prepare capability. No arbitrary path, shell or host-wide discovery exists.
    """
    if not isinstance(authenticated, AuthenticatedAgentDeploymentRequest):
        raise AgentDispatchError("An authenticated Agent deployment request is required.")
    if authenticated.peer.status != "approved":
        raise AgentDispatchError("The Agent peer is not approved.")

    from waterwall_manager.agents.registry import (
        get_or_create_manager_id,
        has_agent_deployment_permission,
    )

    try:
        manager_id = get_or_create_manager_id(database_path)
        if isinstance(authenticated.request, (PrepareDeploymentRequest, ApplyPreparedDeploymentRequest)):
            permitted = has_agent_deployment_permission(
                database_path,
                authenticated.peer.agent_id,
                authenticated.request.local_role,
            )
        else:
            permitted = (
                has_agent_deployment_permission(database_path, authenticated.peer.agent_id, "client")
                or has_agent_deployment_permission(database_path, authenticated.peer.agent_id, "server")
            )
    except AgentRegistryError:
        raise AgentDispatchError("Agent deployment authorization is unavailable.") from None
    if not permitted:
        raise AgentDispatchError("This Agent is not explicitly authorized for this local endpoint role.")

    request = authenticated.request
    if isinstance(request, PrepareDeploymentRequest):
        from fastapi import HTTPException

        from waterwall_manager.main import manager_core_prepare_config

        try:
            staged = manager_core_prepare_config({
                "deployment_id": request.deployment_id,
                "role": request.local_role,
                "topology": request.topology.model_dump(mode="json"),
                "skip_runtime_validation": request.skip_runtime_validation,
            })
        except HTTPException:
            raise AgentDispatchError("The local Manager rejected deployment preparation.") from None

        if not isinstance(staged, dict) or staged.get("prepared") is not True:
            raise AgentDispatchError("The local Manager did not return a verified prepared candidate.")
        receipt_payload = {
            "deployment_protocol_version": 1,
            "request_id": request.request_id,
            "deployment_id": request.deployment_id,
            "candidate_id": staged.get("candidate_id"),
            "operation": "waterwall.config.prepared",
            "local_role": request.local_role,
            "topology_sha256": staged.get("topology_sha256"),
            "config_sha256": staged.get("config_sha256"),
            "nodes_sha256": staged.get("nodes_sha256"),
            "waterwall_version": staged.get("waterwall_version"),
            "prepare_token": staged.get("prepare_token"),
            "prepared_at": staged.get("prepared_at"),
            "expires_at": staged.get("expires_at"),
        }
        try:
            receipt = validate_prepared_deployment_receipt(receipt_payload)
        except ValueError:
            raise AgentDispatchError("The local prepared candidate receipt failed validation.") from None
        response = {
            "deployment_protocol_version": 1,
            "manager_id": manager_id,
            "request_id": request.request_id,
            "operation": "waterwall.config.prepared",
            "receipt": receipt.model_dump(mode="json"),
        }
    elif isinstance(request, CancelPreparedDeploymentRequest):
        from waterwall_manager.core_lifecycle import (
            CoreLifecycleError,
            discard_prepared_core_config,
        )

        try:
            discarded = discard_prepared_core_config(
                request.candidate_id,
                request.deployment_id,
                request.prepare_token,
            )
        except CoreLifecycleError:
            raise AgentDispatchError("The local Manager rejected candidate cancellation.") from None
        if (
            discarded.get("discarded") is not True
            or discarded.get("candidate_id") != request.candidate_id
            or discarded.get("deployment_id") != request.deployment_id
        ):
            raise AgentDispatchError("The local Manager returned an invalid cancellation receipt.")
        response = {
            "deployment_protocol_version": 1,
            "manager_id": manager_id,
            "request_id": request.request_id,
            "operation": "waterwall.config.prepare.cancelled",
            "deployment_id": request.deployment_id,
            "candidate_id": request.candidate_id,
            "cancelled": True,
        }
    elif isinstance(request, ApplyPreparedDeploymentRequest):
        from waterwall_manager.core_lifecycle import (
            CoreLifecycleError,
            activate_core_config_deployment,
            commit_prepared_core_config,
            probe_core_config_deployment_health,
            rollback_core_config_deployment,
            verify_core_config_deployment,
        )

        operations = {
            "waterwall.config.commit": (commit_prepared_core_config, "waterwall.config.committed"),
            "waterwall.config.verify": (verify_core_config_deployment, "waterwall.config.verified"),
            "waterwall.config.activate": (activate_core_config_deployment, "waterwall.config.activated"),
            "waterwall.config.health": (probe_core_config_deployment_health, "waterwall.config.healthy"),
            "waterwall.config.rollback": (rollback_core_config_deployment, "waterwall.config.rolled_back"),
        }
        operation, response_operation = operations[request.operation]
        try:
            applied = operation(
                request.candidate_id,
                request.deployment_id,
                request.local_role,
                request.prepare_token,
            )
        except CoreLifecycleError:
            raise AgentDispatchError("The exact Manager-owned deployment operation was rejected.") from None
        response = {
            "deployment_protocol_version": 1,
            "manager_id": manager_id,
            "request_id": request.request_id,
            "operation": response_operation,
            "deployment_id": request.deployment_id,
            "candidate_id": request.candidate_id,
            "local_role": request.local_role,
            "result": applied,
        }
    else:
        raise AgentDispatchError("The Agent deployment operation is not supported.")

    _check_response_size(response)
    return response


def dispatch_authenticated_agent_multi_tunnel_deployment_request(
    authenticated: AuthenticatedAgentMultiTunnelDeploymentRequest,
    *,
    database_path: str,
) -> dict[str, Any]:
    """Dispatch only role-granted v2 prepare/cancel capabilities for local multi-tunnel candidates."""
    if not isinstance(authenticated, AuthenticatedAgentMultiTunnelDeploymentRequest):
        raise AgentDispatchError("An authenticated Agent multi-tunnel request is required.")
    if authenticated.peer.status != "approved":
        raise AgentDispatchError("The Agent peer is not approved.")

    from waterwall_manager.agents.registry import (
        get_or_create_manager_id,
        has_agent_deployment_permission,
    )

    request = authenticated.request
    try:
        manager_id = get_or_create_manager_id(database_path)
        permitted = has_agent_deployment_permission(
            database_path,
            authenticated.peer.agent_id,
            request.local_role,
        )
    except AgentRegistryError:
        raise AgentDispatchError("Agent deployment authorization is unavailable.") from None
    if not permitted:
        raise AgentDispatchError("This Agent is not explicitly authorized for this local endpoint role.")

    if isinstance(request, PrepareMultiTunnelDeploymentRequest):
        from fastapi import HTTPException

        from waterwall_manager.main import manager_core_tunnels_prepare

        try:
            staged = manager_core_tunnels_prepare(
                {
                    "deployment_id": request.deployment_id,
                    "manifest": request.manifest.model_dump(mode="json"),
                    "local_role": request.local_role,
                }
            )
        except HTTPException:
            raise AgentDispatchError("The local Manager rejected multi-tunnel preparation.") from None

        candidate = staged.get("candidate") if isinstance(staged, dict) else None
        if not isinstance(candidate, dict) or staged.get("prepared") is not True:
            raise AgentDispatchError("The local Manager did not return a prepared multi-tunnel candidate.")
        receipt_payload = {
            "deployment_protocol_version": 2,
            "request_id": request.request_id,
            "deployment_id": request.deployment_id,
            "candidate_id": candidate.get("candidate_id"),
            "generation_id": candidate.get("generation_id"),
            "operation": "waterwall.multi_tunnel.prepared",
            "local_role": request.local_role,
            "manifest_sha256": candidate.get("manifest_sha256"),
            "generation_sha256": candidate.get("generation_sha256"),
            "core_config_sha256": candidate.get("core_config_sha256"),
            "tunnel_count": candidate.get("tunnel_count"),
            "waterwall_version": candidate.get("waterwall_version"),
            "waterwall_binary_sha256": candidate.get("waterwall_binary_sha256"),
            "prepare_token": candidate.get("prepare_token"),
            "prepared_at": candidate.get("prepared_at"),
            "expires_at": candidate.get("expires_at"),
        }
        try:
            receipt = validate_prepared_multi_tunnel_deployment_receipt(receipt_payload)
        except ValueError:
            raise AgentDispatchError("The local multi-tunnel prepared receipt failed validation.") from None
        response = {
            "deployment_protocol_version": 2,
            "manager_id": manager_id,
            "request_id": request.request_id,
            "operation": "waterwall.multi_tunnel.prepared",
            "receipt": receipt.model_dump(mode="json"),
            "runtime_validation_required": True,
            "runtime_validation_performed": False,
        }
    elif isinstance(request, ValidatePreparedMultiTunnelDeploymentRequest):
        from fastapi import HTTPException

        from waterwall_manager.main import manager_core_multi_tunnel_candidate_runtime_validate

        try:
            validated = manager_core_multi_tunnel_candidate_runtime_validate(
                request.candidate_id,
                {
                    "deployment_id": request.deployment_id,
                    "manifest": request.manifest.model_dump(mode="json"),
                    "prepare_token": request.prepare_token,
                },
            )
        except HTTPException:
            raise AgentDispatchError("The local Manager rejected multi-tunnel runtime validation.") from None
        candidate = validated.get("candidate") if isinstance(validated, dict) else None
        runtime = validated.get("runtime_validation") if isinstance(validated, dict) else None
        if (
            not isinstance(candidate, dict)
            or not isinstance(runtime, dict)
            or validated.get("deployment_protocol_version") != 2
            or validated.get("runtime_validation_required") is not True
            or candidate.get("candidate_id") != request.candidate_id
            or candidate.get("deployment_id") != request.deployment_id
            or candidate.get("generation_id") != request.generation_id
            or candidate.get("local_role") != request.local_role
            or candidate.get("manifest_sha256") != request.manifest_sha256
            or candidate.get("generation_sha256") != request.generation_sha256
            or validated.get("commit_performed") is not False
            or validated.get("active_core_files_changed") is not False
            or validated.get("core_service_changed") is not False
            or validated.get("peer_contacted") is not False
        ):
            raise AgentDispatchError("The local Manager returned a runtime result for a different multi-tunnel generation.")
        response = {
            "deployment_protocol_version": 2,
            "manager_id": manager_id,
            "request_id": request.request_id,
            "operation": "waterwall.multi_tunnel.runtime.validated",
            "deployment_id": request.deployment_id,
            "candidate": candidate,
            "runtime_validation": runtime,
            "runtime_validation_required": True,
            "runtime_validation_performed": validated.get("runtime_validation_performed") is True,
            "runtime_validation_passed": validated.get("runtime_validation_passed") is True,
            "commit_performed": False,
        }
    elif isinstance(request, CancelPreparedMultiTunnelDeploymentRequest):
        from waterwall_manager.core_lifecycle import (
            CoreLifecycleError,
            discard_prepared_core_multi_tunnel_candidate,
            get_core_status,
        )

        try:
            status = get_core_status()
        except CoreLifecycleError:
            raise AgentDispatchError("The local multi-tunnel candidate status is unavailable.") from None
        staged = status.get("staged_multi_tunnel_candidate") if isinstance(status, dict) else None
        if (
            isinstance(staged, dict)
            and staged.get("candidate_id") is not None
            and (
                staged.get("candidate_id") != request.candidate_id
                or staged.get("deployment_id") != request.deployment_id
                or staged.get("generation_id") != request.generation_id
                or staged.get("local_role") != request.local_role
                or staged.get("manifest_sha256") != request.manifest_sha256
                or staged.get("generation_sha256") != request.generation_sha256
            )
        ):
            raise AgentDispatchError("The cancellation request does not match the exact staged multi-tunnel generation.")
        # With no active candidate, the root helper may still accept an exact
        # cancellation tombstone after a lost response. It rechecks candidate,
        # deployment and the one-time token before returning the original digests.
        try:
            discarded = discard_prepared_core_multi_tunnel_candidate(
                request.candidate_id,
                request.deployment_id,
                request.prepare_token,
            )
        except CoreLifecycleError:
            raise AgentDispatchError("The local Manager rejected multi-tunnel candidate cancellation.") from None
        if (
            not isinstance(discarded, dict)
            or discarded.get("discarded") is not True
            or discarded.get("candidate_id") != request.candidate_id
            or discarded.get("deployment_id") != request.deployment_id
            or discarded.get("generation_id") != request.generation_id
            or discarded.get("local_role") != request.local_role
            or discarded.get("manifest_sha256") != request.manifest_sha256
            or discarded.get("generation_sha256") != request.generation_sha256
        ):
            raise AgentDispatchError("The local Manager returned an invalid multi-tunnel cancellation receipt.")
        response = {
            "deployment_protocol_version": 2,
            "manager_id": manager_id,
            "request_id": request.request_id,
            "operation": "waterwall.multi_tunnel.prepare.cancelled",
            "deployment_id": request.deployment_id,
            "candidate_id": request.candidate_id,
            "generation_id": request.generation_id,
            "local_role": request.local_role,
            "manifest_sha256": request.manifest_sha256,
            "generation_sha256": request.generation_sha256,
            "cancelled": True,
            "already_cancelled": discarded.get("already_discarded") is True,
        }
    else:
        raise AgentDispatchError("The Agent multi-tunnel operation is not supported.")

    _check_response_size(response)
    return response
