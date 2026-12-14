"""Dispatch authenticated Agent protocol v1 requests to bounded local read-only inspectors.

This module deliberately has no generic command, path, environment, or service
lifecycle interface. Network callers must authenticate the TLS peer and enforce
request replay protection before invoking the dispatcher.
"""
from __future__ import annotations

import fcntl
import json
import os
import stat
from pathlib import Path
from typing import Any

from waterwall_manager.agents.deployment_protocol import (
    ApplyPreparedDeploymentRequest,
    ApplyPreparedMultiTunnelDeploymentRequest,
    CancelPreparedDeploymentRequest,
    CancelPreparedMultiTunnelDeploymentRequest,
    PrepareDeploymentRequest,
    PrepareMultiTunnelDeploymentRequest,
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
from waterwall_manager.agents.registry import (
    AgentRegistryError,
    get_or_create_manager_id,
    has_agent_deployment_permission,
)
from waterwall_manager.agents.transport import (
    AuthenticatedAgentDeploymentRequest,
    AuthenticatedAgentMultiTunnelDeploymentRequest,
    AuthenticatedAgentRequest,
    AuthenticatedAgentTunnelTransferRequest,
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

    request = authenticated.request
    try:
        manager_id = get_or_create_manager_id(database_path)
        if isinstance(request, (PrepareDeploymentRequest, ApplyPreparedDeploymentRequest)):
            permitted = has_agent_deployment_permission(
                database_path,
                authenticated.peer.agent_id,
                request.local_role,
            )
        elif isinstance(request, CancelPreparedDeploymentRequest):
            from waterwall_manager.core_lifecycle import (
                CoreLifecycleError,
                get_core_status,
            )

            try:
                status = get_core_status()
            except CoreLifecycleError:
                raise AgentDispatchError(
                    "The local candidate ownership status is unavailable."
                ) from None
            service = status.get("service") if isinstance(status, dict) else None
            staged = service.get("staged_candidate") if isinstance(service, dict) else None
            if not isinstance(staged, dict) or "candidate_id" not in staged:
                raise AgentDispatchError("The local candidate ownership status is unavailable.")

            staged_candidate_id = staged.get("candidate_id")
            if staged_candidate_id is not None and not isinstance(staged_candidate_id, str):
                raise AgentDispatchError("The local candidate ownership status is invalid.")
            if staged_candidate_id == request.candidate_id:
                if staged.get("deployment_id") != request.deployment_id:
                    raise AgentDispatchError(
                        "The cancellation request does not match the staged candidate."
                    )
                local_role = staged.get("local_role")
                if local_role not in {"client", "server"}:
                    raise AgentDispatchError("The staged candidate endpoint role is unavailable.")
                permitted = has_agent_deployment_permission(
                    database_path,
                    authenticated.peer.agent_id,
                    local_role,
                )
            else:
                # A different (or no) active candidate can mean this is a retry
                # of a previously cancelled tombstone. The root helper still
                # verifies the exact candidate, deployment and one-time token;
                # this path can only finish cleanup of that invalidated candidate.
                permitted = (
                    has_agent_deployment_permission(
                        database_path, authenticated.peer.agent_id, "client"
                    )
                    or has_agent_deployment_permission(
                        database_path, authenticated.peer.agent_id, "server"
                    )
                )
        else:
            permitted = False
    except AgentRegistryError:
        raise AgentDispatchError("Agent deployment authorization is unavailable.") from None
    if not permitted:
        raise AgentDispatchError("This Agent is not explicitly authorized for this local endpoint role.")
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
        service = status.get("service") if isinstance(status, dict) else None
        staged = service.get("staged_multi_tunnel_candidate") if isinstance(service, dict) else None
        if not isinstance(staged, dict):
            raise AgentDispatchError("The local multi-tunnel candidate status is unavailable.")
        # The Core status contract nests candidate ownership under "service".
        # Only compare the active candidate here: a different candidate may be
        # a later generation while this request retries an exact cancellation
        # tombstone. The root helper checks the candidate ID and one-time token
        # before accepting that idempotent cleanup.
        if staged.get("candidate_id") == request.candidate_id and (
            staged.get("deployment_id") != request.deployment_id
            or staged.get("generation_id") != request.generation_id
            or staged.get("local_role") != request.local_role
            or staged.get("manifest_sha256") != request.manifest_sha256
            or staged.get("generation_sha256") != request.generation_sha256
        ):
            raise AgentDispatchError("The cancellation request does not match the exact staged multi-tunnel generation.")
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
    elif isinstance(request, ApplyPreparedMultiTunnelDeploymentRequest):
        from waterwall_manager.core_lifecycle import (
            CoreLifecycleError,
            activate_core_multi_tunnel_deployment,
            commit_prepared_core_multi_tunnel_candidate,
            probe_core_multi_tunnel_deployment_health,
            rollback_core_multi_tunnel_deployment,
            verify_core_multi_tunnel_deployment,
        )

        operations = {
            "waterwall.multi_tunnel.commit": (
                commit_prepared_core_multi_tunnel_candidate,
                "waterwall.multi_tunnel.committed",
            ),
            "waterwall.multi_tunnel.verify": (
                verify_core_multi_tunnel_deployment,
                "waterwall.multi_tunnel.verified",
            ),
            "waterwall.multi_tunnel.activate": (
                activate_core_multi_tunnel_deployment,
                "waterwall.multi_tunnel.activated",
            ),
            "waterwall.multi_tunnel.health": (
                probe_core_multi_tunnel_deployment_health,
                "waterwall.multi_tunnel.healthy",
            ),
            "waterwall.multi_tunnel.rollback": (
                rollback_core_multi_tunnel_deployment,
                "waterwall.multi_tunnel.rolled_back",
            ),
        }
        selected = operations.get(request.operation)
        if selected is None:
            raise AgentDispatchError("The Agent multi-tunnel lifecycle operation is not supported.")
        operation_call, response_operation = selected
        try:
            applied = operation_call(
                request.candidate_id,
                request.deployment_id,
                request.local_role,
                request.prepare_token,
                request.generation_id,
                request.manifest_sha256,
                request.generation_sha256,
            )
        except CoreLifecycleError:
            raise AgentDispatchError("The local Manager rejected the exact-generation multi-tunnel lifecycle operation.") from None

        if (
            not isinstance(applied, dict)
            or applied.get("candidate_id") != request.candidate_id
            or applied.get("deployment_id") != request.deployment_id
            or applied.get("generation_id") != request.generation_id
            or applied.get("local_role") != request.local_role
            or applied.get("manifest_sha256") != request.manifest_sha256
            or applied.get("generation_sha256") != request.generation_sha256
            or not isinstance(applied.get("core_config_sha256"), str)
            or len(applied["core_config_sha256"]) != 64
            or any(character not in "0123456789abcdef" for character in applied["core_config_sha256"])
        ):
            raise AgentDispatchError("The local Manager returned a receipt for a different multi-tunnel generation.")

        receipt = {
            "candidate_id": request.candidate_id,
            "deployment_id": request.deployment_id,
            "generation_id": request.generation_id,
            "local_role": request.local_role,
            "manifest_sha256": request.manifest_sha256,
            "generation_sha256": request.generation_sha256,
            "core_config_sha256": applied["core_config_sha256"],
            "committed": applied.get("committed"),
            "verified": applied.get("verified"),
            "activated": applied.get("activated"),
            "rolled_back": applied.get("rolled_back"),
            "state": applied.get("state"),
            "phase": applied.get("phase"),
            "service_active": applied.get("service_active"),
            "service_state": applied.get("service_state"),
            "healthy": applied.get("healthy"),
            "checks": applied.get("checks"),
            "already_committed": applied.get("already_committed"),
            "already_activated": applied.get("already_activated"),
            "already_rolled_back": applied.get("already_rolled_back"),
        }
        response = {
            "deployment_protocol_version": 2,
            "manager_id": manager_id,
            "request_id": request.request_id,
            "operation": response_operation,
            "receipt": {key: value for key, value in receipt.items() if value is not None},
        }
    else:
        raise AgentDispatchError("The Agent multi-tunnel operation is not supported.")

    _check_response_size(response)
    return response


def _acquire_client_tunnel_transfer_lock(database_path: str) -> int:
    """Serialize Client transfers and reject a busy or unsafe lock file."""
    database = Path(database_path)
    state_root = database.parent
    lock_path = state_root / ".agent-client-tunnel-transfer.lock"
    try:
        root_info = state_root.stat(follow_symlinks=False)
        if (
            not database.is_absolute()
            or state_root.resolve(strict=True) != state_root
            or not stat.S_ISDIR(root_info.st_mode)
            or root_info.st_uid != os.geteuid()
            or root_info.st_mode & 0o077
        ):
            raise AgentDispatchError("The receiving Manager transfer lock directory is unsafe.")
        descriptor = os.open(
            lock_path,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or lock_path.resolve(strict=True) != lock_path
        ):
            os.close(descriptor)
            raise AgentDispatchError("The receiving Manager transfer lock file is unsafe.")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(descriptor)
            raise AgentDispatchError("Another Client tunnel transfer is currently being processed.") from None
        return descriptor
    except AgentDispatchError:
        raise
    except (OSError, RuntimeError):
        raise AgentDispatchError("The receiving Manager transfer lock is unavailable.") from None


def _release_client_tunnel_transfer_lock(descriptor: int) -> None:
    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def dispatch_authenticated_agent_tunnel_transfer_request(
    authenticated: AuthenticatedAgentTunnelTransferRequest,
    *,
    database_path: str,
) -> dict[str, Any]:
    """Register only the received Client tunnel in this Manager's stopped Core generation."""
    if not isinstance(authenticated, AuthenticatedAgentTunnelTransferRequest):
        raise AgentDispatchError("An authenticated Agent tunnel-transfer request is required.")
    peer = authenticated.peer
    if peer.status != "approved":
        raise AgentDispatchError("The Agent peer is not approved.")

    request = authenticated.request
    if request.local_role != "client":
        raise AgentDispatchError("Only the Client endpoint transfer operation is supported.")
    from waterwall_manager.core_lifecycle import (
        CoreLifecycleError,
        check_core_config_ports,
        list_core_tunnels,
        register_core_tunnel,
    )
    from waterwall_manager.graph_validator import GraphValidationError, validate_config_graph
    from waterwall_manager.tunnel_bundle import (
        TunnelBundleError,
        set_transferable_client_listener,
        validate_transferable_client_endpoint_config,
    )

    lock_descriptor = _acquire_client_tunnel_transfer_lock(database_path)
    try:
        if not has_agent_deployment_permission(database_path, peer.agent_id, "client"):
            raise AgentDispatchError("The peer has no permission to register a local Client endpoint.")
        manager_id = get_or_create_manager_id(database_path)
        inventory = list_core_tunnels()
        existing_items = inventory.get("items") if isinstance(inventory, dict) else None
        if not isinstance(existing_items, list):
            raise AgentDispatchError("The receiving Manager tunnel inventory is unavailable; no tunnel was registered.")
        if any(
            isinstance(item, dict) and item.get("tunnel_id") == request.transfer_id
            for item in existing_items
        ):
            raise AgentDispatchError("The transfer ID already belongs to a registered local tunnel; no existing tunnel was replaced.")

        validate_transferable_client_endpoint_config(request.client_config)
        client_config = set_transferable_client_listener(
            request.client_config,
            request.listen_address,
            request.listen_port,
        )
        graph = validate_config_graph(client_config)
        if graph.get("valid") is not True:
            raise AgentDispatchError("The received Client graph failed local schema and graph validation.")

        port_report = check_core_config_ports(client_config, "client")
        if not isinstance(port_report, dict) or port_report.get("status") != "clear":
            raise AgentDispatchError("The selected local Client listener could not be confirmed conflict-free; no tunnel was registered.")

        # Validation and port preflight can take time. Recheck the revocable
        # role grant immediately before the only registration side effect.
        if not has_agent_deployment_permission(database_path, peer.agent_id, "client"):
            raise AgentDispatchError("The peer has no permission to register a local Client endpoint.")

        registration = register_core_tunnel(
            request.transfer_id,
            request.name,
            client_config,
            "client",
        )
    except AgentDispatchError:
        raise
    except (AgentRegistryError, CoreLifecycleError, TunnelBundleError, GraphValidationError, ValueError, OSError):
        raise AgentDispatchError("The receiving Manager rejected the Client tunnel transfer; no unrelated tunnel was changed.") from None
    finally:
        _release_client_tunnel_transfer_lock(lock_descriptor)

    tunnel = registration.get("tunnel") if isinstance(registration, dict) else None
    if (
        not isinstance(tunnel, dict)
        or tunnel.get("tunnel_id") != request.transfer_id
        or tunnel.get("name") != request.name
        or tunnel.get("role") != "client"
        or registration.get("saved") is not True
        or registration.get("service_state") != "stopped"
        or type(registration.get("active_tunnel_count")) is not int
    ):
        raise AgentDispatchError("The receiving Manager returned an incomplete tunnel-registration receipt.")

    response = {
        "tunnel_transfer_protocol_version": 1,
        "manager_id": manager_id,
        "request_id": request.request_id,
        "transfer_id": request.transfer_id,
        "operation": "waterwall.tunnel.client.transferred",
        "local_role": "client",
        "registered": True,
        "service_state": "stopped",
        "core_service_changed": False,
        "active_tunnel_count": registration["active_tunnel_count"],
        "tunnel": {
            "tunnel_id": request.transfer_id,
            "name": request.name,
            "role": "client",
        },
    }
    _check_response_size(response)
    return response
