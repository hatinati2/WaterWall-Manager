"""Dispatch authenticated Agent protocol v1 requests to bounded local read-only inspectors.

This module deliberately has no generic command, path, environment, or service
lifecycle interface. Network callers must authenticate the TLS peer and enforce
request replay protection before invoking the dispatcher.
"""
from __future__ import annotations

import json
from typing import Any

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
from waterwall_manager.agents.transport import AuthenticatedAgentRequest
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
