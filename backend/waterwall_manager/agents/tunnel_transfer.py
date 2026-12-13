"""Outbound transfer of one generated Client endpoint over the existing Agent mTLS channel.

Only the Client graph is serialized. The Server graph, its final local-service
destination and all Manager identity material remain on the source Manager.
"""
from __future__ import annotations

import ipaddress
import time
import uuid
from pathlib import Path
from typing import Any

from waterwall_manager.agents.deployment_coordinator import (
    AgentPeerConnectionError,
    exchange_deployment_request,
)
from waterwall_manager.agents.peer_profiles import (
    AgentPeerProfileError,
    load_outbound_agent_peer_profile,
)
from waterwall_manager.agents.registry import AgentRegistryError, get_or_create_manager_id
from waterwall_manager.config_compiler import ConfigCompileError, compile_config_pair
from waterwall_manager.tunnel_bundle import (
    TunnelBundleError,
    validate_transferable_client_endpoint_config,
)
from waterwall_manager.tunnel_store import (
    TunnelDesignInvalid,
    TunnelDesignNotFound,
    TunnelStoreUnavailable,
    get_tunnel_design,
    validate_tunnel_design,
)


class AgentTunnelTransferError(ValueError):
    """Raised when a selected Client endpoint cannot be transferred safely."""


def _validate_local_listener(address: object, port: object) -> tuple[str, int]:
    if not isinstance(address, str) or not address or address != address.strip():
        raise AgentTunnelTransferError("Client listen address must be a loopback IP literal.")
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        raise AgentTunnelTransferError("Client listen address must be a loopback IP literal.") from None
    if not parsed.is_loopback:
        raise AgentTunnelTransferError("Transferred Client listeners are restricted to loopback.")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise AgentTunnelTransferError("Client listen port must be from 1 to 65535.")
    return parsed.compressed, port


async def transfer_saved_client_tunnel(
    state_directory: str | Path,
    tunnel_database_path: str | Path,
    *,
    draft_id: str,
    remote_profile_id: str,
    listen_address: str,
    listen_port: int,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    """Send only a saved Server draft's validated Client half to its paired Client Manager."""
    local_address, local_port = _validate_local_listener(listen_address, listen_port)

    try:
        profile = load_outbound_agent_peer_profile(state_directory, remote_profile_id)
        local_manager_id = get_or_create_manager_id(Path(state_directory) / "agents.sqlite3")
        draft = get_tunnel_design(tunnel_database_path, draft_id)
    except (AgentPeerProfileError, AgentRegistryError, TunnelDesignInvalid, TunnelDesignNotFound, TunnelStoreUnavailable):
        raise AgentTunnelTransferError("The selected peer profile or saved tunnel draft is unavailable or invalid.") from None

    if profile.remote_manager_id == local_manager_id:
        raise AgentTunnelTransferError("A tunnel cannot be transferred to this same Manager.")
    if profile.local_role != "client":
        raise AgentTunnelTransferError("The selected peer profile is not authorized for a remote Client endpoint.")
    if draft.get("local_role") != "server":
        raise AgentTunnelTransferError("Select a saved design whose local endpoint role is Server.")

    design = draft.get("design")
    if not isinstance(design, dict):
        raise AgentTunnelTransferError("The selected saved tunnel design is invalid.")
    try:
        design = validate_tunnel_design(design)
    except TunnelDesignInvalid:
        raise AgentTunnelTransferError("The selected saved tunnel design failed local validation.") from None

    try:
        compilation = compile_config_pair({
            "client_endpoint": design["endpoints"]["client"],
            "server_endpoint": design["endpoints"]["server"],
            "client_config": design["client_config"],
            "server_config": design["server_config"],
            "pairs": design["pairs"],
        })
    except (KeyError, TypeError, ConfigCompileError):
        raise AgentTunnelTransferError("The selected tunnel pair could not be validated and compiled.") from None
    if compilation.get("compiled") is not True:
        raise AgentTunnelTransferError("The selected tunnel pair failed graph or pair validation.")

    artifacts = compilation.get("artifacts")
    client_artifact = artifacts.get("client") if isinstance(artifacts, dict) else None
    client_config = client_artifact.get("config") if isinstance(client_artifact, dict) else None
    if not isinstance(client_config, dict):
        raise AgentTunnelTransferError("The compiled Client endpoint is incomplete.")
    try:
        validate_transferable_client_endpoint_config(client_config)
    except TunnelBundleError:
        raise AgentTunnelTransferError(
            "Secure transfer supports only the generated TCP-forward, remote-exit proxy and UDP/datagram Client templates. Arbitrary advanced graphs are not enabled."
        ) from None

    now = int(time.time())
    request_id = str(uuid.uuid4())
    transfer_id = request_id
    payload = {
        "tunnel_transfer_protocol_version": 1,
        "request_id": request_id,
        "transfer_id": transfer_id,
        "issued_at": now,
        "expires_at": now + 30,
        "operation": "waterwall.tunnel.client.transfer",
        "local_role": "client",
        "name": draft["name"],
        "client_config": client_config,
        "listen_address": local_address,
        "listen_port": local_port,
    }

    try:
        response = await exchange_deployment_request(
            profile,
            payload,
            timeout_seconds=timeout_seconds,
        )
    except AgentPeerConnectionError:
        raise AgentTunnelTransferError(
            "The authenticated Agent connection failed or the remote transfer result is unknown (transfer ID: " + transfer_id + "). Check the receiving Manager before retrying."
        ) from None

    expected_fields = {
        "tunnel_transfer_protocol_version",
        "manager_id",
        "request_id",
        "transfer_id",
        "operation",
        "local_role",
        "registered",
        "service_state",
        "core_service_changed",
        "active_tunnel_count",
        "tunnel",
    }
    tunnel = response.get("tunnel") if isinstance(response, dict) else None
    if (
        not isinstance(response, dict)
        or set(response) != expected_fields
        or response.get("tunnel_transfer_protocol_version") != 1
        or response.get("manager_id") != profile.remote_manager_id
        or response.get("request_id") != request_id
        or response.get("transfer_id") != transfer_id
        or response.get("operation") != "waterwall.tunnel.client.transferred"
        or response.get("local_role") != "client"
        or response.get("registered") is not True
        or response.get("service_state") != "stopped"
        or response.get("core_service_changed") is not False
        or type(response.get("active_tunnel_count")) is not int
        or not 1 <= response["active_tunnel_count"] <= 32
        or not isinstance(tunnel, dict)
        or set(tunnel) != {"tunnel_id", "name", "role"}
        or tunnel.get("tunnel_id") != transfer_id
        or tunnel.get("name") != draft["name"]
        or tunnel.get("role") != "client"
    ):
        raise AgentTunnelTransferError(
            "The remote Manager did not return a matching safe registration receipt (transfer ID: " + transfer_id + "). Check its tunnel inventory before retrying."
        )

    return {
        "transferred": True,
        "transfer_id": transfer_id,
        "remote_manager_id": profile.remote_manager_id,
        "remote_agent_id": profile.remote_agent_id,
        "tunnel_id": transfer_id,
        "name": draft["name"],
        "local_role": "server",
        "remote_role": "client",
        "service_state": "stopped",
        "core_service_changed": False,
        "active_tunnel_count": response["active_tunnel_count"],
        "started": False,
        "message": (
            "Only the Client endpoint was transferred over the authenticated Agent channel and registered on the receiving Manager. "
            "The Server graph and its local-service destination were not sent. No Core service was started or stopped."
        ),
    }
