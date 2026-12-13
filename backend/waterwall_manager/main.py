import asyncio
import json
import os
import re
import stat
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response

from waterwall_manager import __version__
from waterwall_manager import auth as admin_auth
from waterwall_manager.advanced_tunnel_bundle import (
    AdvancedTunnelBundleError,
    create_advanced_tunnel_bundle,
    parse_advanced_tunnel_bundle,
)
from waterwall_manager.agent_pairing import (
    AgentPairingError,
    accept_pairing_request,
    create_connection_response_bundle,
    create_invitation_bundle,
    create_pairing_request,
    grant_incoming_pairing_role,
    import_connection_response_bundle,
)
from waterwall_manager.agent_pairing_exchange import (
    AgentPairingExchangeError,
    decode_pairing_code,
    encode_pairing_code,
    exchange_pairing_bootstrap,
)
from waterwall_manager.agents.deployment_coordinator import (
    AgentDeploymentCoordinatorError,
    cancel_multi_tunnel_two_host_deployment,
    cancel_two_host_deployment,
    deploy_multi_tunnel_two_host_deployment,
    deploy_two_host_deployment,
    get_multi_tunnel_two_host_deployment,
    get_two_host_deployment,
    prepare_multi_tunnel_two_host_deployment,
    prepare_two_host_deployment,
    rebind_two_host_deployment_profile,
    rollback_multi_tunnel_two_host_deployment,
    rollback_two_host_deployment,
)
from waterwall_manager.agents.deployment_protocol import (
    DeploymentProtocolError,
    topology_blueprint_sha256,
)
from waterwall_manager.agents.noise_pairing import (
    MAX_NOISE_MESSAGE_BYTES,
    NOISE_ID_BYTES,
    NOISE_PREFACE,
    NoisePairingError,
    serve_noise_pairing_session,
)
from waterwall_manager.agents.peer_profiles import (
    AgentPeerProfileError,
    list_outbound_agent_peer_profiles,
    public_outbound_agent_peer_profile,
)
from waterwall_manager.agents.registry import (
    AgentRegistryError,
    approve_agent,
    has_agent_deployment_permission,
    issue_pairing_invitation,
    list_agents,
    revoke_agent,
    set_agent_deployment_permission,
)
from waterwall_manager.agents.tunnel_transfer import (
    AgentTunnelTransferError,
    transfer_saved_client_tunnel,
)
from waterwall_manager.backup_cli import BackupError
from waterwall_manager.backup_service import (
    BackupNotFound,
    BackupStoreFull,
    create_manager_backup,
    list_manager_backups,
    verify_manager_backup,
)
from waterwall_manager.catalog_service import (
    CatalogError,
    get_catalog_node,
    get_catalog_summary,
    get_core_settings_catalog,
    get_legacy_nodes,
    list_catalog_nodes,
)
from waterwall_manager.client_template_bundle import (
    ClientTemplateBundleError,
    create_client_template_bundle,
    parse_client_template_bundle,
)
from waterwall_manager.config_compiler import ConfigCompileError, compile_config_pair
from waterwall_manager.config_inspector import inspect_service_config
from waterwall_manager.core_lifecycle import (
    VERSION_PATTERN,
    CoreLifecycleError,
    check_core_config_ports,
    discard_prepared_core_config,
    discard_prepared_core_multi_tunnel_candidate,
    get_core_capability_report,
    get_core_logs,
    get_core_status,
    get_core_tunnel,
    install_core,
    list_core_tunnels,
    prepare_core_config_candidate,
    prepare_core_multi_tunnel_candidate,
    register_core_config,
    register_core_tunnel,
    remove_core_tunnel,
    rollback_core_config,
    rollback_core_tunnel_generation,
    run_core_service_action,
    update_core_tunnel,
)
from waterwall_manager.core_validator import validate_core_config
from waterwall_manager.diagnostics_bundle import DiagnosticBundleError, build_diagnostics_bundle
from waterwall_manager.graph_validator import GraphValidationError, validate_config_graph
from waterwall_manager.host_metrics import collect_host_metrics
from waterwall_manager.modular_builder import build_modular_topology, list_builder_modules
from waterwall_manager.multi_tunnel_generation import (
    MultiTunnelResolutionError,
    public_multi_tunnel_resolution,
    resolve_local_multi_tunnel_manifest,
)
from waterwall_manager.network_metrics import (
    NetworkMetricsError,
    NetworkMetricsInvalid,
    collect_network_metrics,
)
from waterwall_manager.operations_history import (
    OperationsHistoryError,
    OperationsHistoryInvalid,
    list_operations_history,
    record_operations_sample,
)
from waterwall_manager.node_schema_service import (
    NodeSchemaError,
    get_node_schema,
    list_node_schemas,
    validate_node_config,
)
from waterwall_manager.pair_validator import PairValidationError, validate_config_pair
from waterwall_manager.port_observer import observe_listener_ports
from waterwall_manager.request_security import (
    InvalidHostHeader,
    InvalidOriginHeader,
    RequestSecurityConfigurationError,
    validate_panel_request,
)
from waterwall_manager.runtime_evidence_store import (
    RuntimeEvidenceInvalid,
    RuntimeEvidenceStoreError,
    list_runtime_evidence,
)
from waterwall_manager.runtime_probe import probe_manager_owned_waterwall_binary
from waterwall_manager.security_store import (
    SecurityStoreError,
    list_audit_events,
    login_allowed,
    record_login_failure,
    record_login_rate_limited,
    record_login_success,
)
from waterwall_manager.service_cgroup_metrics import collect_service_cgroup_metrics
from waterwall_manager.service_discovery import (
    UNIT_NAME_PATTERN,
    discover_manager_core_service,
    resolve_waterwall_service_main_pid,
)
from waterwall_manager.service_process_metrics import collect_service_process_metrics
from waterwall_manager.topology_builder import build_topology
from waterwall_manager.tunnel_bundle import (
    TunnelBundleError,
    create_client_tunnel_bundle,
    parse_client_tunnel_bundle,
    set_client_listener,
)
from waterwall_manager.tunnel_store import (
    EndpointDraftNotFound,
    TemplateCodeAlreadyUsed,
    TunnelDesignInvalid,
    TunnelDesignNotFound,
    TunnelStoreFull,
    TunnelStoreUnavailable,
    create_imported_endpoint_draft,
    create_tunnel_design,
    delete_endpoint_draft,
    delete_tunnel_design,
    get_endpoint_draft,
    get_tunnel_design,
    list_endpoint_drafts,
    list_tunnel_designs,
    update_tunnel_design,
    validate_tunnel_design,
)

app = FastAPI(
    title="WaterWall Manager API",
    version=__version__,
    description="Local control plane for a WaterWall host.",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


_PUBLIC_AUTH_PATHS = {"/api/health", "/api/auth/status", "/api/auth/login"}


@app.middleware("http")
async def require_single_admin(request: Request, call_next):
    """Serve the panel only below its installer-generated secret path."""
    if getattr(app.state, "_test_auth_bypass", False):
        return await call_next(request)
    base_path = admin_auth.get_base_path()
    if base_path is None:
        if request.url.path == "/api/health":
            try:
                validate_panel_request(request)
            except RequestSecurityConfigurationError:
                return JSONResponse(status_code=503, content={"detail": "Panel request security is not configured."})
            except InvalidHostHeader:
                return JSONResponse(status_code=400, content={"detail": "Invalid Host header."})
            except InvalidOriginHeader:
                return JSONResponse(status_code=403, content={"detail": "Cross-origin request rejected."})
            return await call_next(request)
        return JSONResponse(status_code=503, content={"detail": "Panel is not provisioned."})

    incoming_path = request.scope["path"]
    if incoming_path != base_path and not incoming_path.startswith(base_path + "/"):
        return JSONResponse(status_code=404, content={"detail": "Not found"})

    try:
        validate_panel_request(request)
    except RequestSecurityConfigurationError:
        return JSONResponse(status_code=503, content={"detail": "Panel request security is not configured."})
    except InvalidHostHeader:
        return JSONResponse(status_code=400, content={"detail": "Invalid Host header."})
    except InvalidOriginHeader:
        return JSONResponse(status_code=403, content={"detail": "Cross-origin request rejected."})

    if incoming_path == base_path:
        return RedirectResponse(url=f"{base_path}/", status_code=307)

    # Strip the external secret prefix so the existing FastAPI routes and SPA
    # fallback can remain simple and independent from the randomly generated URL.
    request.scope["path"] = incoming_path[len(base_path):] or "/"
    request.scope["root_path"] = base_path

    if not request.scope["path"].startswith("/api/"):
        return await call_next(request)
    if request.scope["path"] not in _PUBLIC_AUTH_PATHS:
        if not admin_auth.auth_ready():
            return JSONResponse(status_code=503, content={"detail": "Panel authentication is not provisioned."})
        if not admin_auth.validate_session(request.cookies.get(admin_auth.SESSION_COOKIE)):
            return JSONResponse(status_code=401, content={"detail": "Authentication required"})
        if request.method not in {"GET", "HEAD", "OPTIONS"} and not admin_auth.csrf_valid(
            request.cookies.get(admin_auth.CSRF_COOKIE),
            request.headers.get("x-csrf-token"),
        ):
            return JSONResponse(status_code=403, content={"detail": "CSRF validation failed"})
    return await call_next(request)


def _manager_state_directory() -> Path:
    """Resolve the private StateDirectory owned by the Manager service account."""
    configured = os.environ.get("WATERWALL_MANAGER_STATE_DIR", "")
    if not configured:
        raise HTTPException(status_code=503, detail="Manager state storage is not configured.")
    directory = Path(configured)
    try:
        if not directory.is_absolute() or directory.resolve(strict=True) != directory:
            raise ValueError
        info = directory.stat()
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(status_code=503, detail="Manager state storage is unavailable.") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise HTTPException(status_code=503, detail="Manager state storage is not private.")
    return directory


def _agent_registry_path() -> Path:
    return _manager_state_directory() / "agents.sqlite3"


def _security_database_path() -> Path:
    return _manager_state_directory() / "security.sqlite3"


def _tunnel_database_path() -> Path:
    return _manager_state_directory() / "tunnels.sqlite3"



def _runtime_evidence_database_path() -> Path:
    return _manager_state_directory() / "runtime-evidence.sqlite3"


def _network_metrics_database_path() -> Path:
    return _manager_state_directory() / "network-metrics.sqlite3"


def _operations_history_database_path() -> Path:
    return _manager_state_directory() / "operations-metrics.sqlite3"


def _agent_peer_payload(peer) -> dict[str, Any]:
    return {
        "agent_id": peer.agent_id,
        "manager_id": peer.manager_id,
        "fingerprint": peer.fingerprint,
        "display_name": peer.display_name,
        "status": peer.status,
        "created_at": peer.created_at,
        "approved_at": peer.approved_at,
        "revoked_at": peer.revoked_at,
    }


_pairing_websocket_slots = asyncio.Semaphore(8)


@app.websocket("/{base_path}/api/agents/pairing/transport")
async def pairing_noise_websocket(websocket: WebSocket, base_path: str) -> None:
    """Noise-PSK fallback on this Manager's existing panel WebSocket route."""
    expected_path = admin_auth.get_base_path()
    if expected_path is None or expected_path != f"/{base_path}":
        await websocket.close(code=1008)
        return
    if websocket.headers.get("origin") is not None:
        await websocket.close(code=1008)
        return
    if "wwm-noise-v1" not in websocket.scope.get("subprotocols", []):
        await websocket.close(code=1002)
        return
    try:
        await asyncio.wait_for(_pairing_websocket_slots.acquire(), timeout=0.25)
    except TimeoutError:
        await websocket.close(code=1013)
        return

    accepted = False
    try:
        await websocket.accept(subprotocol="wwm-noise-v1")
        accepted = True

        async def receive_binary() -> bytes:
            message = await asyncio.wait_for(websocket.receive(), timeout=15.0)
            if message.get("type") == "websocket.disconnect":
                raise WebSocketDisconnect(message.get("code", 1000))
            payload = message.get("bytes")
            if (
                not isinstance(payload, bytes)
                or not payload
                or len(payload) > MAX_NOISE_MESSAGE_BYTES
            ):
                raise NoisePairingError("The panel fallback frame is invalid or too large.")
            return payload

        async def send_binary(payload: bytes) -> None:
            await websocket.send_bytes(payload)

        preface = await asyncio.wait_for(receive_binary(), timeout=5.0)
        if (
            len(preface) != len(NOISE_PREFACE) + NOISE_ID_BYTES
            or not preface.startswith(NOISE_PREFACE)
        ):
            raise NoisePairingError("The Noise pairing preface is invalid.")
        await serve_noise_pairing_session(
            _manager_state_directory(),
            preface[len(NOISE_PREFACE):],
            receive_frame=receive_binary,
            send_frame=send_binary,
        )
    except (NoisePairingError, WebSocketDisconnect, TimeoutError, OSError, ValueError):
        if accepted:
            try:
                await websocket.close(code=1008)
            except RuntimeError:
                pass
    finally:
        _pairing_websocket_slots.release()


@app.get("/api/agents", tags=["agents"])
def agents_list(status: str | None = Query(default=None, max_length=32)) -> dict[str, Any]:
    """List enrolled Agent metadata; private keys and public-key bytes are never returned."""
    if status not in {None, "pending_approval", "approved", "revoked"}:
        raise HTTPException(status_code=400, detail="Invalid Agent status filter.")
    try:
        peers = list_agents(_agent_registry_path(), status=status)
    except AgentRegistryError:
        raise HTTPException(status_code=503, detail="Agent registry is unavailable.") from None
    return {"agents": [_agent_peer_payload(peer) for peer in peers]}


@app.post("/api/agents/pairing-invitations", tags=["agents"])
def create_agent_invitation(request: Request, body: dict[str, Any]) -> dict[str, Any]:
    """Issue a one-use invitation and optionally prepare this Manager as its listener."""
    if set(body) - {"ttl_seconds", "listener"}:
        raise HTTPException(status_code=422, detail="The invitation contains unsupported fields.")
    ttl = body.get("ttl_seconds", 600)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 30 <= ttl <= 600:
        raise HTTPException(status_code=422, detail="ttl_seconds must be between 30 and 600.")
    listener = body.get("listener")
    if listener is not None:
        if not isinstance(listener, dict) or set(listener) != {
            "listen_host", "listen_port", "advertised_host", "endpoint_role"
        }:
            raise HTTPException(status_code=422, detail="The listener settings are incomplete.")
        base_path = admin_auth.get_base_path()
        panel_host = request.url.hostname
        panel_scheme = "wss" if request.url.scheme == "https" else "ws"
        panel_port = request.url.port or (443 if panel_scheme == "wss" else 80)
        websocket_endpoint = None
        if base_path and panel_host and 1 <= panel_port <= 65535:
            panel_host_display = f"[{panel_host}]" if ":" in panel_host else panel_host
            default_panel_port = 443 if panel_scheme == "wss" else 80
            panel_authority = (
                panel_host_display
                if panel_port == default_panel_port
                else f"{panel_host_display}:{panel_port}"
            )
            websocket_endpoint = {
                "url": (
                    f"{panel_scheme}://{panel_authority}"
                    f"{base_path}/api/agents/pairing/transport"
                )
            }
        try:
            bundle = create_invitation_bundle(
                _manager_state_directory(),
                ttl_seconds=ttl,
                listen_host=listener["listen_host"],
                listen_port=listener["listen_port"],
                advertised_host=listener["advertised_host"],
                endpoint_role=listener["endpoint_role"],
                websocket_endpoint=websocket_endpoint,
            )
        except AgentPairingError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        try:
            connection_code = encode_pairing_code(bundle, _manager_state_directory())
        except AgentPairingExchangeError as exc:
            raise HTTPException(
                status_code=503,
                detail="The Manager could not authenticate the one-time connection code.",
            ) from exc
        return {
            "token": bundle["token"],
            "manager_id": bundle["manager_id"],
            "created_at": bundle["created_at"],
            "expires_at": bundle["expires_at"],
            "bundle": bundle,
            "code": connection_code,
            "listener": bundle["listener"],
            "listener_active": True,
        }
    try:
        invitation = issue_pairing_invitation(_agent_registry_path(), ttl_seconds=ttl)
    except AgentRegistryError:
        raise HTTPException(status_code=503, detail="Agent registry is unavailable.") from None
    return {
        "token": invitation.token,
        "manager_id": invitation.manager_id,
        "created_at": invitation.created_at,
        "expires_at": invitation.expires_at,
    }


@app.post("/api/agents/pairing/start", tags=["agents"])
def start_agent_pairing(body: dict[str, Any]) -> dict[str, Any]:
    """Create the public, signed request bundle on the initiating Manager."""
    if set(body) != {"invitation_bundle", "display_name"}:
        raise HTTPException(status_code=422, detail="Provide an invitation bundle and a display name.")
    try:
        bundle = create_pairing_request(
            _manager_state_directory(),
            invitation_bundle_text=body["invitation_bundle"],
            display_name=body["display_name"],
        )
    except AgentPairingError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return {"bundle": bundle}


@app.post("/api/agents/pairing/connect", tags=["agents"])
def connect_agent_pairing(body: dict[str, Any]) -> dict[str, Any]:
    """Connect to a Manager using one short-lived code and the existing Agent identity."""
    if set(body) != {"code", "display_name"}:
        raise HTTPException(status_code=422, detail="Provide a connection code and this server's display name.")
    try:
        invitation = decode_pairing_code(body["code"])
    except AgentPairingExchangeError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    try:
        request_bundle = create_pairing_request(
            _manager_state_directory(),
            invitation_bundle_text=json.dumps(invitation, ensure_ascii=True, separators=(",", ":")),
            display_name=body["display_name"],
        )
    except AgentPairingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    try:
        response_bundle = exchange_pairing_bootstrap(invitation, request_bundle)
    except AgentPairingExchangeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from None
    try:
        result = import_connection_response_bundle(
            _manager_state_directory(),
            response_bundle_text=json.dumps(response_bundle, ensure_ascii=True, separators=(",", ":")),
        )
    except AgentPairingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return result


@app.post("/api/agents/pairing/accept", tags=["agents"])
def accept_agent_pairing(body: dict[str, Any]) -> dict[str, Any]:
    """Accept a signed one-use request pasted into the receiving Manager."""
    if set(body) != {"request_bundle"}:
        raise HTTPException(status_code=422, detail="Provide one pairing request bundle.")
    try:
        result = accept_pairing_request(
            _manager_state_directory(),
            request_bundle_text=body["request_bundle"],
        )
    except AgentPairingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return {"agent": result}


@app.post("/api/agents/{agent_id}/connection-bundle", tags=["agents"])
def create_agent_connection_bundle(agent_id: str) -> dict[str, Any]:
    """Issue the public response package after the administrator has approved the Agent."""
    try:
        return create_connection_response_bundle(
            _manager_state_directory(),
            agent_id=agent_id,
        )
    except AgentPairingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@app.post("/api/agents/outbound-peers/import", tags=["agents"])
def import_agent_connection_bundle(body: dict[str, Any]) -> dict[str, Any]:
    """Install a peer profile using the local private key and pasted public response package."""
    if set(body) != {"response_bundle"}:
        raise HTTPException(status_code=422, detail="Provide one connection response bundle.")
    try:
        return import_connection_response_bundle(
            _manager_state_directory(),
            response_bundle_text=body["response_bundle"],
        )
    except AgentPairingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@app.post("/api/agents/{agent_id}/approve", tags=["agents"])
def approve_agent_peer(agent_id: str) -> dict[str, Any]:
    """Approve one pending Agent and grant only its preselected pairing endpoint role."""
    try:
        peer = approve_agent(_agent_registry_path(), agent_id)
    except AgentRegistryError as exc:
        status_code = 404 if "not found" in str(exc).lower() or "awaiting approval" in str(exc).lower() else 503
        raise HTTPException(status_code=status_code, detail="Agent could not be approved.") from None
    granted_role = None
    permission_warning = None
    try:
        granted_role = grant_incoming_pairing_role(
            _manager_state_directory(),
            agent_id=agent_id,
        )
    except AgentPairingError:
        permission_warning = "Agent approved, but its endpoint role must be granted manually."
    return {
        "agent": _agent_peer_payload(peer),
        "granted_local_role": granted_role,
        "permission_warning": permission_warning,
    }


@app.post("/api/agents/{agent_id}/revoke", tags=["agents"])
def revoke_agent_peer(agent_id: str) -> dict[str, Any]:
    """Revoke one Agent identity; the record remains available for audit."""
    try:
        peer = revoke_agent(_agent_registry_path(), agent_id)
    except AgentRegistryError:
        raise HTTPException(status_code=404, detail="Agent was not found.") from None
    return {"agent": _agent_peer_payload(peer)}


@app.get("/api/agents/outbound-peers", tags=["agents"])
def agents_outbound_peers() -> dict[str, Any]:
    """List only locally provisioned fixed-destination outbound peer profiles."""
    try:
        profiles = list_outbound_agent_peer_profiles(_manager_state_directory())
    except AgentPeerProfileError:
        raise HTTPException(status_code=503, detail="Outbound Agent peer profiles are unavailable.") from None
    return {
        "profiles": [public_outbound_agent_peer_profile(profile) for profile in profiles]
    }


@app.get("/api/agents/{agent_id}/deployment-permission", tags=["agents"])
def agent_deployment_permission(agent_id: str) -> dict[str, Any]:
    """Report exact local endpoint-role permissions for one explicitly approved Agent."""
    try:
        client_authorized = has_agent_deployment_permission(_agent_registry_path(), agent_id, "client")
        server_authorized = has_agent_deployment_permission(_agent_registry_path(), agent_id, "server")
    except AgentRegistryError:
        raise HTTPException(status_code=503, detail="Agent deployment authorization is unavailable.") from None
    return {
        "agent_id": agent_id,
        "client_role_authorized": client_authorized,
        "server_role_authorized": server_authorized,
        "scope": [
            "waterwall.config.prepare",
            "waterwall.config.prepare.cancel",
            "waterwall.config.commit",
            "waterwall.config.verify",
            "waterwall.config.activate",
            "waterwall.config.health",
            "waterwall.config.rollback",
        ],
    }


@app.post("/api/agents/{agent_id}/deployment-permission", tags=["agents"])
def agent_set_deployment_permission(agent_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Explicitly grant/revoke owner-bound two-host deployment operations for one Agent/local role."""
    if (
        set(body) != {"enabled", "local_role"}
        or not isinstance(body.get("enabled"), bool)
        or not isinstance(body.get("local_role"), str)
        or body.get("local_role") not in {"client", "server"}
    ):
        raise HTTPException(status_code=422, detail="Only boolean enabled and local_role client/server fields are accepted.")
    try:
        authorized = set_agent_deployment_permission(
            _agent_registry_path(),
            agent_id,
            enabled=body["enabled"],
            local_role=body["local_role"],
        )
    except AgentRegistryError as exc:
        status_code = 404 if "not found" in str(exc).lower() else 409
        raise HTTPException(status_code=status_code, detail="Agent deployment permission could not be changed.") from None
    return {
        "agent_id": agent_id,
        "deployment_prepare_authorized": authorized,
        "local_role": body["local_role"],
        "scope": [
            "waterwall.config.prepare",
            "waterwall.config.prepare.cancel",
            "waterwall.config.commit",
            "waterwall.config.verify",
            "waterwall.config.activate",
            "waterwall.config.health",
            "waterwall.config.rollback",
        ],
    }


@app.get("/api/auth/status", tags=["authentication"])
async def auth_status(request: Request) -> dict:
    """Return whether the configured admin is logged in."""
    return admin_auth.public_auth_state(
        authenticated=admin_auth.validate_session(
            request.cookies.get(admin_auth.SESSION_COOKIE)
        )
    )


@app.post("/api/auth/login", tags=["authentication"])
async def auth_login(request: Request, body: dict[str, Any]) -> JSONResponse:
    """Authenticate the one administrator provisioned by the installer."""
    if not admin_auth.auth_ready():
        return JSONResponse(status_code=503, content={"detail": "Panel authentication is not provisioned."})
    client_key = request.client.host if request.client else "unknown"
    try:
        database_path = _security_database_path()
        client_ref = admin_auth.login_client_ref(client_key)
        if not login_allowed(database_path, client_ref):
            record_login_rate_limited(database_path, client_ref)
            return JSONResponse(status_code=429, content={"detail": "Too many login attempts"})
    except (SecurityStoreError, RuntimeError):
        return JSONResponse(status_code=503, content={"detail": "Persistent security storage is unavailable."})
    username = body.get("username")
    password = body.get("password")
    if (
        not isinstance(username, str)
        or not isinstance(password, str)
        or not admin_auth.verify_credentials(username, password)
    ):
        try:
            record_login_failure(database_path, client_ref)
        except SecurityStoreError:
            return JSONResponse(status_code=503, content={"detail": "Persistent security storage is unavailable."})
        return JSONResponse(status_code=401, content={"detail": "Invalid username or password"})
    try:
        record_login_success(database_path, client_ref)
    except SecurityStoreError:
        return JSONResponse(status_code=503, content={"detail": "Persistent security storage is unavailable."})
    session, csrf = admin_auth.issue_session()
    cookie_path = f"{admin_auth.get_base_path()}/"
    response = JSONResponse(content={"authenticated": True, "csrf_token": csrf})
    response.set_cookie(
        admin_auth.SESSION_COOKIE,
        session,
        max_age=admin_auth.SESSION_TTL_SECONDS,
        httponly=True,
        secure=False,
        samesite="strict",
        path=cookie_path,
    )
    response.set_cookie(
        admin_auth.CSRF_COOKIE,
        csrf,
        max_age=admin_auth.SESSION_TTL_SECONDS,
        httponly=False,
        secure=False,
        samesite="strict",
        path=cookie_path,
    )
    return response


@app.post("/api/auth/logout", tags=["authentication"])
async def auth_logout() -> JSONResponse:
    response = JSONResponse(content={"authenticated": False})
    cookie_path = f"{admin_auth.get_base_path()}/"
    response.delete_cookie(
        admin_auth.SESSION_COOKIE, path=cookie_path, httponly=True, samesite="strict"
    )
    response.delete_cookie(
        admin_auth.CSRF_COOKIE, path=cookie_path, httponly=False, samesite="strict"
    )
    return response




@app.get("/api/audit", tags=["audit"])
def audit_log(limit: int = Query(default=50, ge=1, le=100)) -> dict[str, Any]:
    """Return recent privacy-preserving administrator security events."""
    try:
        report = list_audit_events(_security_database_path(), limit=limit)
    except (SecurityStoreError, HTTPException):
        raise HTTPException(status_code=503, detail="Administrator audit storage is unavailable.") from None
    for item in report["items"]:
        item["client_ref"] = item["client_ref"][:12]
    return report


@app.get("/api/health", tags=["system"])
async def health() -> dict[str, str]:
    """Non-sensitive liveness endpoint; it exposes no host paths or secrets."""
    return {
        "status": "ok",
        "service": "waterwall-manager-api",
        "version": __version__,
        "stage": "catalog-api",
    }


@app.get("/api/backups", tags=["backups"])
def backups_list() -> dict[str, Any]:
    """List private Manager backup metadata without exposing server paths or archive contents."""
    try:
        return list_manager_backups(state_dir=_manager_state_directory())
    except (BackupError, HTTPException):
        raise HTTPException(status_code=503, detail="Manager backup storage is unavailable.") from None


@app.post("/api/backups", tags=["backups"], status_code=201)
def backups_create() -> dict[str, Any]:
    """Create one private Manager-only backup; no WaterWall configuration or runtime is changed."""
    try:
        return create_manager_backup(state_dir=_manager_state_directory())
    except BackupStoreFull:
        raise HTTPException(
            status_code=409,
            detail="The Manager backup store is full. Follow the documented CLI retention workflow.",
        ) from None
    except (BackupError, HTTPException):
        raise HTTPException(status_code=503, detail="A private Manager backup could not be created safely.") from None


@app.post("/api/backups/{backup_id}/verify", tags=["backups"])
def backups_verify(backup_id: str) -> dict[str, Any]:
    """Verify one archive selected by its generated ID, never by a user-supplied filesystem path."""
    try:
        return verify_manager_backup(
            state_dir=_manager_state_directory(),
            backup_id=backup_id,
        )
    except BackupNotFound:
        raise HTTPException(status_code=404, detail="Manager backup was not found.") from None
    except (BackupError, HTTPException):
        raise HTTPException(status_code=422, detail="The selected Manager backup is unsafe or failed verification.") from None


@app.get("/api/catalog/summary", tags=["catalog"])
async def catalog_summary() -> dict:
    """Return source/version information and node-family counts."""
    try:
        return get_catalog_summary()
    except CatalogError as exc:
        raise HTTPException(status_code=500, detail="Reference catalog is unavailable") from exc


@app.get("/api/catalog/nodes", tags=["catalog"])
async def catalog_nodes(
    q: str = Query(default="", max_length=100),
    family: str | None = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=100, ge=1, le=100),
) -> dict:
    """Search and page through documented public WaterWall node types."""
    try:
        return list_catalog_nodes(query=q, family=family, page=page, page_size=page_size)
    except CatalogError as exc:
        raise HTTPException(status_code=500, detail="Reference catalog is unavailable") from exc


@app.get("/api/catalog/nodes/{node_type}", tags=["catalog"])
async def catalog_node(node_type: str) -> dict:
    """Return the reference entry for one exact WaterWall node type."""
    try:
        node = get_catalog_node(node_type)
    except CatalogError as exc:
        raise HTTPException(status_code=500, detail="Reference catalog is unavailable") from exc
    if node is None:
        raise HTTPException(status_code=404, detail="Unknown WaterWall node type")
    return node


@app.get("/api/catalog/legacy", tags=["catalog"])
async def catalog_legacy_nodes() -> dict[str, list[dict]]:
    """List historical node names that are not in the current public inventory."""
    try:
        return {"items": get_legacy_nodes()}
    except CatalogError as exc:
        raise HTTPException(status_code=500, detail="Reference catalog is unavailable") from exc


@app.get("/api/catalog/core-settings", tags=["catalog"])
async def core_settings_catalog() -> dict:
    """Return the reference inventory for process-wide core.json settings."""
    try:
        return get_core_settings_catalog()
    except CatalogError as exc:
        raise HTTPException(status_code=500, detail="Core settings catalog is unavailable") from exc


@app.post("/api/validate/core", tags=["validation"])
async def validate_core(body: dict[str, Any]) -> dict[str, Any]:
    """Validate documented core.json constraints; this endpoint never writes files."""
    return validate_core_config(body)


@app.get("/api/catalog/schemas", tags=["catalog"])
async def node_schemas() -> dict[str, Any]:
    """List documented node types whose per-node reference schemas are available."""
    try:
        return list_node_schemas()
    except NodeSchemaError as exc:
        raise HTTPException(status_code=500, detail="Node schema catalog is unavailable") from exc


@app.get("/api/catalog/schemas/{node_type}", tags=["catalog"])
async def node_schema(node_type: str) -> dict[str, Any]:
    """Return one versioned WaterWall JSON Schema."""
    try:
        schema = get_node_schema(node_type)
    except NodeSchemaError as exc:
        raise HTTPException(status_code=500, detail="Node schema is invalid or unavailable") from exc
    if schema is None:
        raise HTTPException(status_code=404, detail="No extracted schema is available for this node")
    return schema


@app.post("/api/validate/node/{node_type}", tags=["validation"])
async def validate_node(node_type: str, body: dict[str, Any]) -> dict[str, Any]:
    """Validate a node object without writing configuration or changing a service."""
    try:
        return validate_node_config(node_type, body)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="No extracted schema is available for this node") from exc
    except NodeSchemaError as exc:
        raise HTTPException(status_code=500, detail="Node schema is invalid or unavailable") from exc



@app.post("/api/validate/config", tags=["validation"])
async def validate_config(body: dict[str, Any]) -> dict[str, Any]:
    """Validate a graph and report compile-time inclusion from this Manager's owned Core."""
    try:
        result = validate_config_graph(body)
    except GraphValidationError as exc:
        raise HTTPException(status_code=500, detail="Config graph validation is unavailable") from exc
    if result.get("valid") is True:
        result.update(_validation_capability_report([body]))
    return result


@app.post("/api/validate/pair", tags=["validation"])
async def validate_pair(body: dict[str, Any]) -> dict[str, Any]:
    """Validate both graphs/pairs and report inclusion on this Manager's owned Core."""
    try:
        result = validate_config_pair(body)
    except PairValidationError as exc:
        raise HTTPException(status_code=500, detail="Config pair validation is unavailable") from exc
    client_config = body.get("client_config")
    server_config = body.get("server_config")
    if result.get("valid") is True and isinstance(client_config, dict) and isinstance(server_config, dict):
        result.update(_validation_capability_report([client_config, server_config]))
    return result


@app.post("/api/compile/pair", tags=["compiler"])
async def compile_pair(body: dict[str, Any]) -> dict[str, Any]:
    """Compile and normalize two generic endpoint configs in memory; no files are written."""
    try:
        return compile_config_pair(body)
    except ConfigCompileError as exc:
        raise HTTPException(status_code=500, detail="Config pair compiler is unavailable") from exc



@app.post("/api/build/topology", tags=["builder"])
async def build_tunnel_topology(body: dict[str, Any]) -> dict[str, Any]:
    """Generate and compile two configs and report this Manager's Core node inclusion."""
    try:
        result = build_topology(body)
    except ConfigCompileError as exc:
        raise HTTPException(status_code=500, detail="Topology compilation is unavailable") from exc
    artifacts = result.get("artifacts")
    client = artifacts.get("client", {}).get("config") if isinstance(artifacts, dict) and isinstance(artifacts.get("client"), dict) else None
    server = artifacts.get("server", {}).get("config") if isinstance(artifacts, dict) and isinstance(artifacts.get("server"), dict) else None
    if result.get("built") is True and isinstance(client, dict) and isinstance(server, dict):
        result.update(_validation_capability_report([client, server]))
    return result


@app.get("/api/tunnels", tags=["tunnels"])
def saved_tunnels_list() -> dict[str, Any]:
    """List saved tunnel drafts without returning their graph documents or credentials."""
    try:
        return list_tunnel_designs(_tunnel_database_path())
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Saved tunnel storage is unavailable.") from None


@app.post("/api/tunnels", tags=["tunnels"], status_code=201)
def saved_tunnels_create(body: dict[str, Any]) -> dict[str, Any]:
    """Save one independent local tunnel design draft; this does not register or start Core."""
    if set(body) != {"name", "local_role", "design"}:
        raise HTTPException(status_code=422, detail="Only name, local_role and design are accepted.")
    try:
        saved = create_tunnel_design(
            _tunnel_database_path(),
            name=body["name"],
            local_role=body["local_role"],
            design=body["design"],
        )
    except TunnelDesignInvalid as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except TunnelStoreFull as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Saved tunnel storage is unavailable.") from None
    return {"saved": True, "tunnel": saved, "message": "Draft saved locally. No Core configuration or service was changed."}


@app.get("/api/tunnels/{tunnel_id}", tags=["tunnels"])
def saved_tunnels_get(tunnel_id: str) -> dict[str, Any]:
    """Load one saved design, including its private graph settings, for the editor."""
    try:
        return get_tunnel_design(_tunnel_database_path(), tunnel_id)
    except TunnelDesignInvalid:
        raise HTTPException(status_code=400, detail="Tunnel ID is invalid.") from None
    except TunnelDesignNotFound:
        raise HTTPException(status_code=404, detail="Saved tunnel design was not found.") from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Saved tunnel storage is unavailable.") from None


@app.put("/api/tunnels/{tunnel_id}", tags=["tunnels"])
def saved_tunnels_update(tunnel_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Replace only the selected saved design draft; never modify a registered Core config."""
    if set(body) != {"name", "local_role", "design"}:
        raise HTTPException(status_code=422, detail="Only name, local_role and design are accepted.")
    try:
        saved = update_tunnel_design(
            _tunnel_database_path(),
            tunnel_id,
            name=body["name"],
            local_role=body["local_role"],
            design=body["design"],
        )
    except TunnelDesignInvalid:
        raise HTTPException(status_code=400, detail="Tunnel ID or design metadata is invalid.") from None
    except TunnelDesignNotFound:
        raise HTTPException(status_code=404, detail="Saved tunnel design was not found.") from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Saved tunnel storage is unavailable.") from None
    return {"saved": True, "tunnel": saved, "message": "Draft updated locally. No Core configuration or service was changed."}


@app.delete("/api/tunnels/{tunnel_id}", tags=["tunnels"])
def saved_tunnels_delete(tunnel_id: str) -> dict[str, Any]:
    """Delete one saved draft only; active or registered Core resources are outside this API."""
    try:
        delete_tunnel_design(_tunnel_database_path(), tunnel_id)
    except TunnelDesignInvalid:
        raise HTTPException(status_code=400, detail="Tunnel ID is invalid.") from None
    except TunnelDesignNotFound:
        raise HTTPException(status_code=404, detail="Saved tunnel design was not found.") from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Saved tunnel storage is unavailable.") from None
    return {"deleted": True, "tunnel_id": tunnel_id, "status": "draft"}


@app.get("/api/builder/modules", tags=["builder"], response_model=None)
async def builder_modules() -> dict[str, Any] | JSONResponse:
    """Return all schema-backed paired nodes and their safe composition category."""
    failed = False
    result: dict[str, Any] = {}
    try:
        result = list_builder_modules()
    except Exception:  # noqa: BLE001 - sanitize unexpected failures at the public API boundary.
        failed = True
    if failed:
        return JSONResponse(
            status_code=503,
            content={"detail": "Builder module catalogue is unavailable"},
        )
    return result


@app.post("/api/build/modular", tags=["builder"], response_model=None)
async def build_modular_tunnel(body: dict[str, Any]) -> dict[str, Any] | JSONResponse:
    """Compose and compile two modular TCP-stream configs in memory; no files are written."""
    failed = False
    result: dict[str, Any] = {}
    try:
        result = build_modular_topology(body)
    except Exception:  # noqa: BLE001 - sanitize unexpected failures at the public API boundary.
        failed = True
    if failed:
        return JSONResponse(
            status_code=503,
            content={"detail": "Modular topology compiler or node catalogue is unavailable"},
        )
    artifacts = result.get("artifacts")
    client = artifacts.get("client", {}).get("config") if isinstance(artifacts, dict) and isinstance(artifacts.get("client"), dict) else None
    server = artifacts.get("server", {}).get("config") if isinstance(artifacts, dict) and isinstance(artifacts.get("server"), dict) else None
    if result.get("built") is True and isinstance(client, dict) and isinstance(server, dict):
        result.update(_validation_capability_report([client, server]))
    return result



def _core_api_call(operation, *args):
    try:
        return operation(*args)
    except CoreLifecycleError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None


def _validation_capability_report(graphs: list[dict[str, Any]]) -> dict[str, Any]:
    """Attach a non-mutating, per-Manager compile-time capability report to graph validation."""
    requested = sorted({
        node["type"]
        for graph in graphs
        for node in graph.get("nodes", [])
        if isinstance(node, dict) and isinstance(node.get("type"), str)
    })
    try:
        report = get_core_capability_report(requested)
    except CoreLifecycleError:
        report = {
            "status": "unknown",
            "reason": "manager_owned_capability_helper_unavailable",
            "build": None,
            "profile_id": None,
            "source_repository": None,
            "release_tag": None,
            "configure_preset": None,
            "source_commit": None,
            "build_recipe_sha256": None,
            "requested_node_types": requested,
            "supported_node_types": [],
            "unsupported_node_types": [],
            "unsupported_reasons": {},
            "unknown_node_types": requested,
        }
    return {
        "capability_report": report,
        "activation_allowed": report.get("status") == "supported",
        "operational_validation_performed": False,
    }


def _skip_runtime_validation_flag(body: dict[str, Any]) -> bool:
    """Accept the legacy boolean for compatibility; isolated runtime validation is frozen off."""
    value = body.get("skip_runtime_validation", False)
    if not isinstance(value, bool):
        raise HTTPException(status_code=422, detail="skip_runtime_validation must be a boolean.")
    return value


@app.get("/api/core/status", tags=["core"])
def manager_core_status() -> dict[str, Any]:
    """Return status for the single, explicitly Manager-owned Core instance."""
    return _core_api_call(get_core_status)


@app.get("/api/core/logs", tags=["core"])
def manager_core_logs(lines: int = Query(default=100, ge=1, le=200)) -> dict[str, Any]:
    """Return bounded, secret-redacted logs for the dedicated Manager Core unit."""
    return _core_api_call(get_core_logs, lines)


@app.post("/api/core/capabilities/report", tags=["core"])
def manager_core_capability_report(body: dict[str, Any]) -> dict[str, Any]:
    """Report source-audited node inclusion for the exact Core owned by this Manager."""
    if set(body) != {"node_types"}:
        raise HTTPException(status_code=422, detail="Only the node_types field is accepted.")
    node_types = body.get("node_types")
    if (
        not isinstance(node_types, list)
        or not 1 <= len(node_types) <= 256
        or any(
            not isinstance(node_type, str)
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", node_type)
            for node_type in node_types
        )
    ):
        raise HTTPException(
            status_code=422,
            detail="Provide between 1 and 256 valid WaterWall node type names.",
        )
    report = _core_api_call(get_core_capability_report, node_types)
    return {
        "capability_report": report,
        "operational_validation_performed": False,
        "message": (
            "This report covers source-audited compile-time node inclusion only. "
            "It does not prove configuration acceptance, service startup, handshake, connectivity or application traffic."
        ),
    }

@app.post("/api/core/install", tags=["core"])
def manager_core_install(body: dict[str, Any]) -> dict[str, Any]:
    """Install or update only the official Core in the dedicated Manager-owned path."""
    if set(body) - {"version"}:
        raise HTTPException(status_code=422, detail="Only the version field is accepted.")
    version = body.get("version", "latest")
    if not isinstance(version, str) or (version != "latest" and not VERSION_PATTERN.fullmatch(version)):
        raise HTTPException(status_code=422, detail="Version must be 'latest' or an exact release version.")
    return _core_api_call(install_core, version)




@app.post("/api/core/tunnels/resolve", tags=["core"])
def manager_core_tunnels_resolve(body: dict[str, Any]) -> dict[str, Any]:
    """Resolve and compile a shared manifest against private local drafts; never stage or start Core."""
    if set(body) != {"manifest", "local_role"}:
        raise HTTPException(
            status_code=422,
            detail="Only manifest and local_role fields are accepted.",
        )
    try:
        resolved = resolve_local_multi_tunnel_manifest(
            _tunnel_database_path(),
            body["manifest"],
            body["local_role"],
        )
    except MultiTunnelResolutionError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": str(exc)},
        ) from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Saved tunnel storage is unavailable.") from None
    return public_multi_tunnel_resolution(resolved)


@app.post("/api/core/tunnels/prepare", tags=["core"])
def manager_core_tunnels_prepare(body: dict[str, Any]) -> dict[str, Any]:
    """Stage a complete local multi-tunnel candidate; do not write active Core files or start the service."""
    required = {"deployment_id", "manifest", "local_role"}
    allowed = required | {"ttl_seconds"}
    if not required.issubset(body) or set(body) - allowed:
        raise HTTPException(
            status_code=422,
            detail="Required fields are deployment_id, manifest and local_role; only ttl_seconds is optional.",
        )
    ttl_seconds = body.get("ttl_seconds", 300)
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 30 <= ttl_seconds <= 600:
        raise HTTPException(status_code=422, detail="ttl_seconds must be an integer between 30 and 600.")
    try:
        resolved = resolve_local_multi_tunnel_manifest(
            _tunnel_database_path(),
            body["manifest"],
            body["local_role"],
        )
    except MultiTunnelResolutionError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": str(exc)},
        ) from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Saved tunnel storage is unavailable.") from None

    receipt = _core_api_call(
        prepare_core_multi_tunnel_candidate,
        resolved["tunnels"],
        body["local_role"],
        body["deployment_id"],
        resolved["manifest_sha256"],
        resolved["generation_sha256"],
        ttl_seconds,
    )
    return {
        "prepared": True,
        "candidate": receipt,
        "resolution": public_multi_tunnel_resolution(resolved),
        "candidate_files_staged": True,
        "active_core_files_changed": False,
        "core_service_changed": False,
        "peer_contacted": False,
        "runtime_validation_required": True,
        "runtime_validation_performed": False,
        "message": "A complete hash-bound multi-tunnel candidate was staged locally. Active Core files and service state were not changed. Exact-build configuration acceptance, service startup, protocol/application traffic, health and rollback remain a separate, explicitly authorized non-production operational acceptance gate; no runtime sandbox or separate Core startup probe was run.",
    }


@app.post("/api/core/tunnels/candidates/{candidate_id}/discard", tags=["core"])
def manager_core_multi_tunnel_candidate_discard(
    candidate_id: str,
    body: dict[str, Any],
) -> dict[str, Any]:
    """Discard only the matching staged multi-tunnel candidate using its one-time token."""
    if set(body) != {"deployment_id", "prepare_token"}:
        raise HTTPException(status_code=422, detail="Only deployment_id and prepare_token are accepted.")
    result = _core_api_call(
        discard_prepared_core_multi_tunnel_candidate,
        candidate_id,
        body["deployment_id"],
        body["prepare_token"],
    )
    return {
        **result,
        "active_core_changed": False,
        "core_service_changed": False,
        "peer_contacted": False,
    }


@app.get("/api/core/tunnels", tags=["core"])
def manager_core_tunnels_list() -> dict[str, Any]:
    """List metadata for this host's registered Manager-owned Core tunnels."""
    return _core_api_call(list_core_tunnels)


@app.get("/api/core/tunnels/{tunnel_id}", tags=["core"])
def manager_core_tunnel_detail(tunnel_id: str) -> dict[str, Any]:
    """Return one exact Manager-owned tunnel graph to the authenticated local editor."""
    return _core_api_call(get_core_tunnel, tunnel_id)


@app.put("/api/core/tunnels/{tunnel_id}", tags=["core"])
def manager_core_tunnel_update(tunnel_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Update only one Manager-owned tunnel; the Core must already be stopped."""
    if set(body) != {"name", "config"}:
        raise HTTPException(status_code=422, detail="Only name and config fields are accepted.")
    if not isinstance(body.get("name"), str) or not isinstance(body.get("config"), dict):
        raise HTTPException(status_code=422, detail="Tunnel name and configuration are required.")
    return _core_api_call(update_core_tunnel, tunnel_id, body["name"], body["config"])


@app.post("/api/core/tunnels/register", tags=["core"])
def manager_core_tunnel_register(body: dict[str, Any]) -> dict[str, Any]:
    """Register one saved local endpoint draft without changing other registered tunnels."""
    if set(body) != {"draft_id"} or not isinstance(body.get("draft_id"), str):
        raise HTTPException(status_code=422, detail="Only a saved draft_id is accepted.")
    try:
        draft = get_tunnel_design(_tunnel_database_path(), body["draft_id"])
    except TunnelDesignInvalid:
        raise HTTPException(status_code=400, detail="Saved tunnel draft ID is invalid.") from None
    except TunnelDesignNotFound:
        raise HTTPException(status_code=404, detail="Saved tunnel draft was not found.") from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Saved tunnel storage is unavailable.") from None
    design = draft["design"]
    try:
        compiled = compile_config_pair({
            "client_endpoint": design["endpoints"]["client"],
            "server_endpoint": design["endpoints"]["server"],
            "client_config": design["client_config"],
            "server_config": design["server_config"],
            "pairs": design["pairs"],
        })
    except ConfigCompileError:
        raise HTTPException(status_code=503, detail="Saved tunnel pair validation is unavailable.") from None
    if compiled.get("compiled") is not True:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Both endpoint graphs and their declared node pairs must pass validation before registration.",
                "errors": compiled.get("errors", []),
            },
        )
    role = draft["local_role"]
    selected_config = compiled["artifacts"][role]["config"]
    registration = _core_api_call(
        register_core_tunnel,
        draft["tunnel_id"],
        draft["name"],
        selected_config,
        role,
    )
    return {
        "registered": True,
        "draft_id": draft["tunnel_id"],
        "tunnel": registration,
        "message": "The selected draft was registered in this host's Core. Core remains stopped until explicitly started.",
    }


@app.post("/api/core/tunnels/transfer-client", tags=["core"])
async def manager_core_tunnel_transfer_client(body: dict[str, Any]) -> dict[str, Any]:
    """Transfer only the generated Client endpoint to a paired Manager over authenticated Agent mTLS."""
    required = {"draft_id", "remote_profile_id", "listen_address", "listen_port"}
    if set(body) != required:
        raise HTTPException(
            status_code=422,
            detail="Only draft_id, remote_profile_id, listen_address and listen_port are accepted.",
        )
    if (
        not isinstance(body.get("draft_id"), str)
        or not isinstance(body.get("remote_profile_id"), str)
        or not isinstance(body.get("listen_address"), str)
        or isinstance(body.get("listen_port"), bool)
        or not isinstance(body.get("listen_port"), int)
    ):
        raise HTTPException(status_code=422, detail="Client transfer identifiers or listener settings are invalid.")
    try:
        return await transfer_saved_client_tunnel(
            _manager_state_directory(),
            _tunnel_database_path(),
            draft_id=body["draft_id"],
            remote_profile_id=body["remote_profile_id"],
            listen_address=body["listen_address"],
            listen_port=body["listen_port"],
        )
    except AgentTunnelTransferError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@app.delete("/api/core/tunnels/{tunnel_id}", tags=["core"])
def manager_core_tunnel_remove(tunnel_id: str) -> dict[str, Any]:
    """Remove only one registered tunnel from the local Manager-owned Core generation."""
    return _core_api_call(remove_core_tunnel, tunnel_id)


@app.post("/api/core/tunnels/rollback", tags=["core"])
def manager_core_tunnel_generation_rollback() -> dict[str, Any]:
    """Restore the previous complete Manager-owned Core tunnel generation."""
    return _core_api_call(rollback_core_tunnel_generation)


@app.post("/api/core/config/register", tags=["core"])
def manager_core_register_config(body: dict[str, Any]) -> dict[str, Any]:
    """Generate, validate and register only one endpoint from a local topology blueprint."""
    if not {"role", "topology"}.issubset(body) or set(body) - {"role", "topology", "skip_runtime_validation"}:
        raise HTTPException(
            status_code=422,
            detail="Only role, topology and optional skip_runtime_validation fields are accepted.",
        )
    _skip_runtime_validation_flag(body)
    role = body.get("role")
    if role not in {"client", "server"}:
        raise HTTPException(status_code=422, detail="Role must be client or server.")

    topology = body.get("topology")
    if not isinstance(topology, dict):
        raise HTTPException(status_code=422, detail="A topology blueprint object is required.")
    if set(topology) - {"template", "client_endpoint", "server_endpoint", "client", "server", "encryption"}:
        raise HTTPException(status_code=422, detail="The topology blueprint contains unsupported fields.")

    shapes = {
        "client_endpoint": ({"id", "label"}, {"id"}),
        "server_endpoint": ({"id", "label"}, {"id"}),
        "client": ({"listen_address", "listen_port", "remote_address", "remote_port"}, {"listen_address", "listen_port", "remote_address", "remote_port"}),
        "server": ({"listen_address", "listen_port", "destination_address", "destination_port"}, {"listen_address", "listen_port", "destination_address", "destination_port"}),
        "encryption": ({"password", "salt", "kdf_iterations", "algorithm"}, {"password"}),
    }
    for field in ("client_endpoint", "server_endpoint", "client", "server"):
        value = topology.get(field)
        allowed, required = shapes[field]
        if not isinstance(value, dict) or set(value) - allowed or not required.issubset(value):
            raise HTTPException(status_code=422, detail=f"The {field} blueprint fields are invalid.")
    if "encryption" in topology:
        value = topology["encryption"]
        allowed, required = shapes["encryption"]
        if not isinstance(value, dict) or set(value) - allowed or not required.issubset(value):
            raise HTTPException(status_code=422, detail="The encryption blueprint fields are invalid.")

    try:
        generated = build_topology(topology)
    except ConfigCompileError:
        raise HTTPException(status_code=503, detail="The topology compiler is unavailable.") from None
    artifacts = generated.get("artifacts")
    if generated.get("built") is not True or not isinstance(artifacts, dict):
        raise HTTPException(status_code=422, detail="The topology blueprint did not produce two valid Manager-generated configs.")

    client_artifact = artifacts.get("client")
    server_artifact = artifacts.get("server")
    client_config = client_artifact.get("config") if isinstance(client_artifact, dict) else None
    server_config = server_artifact.get("config") if isinstance(server_artifact, dict) else None
    pair_manifest = generated.get("pair_manifest")
    if not isinstance(client_config, dict) or not isinstance(server_config, dict) or not isinstance(pair_manifest, list):
        raise HTTPException(status_code=422, detail="The generated topology artifacts are incomplete.")

    try:
        pair_validation = validate_config_pair({
            "client_config": client_config,
            "server_config": server_config,
            "pairs": pair_manifest,
        })
    except PairValidationError:
        raise HTTPException(status_code=503, detail="Config pair validation is unavailable.") from None
    if pair_validation.get("valid") is not True:
        raise HTTPException(status_code=422, detail="Both generated endpoint graphs and their declared pairs must pass validation.")

    selected_config = client_config if role == "client" else server_config
    port_report = _core_api_call(check_core_config_ports, selected_config, role)
    if port_report.get("status") != "clear":
        conflict = port_report.get("status") == "conflict"
        return JSONResponse(
            status_code=409,
            content={
                "code": "listener_conflict" if conflict else "port_check_inconclusive",
                "message": (
                    "One or more selected Manager-owned listener ports overlap an existing TCP listener. No config was registered."
                    if conflict else
                    "The selected listener ports could not be checked safely. No config was registered."
                ),
                "port_check": port_report,
            },
        )

    # RED LINE D: never invoke the frozen runtime sandbox from an API workflow.
    registration = _core_api_call(register_core_config, selected_config, role)
    service = registration.get("status", {}).get("service", {})
    return {
        "registered": True,
        "role": role,
        "config_id": registration["config_id"],
        "config_sha256": registration["config_sha256"],
        "nodes_sha256": registration["nodes_sha256"],
        "node_count": registration["node_count"],
        "waterwall_version": None,
        "runtime_validation_skipped": True,
        "runtime_validation_performed": False,
        "runtime_validation_status": "disabled_by_project_policy",
        "config_ready": service.get("config_ready") is True,
        "service_active": service.get("active_state") == "active",
        "message": (
            "Only this Manager's selected endpoint config was registered after graph/pair and listener-port validation. "
            "No runtime sandbox or Core startup probe was run, per project policy."
        ) + " The Core service was not started and no remote host or unmanaged resource was changed.",
    }


@app.post("/api/tunnel-bundle/export", tags=["core"])
def export_client_tunnel_bundle(body: dict[str, Any]) -> dict[str, Any]:
    """Create a portable copy/paste bundle from the generated Client graph only."""
    if set(body) != {"client_config", "server_config", "pairs"}:
        raise HTTPException(
            status_code=422,
            detail="Only client_config, server_config and pairs are accepted.",
        )
    client_config = body.get("client_config")
    server_config = body.get("server_config")
    pairs = body.get("pairs")
    if not isinstance(client_config, dict) or not isinstance(server_config, dict) or not isinstance(pairs, list):
        raise HTTPException(status_code=422, detail="Both endpoint configs and the pair manifest must be valid objects.")
    try:
        pair_validation = validate_config_pair({
            "client_config": client_config,
            "server_config": server_config,
            "pairs": pairs,
        })
    except PairValidationError:
        raise HTTPException(status_code=503, detail="Config pair validation is unavailable.") from None
    if pair_validation.get("valid") is not True:
        raise HTTPException(
            status_code=422,
            detail="The Client and Server graphs must pass pair validation before a share code can be created.",
        )
    client_validation = validate_config_graph(client_config)
    server_validation = validate_config_graph(server_config)
    if client_validation.get("valid") is not True or server_validation.get("valid") is not True:
        raise HTTPException(
            status_code=422,
            detail="Both generated endpoint graphs must pass schema and graph validation before export.",
        )
    try:
        bundle = create_client_tunnel_bundle(client_config)
    except TunnelBundleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return {
        **bundle,
        "message": (
            "The WWM1 code contains only the Client endpoint and public Server address/port. "
            "It does not contain the Server graph or its final local-service destination."
        ),
        "security_note": (
            "Base64 is not encryption and the SHA-256 checksum is not a digital signature. "
            "The code includes the shared tunnel credential; share it only with the intended Client operator."
        ),
    }





@app.post("/api/tunnel-bundle/template/export", tags=["tunnels"])
def export_short_lived_client_endpoint_code(body: dict[str, Any]) -> dict[str, Any]:
    """Create a five-minute Client-only code from a locally saved Server-side design."""
    if set(body) != {"draft_id"} or not isinstance(body.get("draft_id"), str):
        raise HTTPException(status_code=422, detail="Only a saved Server-side draft_id is accepted.")
    try:
        draft = get_tunnel_design(_tunnel_database_path(), body["draft_id"])
    except TunnelDesignInvalid:
        raise HTTPException(status_code=400, detail="Saved tunnel draft ID is invalid.") from None
    except TunnelDesignNotFound:
        raise HTTPException(status_code=404, detail="Saved tunnel draft was not found.") from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Saved tunnel storage is unavailable.") from None
    if draft.get("local_role") != "server":
        raise HTTPException(status_code=409, detail="Select a saved design whose local role is Server.")

    design = draft.get("design")
    try:
        validated_design = validate_tunnel_design(design)
        compilation = compile_config_pair({
            "client_endpoint": validated_design["endpoints"]["client"],
            "server_endpoint": validated_design["endpoints"]["server"],
            "client_config": validated_design["client_config"],
            "server_config": validated_design["server_config"],
            "pairs": validated_design["pairs"],
        })
    except (TunnelDesignInvalid, ConfigCompileError, KeyError, TypeError):
        raise HTTPException(status_code=422, detail="The saved Client/Server design could not be validated and compiled.") from None
    if compilation.get("compiled") is not True:
        return JSONResponse(
            status_code=422,
            content={
                "detail": "Both endpoint graphs and their pair mappings must pass validation before a Client code can be created.",
                "errors": compilation.get("errors", []),
                "warnings": compilation.get("warnings", []),
            },
        )

    artifacts = compilation.get("artifacts")
    client_artifact = artifacts.get("client") if isinstance(artifacts, dict) else None
    client_config = client_artifact.get("config") if isinstance(client_artifact, dict) else None
    if not isinstance(client_config, dict):
        raise HTTPException(status_code=422, detail="The compiled Client endpoint is incomplete.")
    client_validation = validate_config_graph(client_config)
    if client_validation.get("valid") is not True:
        raise HTTPException(status_code=422, detail="The compiled Client endpoint failed schema or graph validation.")
    try:
        bundle = create_client_template_bundle(client_config, name=draft["name"])
    except ClientTemplateBundleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return {
        **bundle,
        "message": (
            "A WWM-TEMPLATE1 code with a declared five-minute expiry was created after both endpoint graphs and their pair mappings passed "
            "local validation. The code contains only the Client endpoint graph; it does not contain the Server graph, "
            "the Server's final local-service destination, Manager identities or private Manager keys."
        ),
        "security_note": (
            "The code is Base64URL, not encryption. It may contain Client-side passwords, private keys or shared tunnel "
            "credentials. The SHA-256 checksum detects accidental corruption but is not a digital signature or MAC; anyone holding the code can alter the payload or declared expiry and recompute it. "
            "The existing HTTP-only panel transmits it without HTTP encryption; use only a trusted private network "
            "path. Share the complete code privately with only the intended Client operator."
        ),
    }


@app.post("/api/tunnel-bundle/template/import", tags=["tunnels"], status_code=201)
def import_short_lived_client_endpoint_code(body: dict[str, Any]) -> dict[str, Any]:
    """Consume one unexpired code on this Manager and save only its Client endpoint as a private draft."""
    if set(body) != {"code"} or not isinstance(body.get("code"), str):
        raise HTTPException(status_code=422, detail="Only the WWM-TEMPLATE1 code field is accepted.")
    try:
        bundle = parse_client_template_bundle(body["code"])
    except ClientTemplateBundleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    graph_validation = validate_config_graph(bundle["client_config"])
    if graph_validation.get("valid") is not True:
        raise HTTPException(
            status_code=422,
            detail="The imported Client endpoint did not pass this Manager's local schema and graph validation.",
        )
    try:
        saved = create_imported_endpoint_draft(
            _tunnel_database_path(),
            name=bundle["name"],
            config=bundle["client_config"],
            nonce=bundle["nonce"],
            code_sha256=bundle["sha256"],
            expires_at=bundle["expires_at"],
        )
    except TemplateCodeAlreadyUsed as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except TunnelStoreFull as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except TunnelDesignInvalid as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Private endpoint-draft storage is unavailable.") from None

    return {
        "imported": True,
        "endpoint_draft": {
            "endpoint_id": saved["endpoint_id"],
            "name": saved["name"],
            "local_role": saved["local_role"],
            "status": saved["status"],
            "node_count": saved["node_count"],
            "source_code_sha256": saved["source_code_sha256"],
            "created_at": saved["created_at"],
        },
        "validation": {
            "valid": True,
            "nodes_checked": graph_validation.get("nodes_checked"),
            "warnings": graph_validation.get("warnings", []),
        },
        "message": (
            "Only the Client endpoint graph was saved in this Manager's private endpoint-draft library. "
            "No Server graph, Core config, file, service, network setting or remote host was changed. "
            "The code is now consumed on this receiving Manager."
        ),
        "security_note": (
            "The imported endpoint may contain credentials or private keys. It is stored in this Manager's "
            "owner-only tunnel database and must be treated as secret. The code arrived over the existing "
            "HTTP-only panel without HTTP encryption; use only a trusted private network path."
        ),
    }


@app.get("/api/tunnel-endpoints", tags=["tunnels"])
def imported_endpoint_drafts_list() -> dict[str, Any]:
    """List imported Client endpoint drafts without returning their graph settings."""
    try:
        return list_endpoint_drafts(_tunnel_database_path())
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Private endpoint-draft storage is unavailable.") from None


@app.get("/api/tunnel-endpoints/{endpoint_id}", tags=["tunnels"])
def imported_endpoint_draft_get(endpoint_id: str) -> dict[str, Any]:
    """Load one exact local Client endpoint draft, including its private config."""
    try:
        return get_endpoint_draft(_tunnel_database_path(), endpoint_id)
    except TunnelDesignInvalid:
        raise HTTPException(status_code=400, detail="Imported endpoint draft ID is invalid.") from None
    except EndpointDraftNotFound:
        raise HTTPException(status_code=404, detail="Imported endpoint draft was not found.") from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Private endpoint-draft storage is unavailable.") from None


@app.delete("/api/tunnel-endpoints/{endpoint_id}", tags=["tunnels"])
def imported_endpoint_draft_delete(endpoint_id: str) -> dict[str, Any]:
    """Delete only the selected imported local endpoint draft; never modify Core."""
    try:
        delete_endpoint_draft(_tunnel_database_path(), endpoint_id)
    except TunnelDesignInvalid:
        raise HTTPException(status_code=400, detail="Imported endpoint draft ID is invalid.") from None
    except EndpointDraftNotFound:
        raise HTTPException(status_code=404, detail="Imported endpoint draft was not found.") from None
    except TunnelStoreUnavailable:
        raise HTTPException(status_code=503, detail="Private endpoint-draft storage is unavailable.") from None
    return {"deleted": True, "endpoint_id": endpoint_id, "status": "draft"}


@app.post("/api/tunnel-bundle/advanced/export", tags=["tunnels"])
def export_advanced_tunnel_bundle(body: dict[str, Any]) -> Any:
    """Create a copy/paste bundle containing both complete endpoint graphs and pair mappings."""
    if set(body) != {"design"}:
        raise HTTPException(status_code=422, detail="Only the design field is accepted.")
    try:
        design = validate_tunnel_design(body.get("design"))
    except TunnelDesignInvalid as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    try:
        compilation = compile_config_pair({
            "client_endpoint": design["endpoints"]["client"],
            "server_endpoint": design["endpoints"]["server"],
            "client_config": design["client_config"],
            "server_config": design["server_config"],
            "pairs": design["pairs"],
        })
    except ConfigCompileError:
        raise HTTPException(status_code=503, detail="Config pair compiler is unavailable.") from None
    if compilation.get("compiled") is not True:
        return JSONResponse(
            status_code=422,
            content={
                "detail": "Both endpoint graphs and their declared node pairs must pass validation before export.",
                "errors": compilation.get("errors", []),
                "warnings": compilation.get("warnings", []),
            },
        )
    try:
        bundle = create_advanced_tunnel_bundle(design)
    except AdvancedTunnelBundleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return {
        **bundle,
        "message": "The code contains both endpoint graphs, endpoint labels, node-pair mappings and their settings.",
        "security_note": (
            "Base64 is not encryption and the SHA-256 checksum is not a digital signature. "
            "The code may contain passwords, private keys or shared secrets from either endpoint. "
            "Anyone who receives it can read those values; share it only through a private channel with the intended recipient."
        ),
    }


@app.post("/api/tunnel-bundle/advanced/import", tags=["tunnels"])
def import_advanced_tunnel_bundle(body: dict[str, Any]) -> Any:
    """Decode and validate a full advanced design for the editor; never deploy or register it."""
    if set(body) != {"code"}:
        raise HTTPException(status_code=422, detail="Only the code field is accepted.")
    try:
        bundle = parse_advanced_tunnel_bundle(body.get("code"))
    except AdvancedTunnelBundleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    design = bundle["design"]
    try:
        compilation = compile_config_pair({
            "client_endpoint": design["endpoints"]["client"],
            "server_endpoint": design["endpoints"]["server"],
            "client_config": design["client_config"],
            "server_config": design["server_config"],
            "pairs": design["pairs"],
        })
    except ConfigCompileError:
        raise HTTPException(status_code=503, detail="Config pair compiler is unavailable.") from None
    if compilation.get("compiled") is not True:
        return JSONResponse(
            status_code=422,
            content={
                "detail": "The imported endpoint graphs and node-pair mappings did not pass validation.",
                "errors": compilation.get("errors", []),
                "warnings": compilation.get("warnings", []),
            },
        )
    return {
        "imported": True,
        "design": design,
        "validation": {
            "valid": True,
            "client_node_count": len(design["client_config"]["nodes"]),
            "server_node_count": len(design["server_config"]["nodes"]),
            "pair_count": len(design["pairs"]),
        },
        "message": (
            "The full design code passed local graph, schema and pair compilation checks and was loaded into the editor. "
            "No Core config was registered, no file was written and no service or remote host was changed."
        ),
        "security_note": "The imported design contains the original endpoint settings and may include secrets. Keep it private.",
    }


@app.post("/api/core/config/import-client-bundle", tags=["core"])
def manager_core_import_client_bundle(body: dict[str, Any]) -> Any:
    """Validate and register only the local Client graph carried by a WWM1 bundle."""
    if set(body) != {"code", "listen_address", "listen_port"}:
        raise HTTPException(
            status_code=422,
            detail="Only code, listen_address and listen_port are accepted.",
        )
    listen_address = body.get("listen_address")
    listen_port = body.get("listen_port")
    if not isinstance(listen_address, str) or isinstance(listen_port, bool) or not isinstance(listen_port, int):
        raise HTTPException(status_code=422, detail="Client listen address and port have invalid types.")
    try:
        bundle = parse_client_tunnel_bundle(body.get("code"))
        client_config = set_client_listener(
            bundle["client_config"],
            listen_address,
            listen_port,
        )
    except TunnelBundleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    graph_validation = validate_config_graph(client_config)
    if graph_validation.get("valid") is not True:
        raise HTTPException(
            status_code=422,
            detail="The imported Client graph did not pass local schema and graph validation.",
        )

    port_report = _core_api_call(check_core_config_ports, client_config, "client")
    if port_report.get("status") != "clear":
        conflict = port_report.get("status") == "conflict"
        return JSONResponse(
            status_code=409,
            content={
                "code": "listener_conflict" if conflict else "port_check_inconclusive",
                "message": (
                    "The selected Client listener port overlaps an existing TCP listener. No config was registered."
                    if conflict else
                    "The selected Client listener port could not be checked safely. No config was registered."
                ),
                "port_check": port_report,
            },
        )

    registration = _core_api_call(register_core_config, client_config, "client")
    service = registration.get("status", {}).get("service", {})
    return {
        "imported": True,
        "role": "client",
        "server": bundle["server"],
        "encrypted": bundle["encrypted"],
        "config_id": registration["config_id"],
        "config_sha256": registration["config_sha256"],
        "nodes_sha256": registration["nodes_sha256"],
        "node_count": registration["node_count"],
        "config_ready": service.get("config_ready") is True,
        "service_active": service.get("active_state") == "active",
        "runtime_validation_skipped": True,
        "message": (
            "The WWM1 Client graph passed local schema/graph and listener-port checks and was registered on this Manager. "
            "The Core service was not started; review the target Server and start the Client explicitly."
        ),
        "security_note": "The imported Base64 code contains the shared tunnel credential. Keep it private.",
    }


@app.post("/api/core/config/prepare", tags=["core"])
def manager_core_prepare_config(body: dict[str, Any]) -> dict[str, Any]:
    """Validate both generated graphs and stage only this Manager's selected endpoint."""
    allowed_fields = {"deployment_id", "role", "topology", "ttl_seconds", "skip_runtime_validation"}
    required_fields = {"deployment_id", "role", "topology"}
    if not required_fields.issubset(body) or set(body) - allowed_fields:
        raise HTTPException(
            status_code=422,
            detail="Only deployment_id, role, topology, optional ttl_seconds and optional skip_runtime_validation fields are accepted.",
        )
    _skip_runtime_validation_flag(body)
    role = body.get("role")
    if role not in {"client", "server"}:
        raise HTTPException(status_code=422, detail="Role must be client or server.")
    raw_deployment_id = body.get("deployment_id")
    try:
        deployment_id = str(uuid.UUID(raw_deployment_id))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=422, detail="A canonical deployment UUID is required.") from None
    if deployment_id != raw_deployment_id:
        raise HTTPException(status_code=422, detail="A canonical lowercase deployment UUID is required.")
    ttl_seconds = body.get("ttl_seconds", 300)
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 30 <= ttl_seconds <= 600:
        raise HTTPException(status_code=422, detail="ttl_seconds must be an integer from 30 to 600.")

    topology = body.get("topology")
    if not isinstance(topology, dict):
        raise HTTPException(status_code=422, detail="A topology blueprint object is required.")
    try:
        topology_digest = topology_blueprint_sha256(topology)
    except DeploymentProtocolError:
        raise HTTPException(
            status_code=422,
            detail="The topology blueprint does not match the strict two-host prepare contract.",
        ) from None

    try:
        generated = build_topology(topology)
    except ConfigCompileError:
        raise HTTPException(status_code=503, detail="The topology compiler is unavailable.") from None
    artifacts = generated.get("artifacts")
    if generated.get("built") is not True or not isinstance(artifacts, dict):
        raise HTTPException(
            status_code=422,
            detail="The topology blueprint did not produce two valid Manager-generated configs.",
        )
    client_artifact = artifacts.get("client")
    server_artifact = artifacts.get("server")
    client_config = client_artifact.get("config") if isinstance(client_artifact, dict) else None
    server_config = server_artifact.get("config") if isinstance(server_artifact, dict) else None
    pair_manifest = generated.get("pair_manifest")
    if not isinstance(client_config, dict) or not isinstance(server_config, dict) or not isinstance(pair_manifest, list):
        raise HTTPException(status_code=422, detail="The generated topology artifacts are incomplete.")

    try:
        pair_validation = validate_config_pair({
            "client_config": client_config,
            "server_config": server_config,
            "pairs": pair_manifest,
        })
    except PairValidationError:
        raise HTTPException(status_code=503, detail="Config pair validation is unavailable.") from None
    if pair_validation.get("valid") is not True:
        raise HTTPException(
            status_code=422,
            detail="Both generated endpoint graphs and their declared pairs must pass validation.",
        )

    selected_config = client_config if role == "client" else server_config
    port_report = _core_api_call(check_core_config_ports, selected_config, role)
    if port_report.get("status") != "clear":
        conflict = port_report.get("status") == "conflict"
        return JSONResponse(
            status_code=409,
            content={
                "code": "listener_conflict" if conflict else "port_check_inconclusive",
                "message": (
                    "The selected endpoint listener ports overlap an existing TCP listener. No candidate was staged."
                    if conflict else
                    "The selected listener ports could not be checked safely. No candidate was staged."
                ),
                "port_check": port_report,
            },
        )

    # RED LINE D: Prepare must not launch an isolated Core process or runtime sandbox.
    # Exact installed-build capability evidence is checked at the activation boundary.
    candidate = _core_api_call(
        prepare_core_config_candidate,
        selected_config,
        role,
        deployment_id,
        topology_digest,
        ttl_seconds,
    )
    return {
        "prepared": True,
        "operation": "waterwall.config.prepared",
        **candidate,
        "runtime_validation_skipped": True,
        "runtime_validation_performed": False,
        "runtime_validation_status": "disabled_by_project_policy",
        "message": (
            "Only this Manager's local endpoint candidate was staged and hash-bound after source/schema/pair and listener-port validation. "
            "No runtime sandbox or Core startup probe was run, per project policy."
        ) + " The active config, Core service state and unmanaged host resources were not changed.",
    }


@app.post("/api/core/config/prepare/cancel", tags=["core"])
def manager_core_prepare_cancel(body: dict[str, Any]) -> dict[str, Any]:
    """Discard exactly one candidate using its deployment, ID and one-time capability."""
    if set(body) != {"deployment_id", "candidate_id", "prepare_token"}:
        raise HTTPException(
            status_code=422,
            detail="Only deployment_id, candidate_id and prepare_token fields are accepted.",
        )
    deployment_id = body.get("deployment_id")
    candidate_id = body.get("candidate_id")
    prepare_token = body.get("prepare_token")
    return _core_api_call(
        discard_prepared_core_config,
        candidate_id,
        deployment_id,
        prepare_token,
    )




@app.post("/api/core/multi-tunnel/deployment/prepare", tags=["core"], response_model=None)
async def manager_core_multi_tunnel_deployment_prepare(body: dict[str, Any]) -> Any:
    """Stage and compare one exact multi-tunnel candidate on both Managers; never commit or activate."""
    allowed_fields = {
        "deployment_id", "manifest", "local_role", "remote_profile_id", "timeout_seconds",
    }
    required_fields = {"deployment_id", "manifest", "local_role", "remote_profile_id"}
    if not required_fields.issubset(body) or set(body) - allowed_fields:
        raise HTTPException(
            status_code=422,
            detail="Required fields are deployment_id, manifest, local_role and remote_profile_id; timeout_seconds is optional.",
        )
    timeout_seconds = body.get("timeout_seconds", 20.0)
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not 2.0 <= timeout_seconds <= 20.0
        or not isinstance(body.get("deployment_id"), str)
        or not isinstance(body.get("manifest"), dict)
        or not isinstance(body.get("local_role"), str)
        or body.get("local_role") not in {"client", "server"}
        or not isinstance(body.get("remote_profile_id"), str)
    ):
        raise HTTPException(status_code=422, detail="Multi-tunnel deployment identifiers, manifest, role or timeout are invalid.")
    try:
        result = await prepare_multi_tunnel_two_host_deployment(
            _manager_state_directory(),
            deployment_id=body["deployment_id"],
            manifest=body["manifest"],
            local_role=body["local_role"],
            remote_profile_id=body["remote_profile_id"],
            timeout_seconds=float(timeout_seconds),
        )
    except AgentDeploymentCoordinatorError:
        raise HTTPException(
            status_code=409,
            detail="Two-host multi-tunnel preparation was rejected by local validation or peer configuration.",
        ) from None
    if result.get("state") != "prepared":
        return JSONResponse(status_code=502, content=result)
    return result


@app.get("/api/core/multi-tunnel/deployments/{deployment_id}", tags=["core"])
def manager_core_multi_tunnel_deployment_status(deployment_id: str) -> dict[str, Any]:
    """Return sanitized status for one encrypted two-host multi-tunnel prepare record."""
    try:
        return get_multi_tunnel_two_host_deployment(_manager_state_directory(), deployment_id)
    except AgentDeploymentCoordinatorError:
        raise HTTPException(status_code=404, detail="Multi-tunnel deployment record was not found or is invalid.") from None


@app.post("/api/core/multi-tunnel/deployments/{deployment_id}/cancel", tags=["core"], response_model=None)
async def manager_core_multi_tunnel_deployment_cancel(deployment_id: str) -> Any:
    """Cancel only the two exact staged candidates recorded for this multi-tunnel deployment."""
    try:
        result = await cancel_multi_tunnel_two_host_deployment(_manager_state_directory(), deployment_id)
    except AgentDeploymentCoordinatorError:
        raise HTTPException(status_code=409, detail="Multi-tunnel deployment cancellation was rejected or remains in progress.") from None
    if result.get("cleanup_required") is True or result.get("state") == "partial_outcome_unknown":
        return JSONResponse(status_code=503, content=result)
    return result


@app.post("/api/core/multi-tunnel/deployments/{deployment_id}/deploy", tags=["core"], response_model=None)
async def manager_core_multi_tunnel_deployment_deploy(deployment_id: str) -> Any:
    """Explicit live cutover for two already-prepared exact multi-tunnel generations."""
    try:
        result = await deploy_multi_tunnel_two_host_deployment(
            _manager_state_directory(),
            deployment_id,
        )
    except AgentDeploymentCoordinatorError:
        raise HTTPException(
            status_code=409,
            detail="Two-host multi-tunnel Commit/Verify/Activate was rejected or requires recovery.",
        ) from None
    if result.get("state") == "rollback_required":
        return JSONResponse(status_code=503, content=result)
    if result.get("failure_code") is not None:
        return JSONResponse(status_code=502, content=result)
    return result


@app.post("/api/core/multi-tunnel/deployments/{deployment_id}/rollback", tags=["core"], response_model=None)
async def manager_core_multi_tunnel_deployment_rollback(deployment_id: str) -> Any:
    """Explicitly roll back the exact committed two-host multi-tunnel generations."""
    try:
        result = await rollback_multi_tunnel_two_host_deployment(
            _manager_state_directory(),
            deployment_id,
        )
    except AgentDeploymentCoordinatorError:
        raise HTTPException(
            status_code=409,
            detail="Two-host multi-tunnel Rollback was rejected or is not available for this deployment.",
        ) from None
    if result.get("state") == "rollback_required":
        return JSONResponse(status_code=503, content=result)
    return result


@app.post("/api/core/config/deployment/prepare", tags=["core"], response_model=None)
async def manager_core_deployment_prepare(body: dict[str, Any]) -> Any:
    """Prepare this Manager's local endpoint and one explicitly configured remote endpoint."""
    allowed_fields = {"deployment_id", "topology", "local_role", "remote_profile_id", "skip_runtime_validation"}
    if not {"deployment_id", "topology", "local_role", "remote_profile_id"}.issubset(body) or set(body) - allowed_fields:
        raise HTTPException(
            status_code=422,
            detail="Only deployment_id, topology, local_role, remote_profile_id and optional skip_runtime_validation are accepted.",
        )
    skip_runtime_validation = _skip_runtime_validation_flag(body)
    if (
        not isinstance(body.get("deployment_id"), str)
        or not isinstance(body.get("remote_profile_id"), str)
        or not isinstance(body.get("local_role"), str)
        or body.get("local_role") not in {"client", "server"}
        or not isinstance(body.get("topology"), dict)
    ):
        raise HTTPException(status_code=422, detail="Deployment identifiers, role and topology have invalid types.")
    try:
        result = await prepare_two_host_deployment(
            _manager_state_directory(),
            deployment_id=body["deployment_id"],
            topology=body["topology"],
            local_role=body["local_role"],
            remote_profile_id=body["remote_profile_id"],
            skip_runtime_validation=skip_runtime_validation,
        )
    except AgentDeploymentCoordinatorError:
        raise HTTPException(
            status_code=409,
            detail="Two-host preparation was rejected by local validation or peer configuration.",
        ) from None
    if result.get("state") != "prepared":
        return JSONResponse(status_code=502, content=result)
    return result


@app.post("/api/core/config/deployment/deploy", tags=["core"], response_model=None)
async def manager_core_deployment_deploy(body: dict[str, Any]) -> Any:
    """Prepare and coordinate commit, verification, activation and health for two owned endpoints."""
    allowed_fields = {"deployment_id", "topology", "local_role", "remote_profile_id", "skip_runtime_validation"}
    if not {"deployment_id", "topology", "local_role", "remote_profile_id"}.issubset(body) or set(body) - allowed_fields:
        raise HTTPException(
            status_code=422,
            detail="Only deployment_id, topology, local_role, remote_profile_id and optional skip_runtime_validation are accepted.",
        )
    skip_runtime_validation = _skip_runtime_validation_flag(body)
    if (
        not isinstance(body.get("deployment_id"), str)
        or not isinstance(body.get("remote_profile_id"), str)
        or not isinstance(body.get("local_role"), str)
        or body.get("local_role") not in {"client", "server"}
        or not isinstance(body.get("topology"), dict)
    ):
        raise HTTPException(status_code=422, detail="Deployment identifiers, role and topology have invalid types.")
    try:
        result = await deploy_two_host_deployment(
            _manager_state_directory(),
            deployment_id=body["deployment_id"],
            topology=body["topology"],
            local_role=body["local_role"],
            remote_profile_id=body["remote_profile_id"],
            skip_runtime_validation=skip_runtime_validation,
        )
    except AgentDeploymentCoordinatorError:
        raise HTTPException(
            status_code=409,
            detail="The two-host deployment could not be completed safely.",
        ) from None
    if result.get("state") == "active":
        return result
    if result.get("state") == "rolled_back":
        return JSONResponse(status_code=502, content=result)
    if result.get("state") == "rollback_required":
        return JSONResponse(status_code=503, content=result)
    return JSONResponse(status_code=502, content=result)


@app.get("/api/core/config/deployments/{deployment_id}", tags=["core"])
def manager_core_deployment_status(deployment_id: str) -> dict[str, Any]:
    """Return non-secret status for one encrypted two-host deployment record."""
    try:
        return get_two_host_deployment(_manager_state_directory(), deployment_id)
    except AgentDeploymentCoordinatorError:
        raise HTTPException(status_code=404, detail="Deployment coordinator record was not found or is invalid.") from None


@app.post("/api/core/config/deployments/{deployment_id}/recovery-peer", tags=["core"])
def manager_core_deployment_recovery_peer(
    deployment_id: str,
    body: dict[str, Any],
) -> dict[str, Any]:
    """Attach a renewed, identity-equivalent peer profile for exact cleanup retry."""
    if set(body) != {"remote_profile_id"} or not isinstance(body.get("remote_profile_id"), str):
        raise HTTPException(
            status_code=422,
            detail="Only remote_profile_id is accepted.",
        )
    try:
        return rebind_two_host_deployment_profile(
            _manager_state_directory(),
            deployment_id,
            body["remote_profile_id"],
        )
    except AgentDeploymentCoordinatorError:
        raise HTTPException(
            status_code=409,
            detail="Replacement peer profile does not match the deployment recovery binding.",
        ) from None



@app.post("/api/core/config/deployments/{deployment_id}/rollback", tags=["core"], response_model=None)
async def manager_core_deployment_rollback(deployment_id: str) -> Any:
    """Retry only an incomplete owner-bound compensating rollback."""
    try:
        result = await rollback_two_host_deployment(_manager_state_directory(), deployment_id)
    except AgentDeploymentCoordinatorError:
        raise HTTPException(
            status_code=409,
            detail="This deployment does not have a retryable incomplete rollback.",
        ) from None
    if result.get("state") == "rolled_back":
        return result
    return JSONResponse(status_code=503, content=result)


@app.post("/api/core/config/deployments/{deployment_id}/cancel", tags=["core"], response_model=None)
async def manager_core_deployment_cancel(deployment_id: str) -> Any:
    """Cancel only candidates recorded for this deployment using their encrypted one-time tokens."""
    try:
        result = await cancel_two_host_deployment(_manager_state_directory(), deployment_id)
    except AgentDeploymentCoordinatorError:
        raise HTTPException(status_code=409, detail="Deployment cancellation could not be completed safely.") from None
    if result.get("cleanup_required"):
        return JSONResponse(status_code=502, content=result)
    return result


@app.post("/api/core/config/rollback", tags=["core"])
def manager_core_config_rollback() -> dict[str, Any]:
    """Restore the immediately previous config generation owned by this Manager."""
    return _core_api_call(rollback_core_config)


@app.post("/api/core/service/{action}", tags=["core"])
def manager_core_service_action(action: str) -> dict[str, Any]:
    """Control only waterwall-manager-core.service after ownership verification."""
    if action not in {"start", "stop", "restart"}:
        raise HTTPException(status_code=422, detail="Unsupported Core service action.")
    return _core_api_call(run_core_service_action, action)


@app.post("/api/runtime/probe", tags=["runtime"])
def runtime_probe() -> dict[str, Any]:
    """Probe only the binary registered to this Manager; unmanaged installs are out of scope."""
    return probe_manager_owned_waterwall_binary()



@app.get("/api/runtime/evidence", tags=["runtime"])
def runtime_evidence_history(
    limit: int = Query(20, ge=1, le=100),
    binary_sha256: str | None = Query(None, min_length=64, max_length=64),
) -> dict[str, Any]:
    """Return sanitized runtime history, optionally filtered to one exact local Core build."""
    try:
        return list_runtime_evidence(
            _runtime_evidence_database_path(),
            limit=limit,
            binary_sha256=binary_sha256,
        )
    except RuntimeEvidenceInvalid:
        raise HTTPException(status_code=400, detail="Runtime evidence query is invalid.") from None
    except RuntimeEvidenceStoreError:
        raise HTTPException(status_code=503, detail="Runtime evidence history is unavailable.") from None


@app.post("/api/runtime/validate-pair", tags=["runtime"])
def runtime_validate_pair_disabled() -> None:
    """Retain the legacy route shape but never invoke the frozen runtime sandbox."""
    raise HTTPException(
        status_code=410,
        detail="Isolated runtime validation is disabled by the project owner's policy. No Core process or sandbox was started.",
    )


@app.get("/api/runtime/host-metrics", tags=["runtime"])
def runtime_host_metrics() -> dict[str, Any]:
    """Return a read-only point-in-time host and Manager-process resource snapshot."""
    return collect_host_metrics()


@app.post("/api/runtime/network-metrics/sample", tags=["runtime"])
def runtime_network_metrics_sample(
    history_limit: int = Query(default=60, ge=1, le=120),
) -> dict[str, Any]:
    """Persist one sanitized Manager-visible RX/TX counter sample and return best-effort rates."""
    try:
        return collect_network_metrics(
            _network_metrics_database_path(),
            history_limit=history_limit,
        )
    except NetworkMetricsInvalid:
        raise HTTPException(status_code=400, detail="Network metrics sample request is invalid.") from None
    except NetworkMetricsError:
        raise HTTPException(status_code=503, detail="Private network metrics history is unavailable.") from None



@app.post("/api/runtime/operations/sample", tags=["runtime"])
def runtime_operations_sample(
    history_limit: int = Query(default=60, ge=1, le=120),
) -> dict[str, Any]:
    """Record a private, sanitized operational sample for this Manager and its owned Core only."""
    host_report = collect_host_metrics()
    host = host_report.get("host") if isinstance(host_report, dict) else None

    service_report = discover_manager_core_service()
    services = service_report.get("services", []) if isinstance(service_report, dict) else []
    owned_service = next(
        (
            item for item in services
            if isinstance(item, dict)
            and item.get("unit") == "waterwall-manager-core.service"
            and item.get("inspection_status") == "read"
        ),
        None,
    )

    cgroup_report: dict[str, Any] = {}
    if owned_service is not None:
        cgroup_report = collect_service_cgroup_metrics(owned_service.get("control_group"))

    sample = {
        "host": {
            "uptime_seconds": host.get("uptime_seconds") if isinstance(host, dict) else None,
            "memory_used_percent": host.get("memory_used_percent") if isinstance(host, dict) else None,
        },
        "service": {
            "active_state": owned_service.get("active_state") if owned_service is not None else None,
            "restart_count": owned_service.get("restart_count") if owned_service is not None else None,
        },
        "core": {
            "cpu_usage_usec": (
                cgroup_report.get("cpu", {}).get("usage_usec")
                if isinstance(cgroup_report.get("cpu"), dict) else None
            ),
            "cpu_quota_cores": (
                cgroup_report.get("cpu", {}).get("quota_cores")
                if isinstance(cgroup_report.get("cpu"), dict) else None
            ),
            "memory_usage_percent": (
                cgroup_report.get("memory", {}).get("usage_percent")
                if isinstance(cgroup_report.get("memory"), dict) else None
            ),
            "memory_current_bytes": (
                cgroup_report.get("memory", {}).get("current_bytes")
                if isinstance(cgroup_report.get("memory"), dict) else None
            ),
        },
    }
    try:
        return record_operations_sample(
            _operations_history_database_path(),
            sample,
            limit=history_limit,
        )
    except OperationsHistoryInvalid:
        raise HTTPException(status_code=400, detail="Operational history sample is invalid.") from None
    except OperationsHistoryError:
        raise HTTPException(status_code=503, detail="Private operational history is unavailable.") from None


@app.get("/api/runtime/operations/history", tags=["runtime"])
def runtime_operations_history(
    limit: int = Query(default=60, ge=1, le=120),
) -> dict[str, Any]:
    """Return bounded Manager-local operations history and active read-only alerts."""
    try:
        return list_operations_history(_operations_history_database_path(), limit=limit)
    except OperationsHistoryInvalid:
        raise HTTPException(status_code=400, detail="Operational history query is invalid.") from None
    except OperationsHistoryError:
        raise HTTPException(status_code=503, detail="Private operational history is unavailable.") from None



@app.get("/api/diagnostics/bundle", tags=["diagnostics"])
def manager_diagnostics_bundle() -> Response:
    """Download a bounded diagnostic ZIP containing allowlisted metadata only."""
    from datetime import datetime, timezone

    host_metrics = collect_host_metrics()
    service_report = discover_manager_core_service()
    services = service_report.get("services", []) if isinstance(service_report, dict) else []
    owned_service = next(
        (
            item for item in services
            if isinstance(item, dict)
            and item.get("unit") == "waterwall-manager-core.service"
            and item.get("inspection_status") == "read"
        ),
        None,
    )

    cgroup_report: dict[str, Any] = {}
    process_report: dict[str, Any] = {}
    if owned_service is not None:
        cgroup_report = collect_service_cgroup_metrics(owned_service.get("control_group"))
        pid, reason, verified = resolve_waterwall_service_main_pid("waterwall-manager-core.service")
        if verified:
            process_report = collect_service_process_metrics(pid, unavailable_reason=reason)

    try:
        core_status = get_core_status()
    except CoreLifecycleError:
        core_status = {"installed": False, "ownership": "unknown"}

    try:
        tunnel_report = list_core_tunnels()
    except CoreLifecycleError:
        tunnel_report = {"mode": "empty", "items": [], "total": 0, "history": []}

    try:
        operations_report = list_operations_history(_operations_history_database_path(), limit=30)
    except OperationsHistoryError:
        operations_report = {}

    try:
        audit_report = list_audit_events(_security_database_path(), limit=100)
    except SecurityStoreError:
        audit_report = {}

    try:
        archive = build_diagnostics_bundle(
            app_version=__version__,
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            host_metrics=host_metrics,
            manager_service=owned_service,
            core_cgroup_metrics=cgroup_report,
            core_process_metrics=process_report,
            core_status=core_status,
            tunnel_report=tunnel_report,
            operations_report=operations_report,
            audit_report=audit_report,
        )
    except DiagnosticBundleError:
        raise HTTPException(status_code=503, detail="A sanitized diagnostic bundle could not be created.") from None

    return Response(
        content=archive,
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="waterwall-manager-diagnostics.zip"'},
    )


@app.get("/api/runtime/services", tags=["runtime"])
def runtime_services() -> dict[str, Any]:
    """Expose only the systemd service proven to be owned by this Manager."""
    return discover_manager_core_service()


@app.get("/api/runtime/services/metrics", tags=["runtime"])
def runtime_service_metrics(unit: str = Query(..., min_length=1, max_length=255)) -> dict[str, Any]:
    """Return read-only cgroup-v2 resource counters for one discovered WaterWall service."""
    if not UNIT_NAME_PATTERN.fullmatch(unit):
        raise HTTPException(status_code=400, detail="A valid systemd service unit is required.")

    discovery = discover_manager_core_service()
    service = next(
        (
            item
            for item in discovery.get("services", [])
            if item.get("unit") == unit and item.get("inspection_status") == "read"
        ),
        None,
    )
    if service is None:
        raise HTTPException(status_code=404, detail="The requested WaterWall service was not discovered.")

    return collect_service_cgroup_metrics(service.get("control_group"))


@app.get("/api/runtime/services/process-metrics", tags=["runtime"])
def runtime_service_process_metrics(
    unit: str = Query(..., min_length=1, max_length=255),
) -> dict[str, Any]:
    """Return read-only counters for the verified systemd MainPID of one WaterWall service."""
    if not UNIT_NAME_PATTERN.fullmatch(unit):
        raise HTTPException(status_code=400, detail="A valid systemd service unit is required.")

    discovery = discover_manager_core_service()
    service = next(
        (
            item for item in discovery.get("services", [])
            if item.get("unit") == unit and item.get("inspection_status") == "read"
        ),
        None,
    )
    if service is None:
        raise HTTPException(status_code=404, detail="The requested service is not owned by this Manager.")

    pid, reason, verified = resolve_waterwall_service_main_pid(unit)
    if not verified:
        raise HTTPException(
            status_code=404,
            detail="The requested Manager-owned service could not be verified.",
        )
    return collect_service_process_metrics(pid, unavailable_reason=reason)


@app.get("/api/runtime/services/config", tags=["runtime"])
def runtime_service_config(unit: str = Query(..., min_length=1, max_length=255)) -> dict[str, Any]:
    """Inspect one discovered service's config files without exposing secrets."""
    if not UNIT_NAME_PATTERN.fullmatch(unit):
        raise HTTPException(status_code=400, detail="A valid systemd service unit is required.")

    discovery = discover_manager_core_service()
    service = next(
        (
            item
            for item in discovery.get("services", [])
            if item.get("unit") == unit and item.get("inspection_status") == "read"
        ),
        None,
    )
    if service is None:
        raise HTTPException(status_code=404, detail="The requested WaterWall service was not discovered.")

    return inspect_service_config(service)


@app.get("/api/runtime/services/ports", tags=["runtime"])
def runtime_service_ports(unit: str = Query(..., min_length=1, max_length=255)) -> dict[str, Any]:
    """Observe configured listener ports in procfs without probing or binding sockets."""
    if not UNIT_NAME_PATTERN.fullmatch(unit):
        raise HTTPException(status_code=400, detail="A valid systemd service unit is required.")

    discovery = discover_manager_core_service()
    service = next(
        (
            item
            for item in discovery.get("services", [])
            if item.get("unit") == unit and item.get("inspection_status") == "read"
        ),
        None,
    )
    if service is None:
        raise HTTPException(status_code=404, detail="The requested WaterWall service was not discovered.")

    config_report = inspect_service_config(service)
    return observe_listener_ports(config_report)


@app.get("/{full_path:path}", include_in_schema=False)
async def frontend_file(full_path: str = ""):
    """Serve the built single-page frontend below the secret panel URL path."""
    configured_dir = os.environ.get("WATERWALL_MANAGER_FRONTEND_DIR")
    frontend_dir = (
        Path(configured_dir).resolve()
        if configured_dir
        else Path(__file__).resolve().parents[2] / "frontend" / "dist"
    )
    index_file = frontend_dir / "index.html"
    if not index_file.is_file():
        raise HTTPException(status_code=404, detail="Panel frontend is not installed")
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="Not found")

    requested_file = (frontend_dir / full_path).resolve()
    try:
        requested_file.relative_to(frontend_dir)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc

    if full_path and requested_file.is_file():
        return FileResponse(requested_file)
    return FileResponse(index_file)
