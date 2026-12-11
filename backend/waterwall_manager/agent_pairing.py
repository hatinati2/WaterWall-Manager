"""Copy/paste pairing workflow for two WaterWall Manager installations.

Only public Agent identity material is transferred between panels. The initiating
Manager's Ed25519 private key is generated and retained locally. A short-lived
invitation is consumed once, an administrator approves the peer, and the
receiving Manager returns only the issued client certificate and public CA.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import time
import uuid
from argparse import Namespace
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from waterwall_manager.agent_enroll_cli import (
    AgentEnrollmentCLIError,
    _ensure_private_directory,
    _identity_private_key,
    _private_key_raw,
    _public_key_text,
    _read_private_file,
    _write_new_private_file,
)
from waterwall_manager.agent_server_cli import (
    AgentListenerError,
    _read_private_config,
    _write_private_config,
)
from waterwall_manager.agents.ca_store import (
    ManagerCAStoreError,
    ensure_manager_ca_trust_file,
)
from waterwall_manager.agents.certificates import (
    AgentCertificateError,
    issue_approved_agent_certificate_from_store,
)
from waterwall_manager.agents.manager_tls import (
    ManagerTLSContextError,
    build_manager_mtls_server_context,
)
from waterwall_manager.agents.peer_profiles import (
    AgentPeerProfileError,
    _validate_server_ca,
    configure_outbound_agent_peer_profile,
    public_outbound_agent_peer_profile,
)
from waterwall_manager.agents.registry import (
    PAIRING_TOKEN_PATTERN,
    AgentRegistryError,
    complete_pairing,
    generate_agent_keypair,
    get_or_create_manager_id,
    issue_pairing_invitation,
    list_agents,
    set_agent_deployment_permission,
    sign_enrollment_proof,
)
from waterwall_manager.core_lifecycle import CoreLifecycleError, _invoke

INVITATION_FORMAT = "waterwall-manager-invitation"
REQUEST_FORMAT = "waterwall-manager-pairing-request"
RESPONSE_FORMAT = "waterwall-manager-pairing-response"
BUNDLE_VERSION = 1
_MAX_BUNDLE_BYTES = 128 * 1024
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ENDPOINT_FILE = "listener-endpoint.json"


class AgentPairingError(ValueError):
    """A safe, user-presentable error in the copy/paste pairing workflow."""


def _parse_bundle(value: object, expected_format: str) -> dict[str, Any]:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > _MAX_BUNDLE_BYTES:
        raise AgentPairingError("Paste a valid pairing bundle.")
    try:
        payload = json.loads(value, object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeError, json.JSONDecodeError):
        raise AgentPairingError("The pairing bundle is not valid JSON.") from None
    if not isinstance(payload, dict) or payload.get("format") != expected_format or payload.get("version") != BUNDLE_VERSION:
        raise AgentPairingError("The pairing bundle has an unsupported format or version.")
    return payload


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AgentPairingError("The pairing bundle contains duplicate JSON fields.")
        result[key] = value
    return result


def _canonical_manager_id(value: object) -> str:
    if not isinstance(value, str):
        raise AgentPairingError("The Manager ID is invalid.")
    try:
        canonical = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise AgentPairingError("The Manager ID is invalid.") from None
    if canonical != value:
        raise AgentPairingError("The Manager ID must be a canonical lowercase UUID.")
    return canonical


def _endpoint_host(value: object, field: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or len(value) > 253:
        raise AgentPairingError(f"{field} is invalid.")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        pass
    if any(char in value for char in "/\\@?#[]%") or "*" in value:
        raise AgentPairingError(f"{field} is invalid.")
    try:
        normalized = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise AgentPairingError(f"{field} is invalid.") from None
    if not normalized or len(normalized) > 253 or any(
        not _DNS_LABEL.fullmatch(label) for label in normalized.split(".")
    ):
        raise AgentPairingError(f"{field} is invalid.")
    return normalized


def _endpoint(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"host", "port", "server_name"}:
        raise AgentPairingError("The listener endpoint information is incomplete.")
    host = _endpoint_host(value.get("host"), "Listener address")
    server_name = _endpoint_host(value.get("server_name"), "TLS server name")
    port = value.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise AgentPairingError("The Agent listener port must be between 1024 and 65535.")
    return {"host": host, "port": port, "server_name": server_name}


def _endpoint_role(value: object) -> str:
    if value not in {"client", "server"}:
        raise AgentPairingError("Choose whether the remote Manager will own the client or server endpoint.")
    return str(value)


def _identity(state_directory: Path) -> tuple[Ed25519PrivateKey, str]:
    identity_directory = _ensure_private_directory(state_directory / "agent-identity")
    key_path = identity_directory / "agent-key.pem"
    if os.path.lexists(key_path):
        try:
            _, private_key = _identity_private_key(state_directory)
        except AgentEnrollmentCLIError as exc:
            raise AgentPairingError(str(exc)) from None
    else:
        pair = generate_agent_keypair()
        private_key = Ed25519PrivateKey.from_private_bytes(pair.private_key_raw)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        try:
            _write_new_private_file(key_path, private_pem)
        except AgentEnrollmentCLIError as exc:
            raise AgentPairingError(str(exc)) from None
    return private_key, _public_key_text(private_key)


def _pairing_bundle_signature_payload(
    *,
    exchange_id: str,
    origin_manager_id: str,
    request: dict[str, Any],
    listener: dict[str, Any],
    endpoint_role: str,
) -> bytes:
    payload = {
        "format": REQUEST_FORMAT,
        "version": BUNDLE_VERSION,
        "exchange_id": exchange_id,
        "origin_manager_id": origin_manager_id,
        "request": request,
        "listener": listener,
        "endpoint_role": endpoint_role,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return b"WaterWall-Manager-Agent-Pairing-Request-v1\\0" + encoded


def _verify_pairing_bundle_signature(
    *,
    bundle: dict[str, Any],
    request: dict[str, Any],
) -> None:
    public_key_text = request.get("public_key")
    signature_text = bundle.get("bundle_signature")
    if (
        not isinstance(public_key_text, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", public_key_text)
        or not isinstance(signature_text, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{86}", signature_text)
    ):
        raise AgentPairingError("The signed pairing request has an invalid public identity or signature.")
    try:
        public_key_raw = base64.urlsafe_b64decode(public_key_text + "=" * (-len(public_key_text) % 4))
        signature = base64.urlsafe_b64decode(signature_text + "=" * (-len(signature_text) % 4))
        if len(public_key_raw) != 32 or len(signature) != 64:
            raise ValueError
        public_key = Ed25519PublicKey.from_public_bytes(public_key_raw)
        signed_payload = _pairing_bundle_signature_payload(
            exchange_id=bundle["exchange_id"],
            origin_manager_id=bundle["origin_manager_id"],
            request=request,
            listener=bundle["listener"],
            endpoint_role=bundle["endpoint_role"],
        )
        public_key.verify(signature, signed_payload)
    except (InvalidSignature, ValueError, TypeError, KeyError):
        raise AgentPairingError(
            "The pairing request signature is invalid or its connection details were modified."
        ) from None


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
    if len(encoded) > 16 * 1024:
        raise AgentPairingError("The local pairing metadata is too large.")
    _write_new_private_file(path, encoded)


def _read_private_json(path: Path) -> dict[str, Any]:
    try:
        raw = _read_private_file(path, max_bytes=16 * 1024)
        value = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except (AgentEnrollmentCLIError, UnicodeError, json.JSONDecodeError, AgentPairingError):
        raise AgentPairingError("The saved pairing metadata is unavailable or invalid.") from None
    if not isinstance(value, dict):
        raise AgentPairingError("The saved pairing metadata is invalid.")
    return value


def _listener_metadata_path(state_directory: Path) -> Path:
    return _ensure_private_directory(state_directory / "agent-pairing") / _ENDPOINT_FILE


def _outgoing_exchange_path(state_directory: Path, exchange_id: str) -> Path:
    try:
        canonical_exchange_id = str(uuid.UUID(exchange_id))
    except (ValueError, TypeError, AttributeError):
        raise AgentPairingError("The pairing exchange ID is invalid.") from None
    if canonical_exchange_id != exchange_id:
        raise AgentPairingError("The pairing exchange ID must be canonical.")
    pairing_root = _ensure_private_directory(state_directory / "agent-pairing")
    root = _ensure_private_directory(pairing_root / "outgoing")
    return root / f"{canonical_exchange_id}.json"


def _configure_listener(
    state_directory: Path,
    *,
    listen_host: str,
    listen_port: int,
    advertised_host: str,
) -> dict[str, Any]:
    try:
        bind_address = ipaddress.ip_address(listen_host).compressed
    except (ValueError, TypeError):
        raise AgentPairingError("Listener bind address must be an explicit IP address (usually 0.0.0.0).") from None
    if isinstance(listen_port, bool) or not isinstance(listen_port, int) or not 1024 <= listen_port <= 65535:
        raise AgentPairingError("The Agent listener port must be between 1024 and 65535.")
    advertised = _endpoint_host(advertised_host, "Advertised listener address")
    metadata_path = _listener_metadata_path(state_directory)
    endpoint = {"host": advertised, "port": listen_port, "server_name": advertised}
    config_path = state_directory / "agent-listener.json"

    if ":" in advertised:
        dns_names: list[str] = []
        ip_addresses = [advertised]
    else:
        try:
            ipaddress.ip_address(advertised)
        except ValueError:
            dns_names = [advertised]
            ip_addresses = []
        else:
            dns_names = []
            ip_addresses = [advertised]

    created_config = False
    try:
        if os.path.lexists(metadata_path):
            saved = _read_private_json(metadata_path)
            if saved != {"listen_host": bind_address, "endpoint": endpoint}:
                raise AgentPairingError(
                    "A different Agent listener is already configured. Reuse its saved address and port for pairing."
                )
            if os.path.lexists(config_path) is False:
                raise AgentPairingError("The saved Agent listener configuration is missing.")
            actual = _read_private_config(state_directory)
            if (
                actual.listen_host != bind_address
                or actual.listen_port != listen_port
                or sorted(actual.dns_name) != sorted(dns_names)
                or sorted(actual.ip_address) != sorted(ip_addresses)
            ):
                raise AgentPairingError("The saved Agent listener settings do not match their endpoint record.")
            # Upgrade only this Manager-owned Agent listener on an explicit
            # invitation action. Preserve its bind address, port and SANs.
            build_manager_mtls_server_context(
                state_directory,
                dns_names=tuple(dns_names),
                ip_addresses=tuple(ip_addresses),
                certificate_mode="private_ca",
            )
            if not getattr(actual, "pairing_bootstrap", False):
                previous = Namespace(
                    listen_host=actual.listen_host,
                    listen_port=actual.listen_port,
                    dns_name=list(actual.dns_name),
                    ip_address=list(actual.ip_address),
                    pairing_bootstrap=False,
                )
                updated = Namespace(
                    listen_host=actual.listen_host,
                    listen_port=actual.listen_port,
                    dns_name=list(actual.dns_name),
                    ip_address=list(actual.ip_address),
                    pairing_bootstrap=True,
                )
                _write_private_config(state_directory, updated, replace=True)
                try:
                    _invoke(["agent-service", "restart"], timeout=25)
                except CoreLifecycleError:
                    # Restore the previous strict-mTLS config if the opt-in
                    # listener restart failed; do not leave a half-updated unit.
                    try:
                        _write_private_config(state_directory, previous, replace=True)
                        _invoke(["agent-service", "restart"], timeout=25)
                    except (CoreLifecycleError, AgentListenerError):
                        pass
                    raise AgentPairingError(
                        "The Manager could not safely enable one-time pairing on its Agent listener."
                    ) from None
        elif os.path.lexists(config_path):
            raise AgentPairingError("A manually configured Agent listener already exists; it was preserved.")
        else:
            # Provision TLS identity first. The server certificate is signed by
            # this Manager's private Agent CA; only its public certificate is exported.
            build_manager_mtls_server_context(
                state_directory,
                dns_names=tuple(dns_names),
                ip_addresses=tuple(ip_addresses),
                certificate_mode="private_ca",
            )
            _write_private_config(
                state_directory,
                Namespace(
                    listen_host=bind_address,
                    listen_port=listen_port,
                    dns_name=dns_names,
                    ip_address=ip_addresses,
                    pairing_bootstrap=True,
                ),
                replace=False,
            )
            created_config = True
            _write_private_json(metadata_path, {"listen_host": bind_address, "endpoint": endpoint})
    except (ManagerTLSContextError, ManagerCAStoreError, OSError, AgentPairingError, ValueError):
        if created_config:
            try:
                config_path.unlink()
            except OSError:
                pass
            try:
                metadata_path.unlink()
            except OSError:
                pass
        raise AgentPairingError("The Agent listener could not be prepared safely.") from None

    try:
        _invoke(["agent-service", "enable-start"], timeout=25)
    except CoreLifecycleError:
        raise AgentPairingError(
            "The Manager could not start its own Agent listener. Upgrade the Manager helper from the panel's maintenance section and retry."
        ) from None
    return endpoint


def create_invitation_bundle(
    state_directory: Path,
    *,
    ttl_seconds: int,
    listen_host: str,
    listen_port: int,
    advertised_host: str,
    endpoint_role: str,
    websocket_endpoint: dict[str, Any] | None = None,
) -> dict[str, Any]:
    role = _endpoint_role(endpoint_role)
    endpoint = _configure_listener(
        state_directory,
        listen_host=listen_host,
        listen_port=listen_port,
        advertised_host=advertised_host,
    )
    try:
        invitation = issue_pairing_invitation(
            state_directory / "agents.sqlite3",
            ttl_seconds=ttl_seconds,
        )
        manager_ca_pem = ensure_manager_ca_trust_file(state_directory).read_text(encoding="ascii")
        _validate_server_ca(manager_ca_pem.encode("ascii"))
    except (AgentRegistryError, ManagerCAStoreError, AgentPeerProfileError, OSError):
        raise AgentPairingError("A one-time invitation or its public trust anchor could not be created.") from None
    result = {
        "format": INVITATION_FORMAT,
        "version": BUNDLE_VERSION,
        "manager_id": invitation.manager_id,
        "token": invitation.token,
        "created_at": invitation.created_at,
        "expires_at": invitation.expires_at,
        "listener": endpoint,
        "endpoint_role": role,
        "manager_ca_pem": manager_ca_pem,
    }
    if websocket_endpoint is not None:
        if (
            not isinstance(websocket_endpoint, dict)
            or set(websocket_endpoint) != {"url"}
            or not isinstance(websocket_endpoint.get("url"), str)
            or len(websocket_endpoint["url"]) > 2048
        ):
            raise AgentPairingError("The panel WebSocket fallback endpoint is invalid.")
        result["websocket"] = websocket_endpoint
    return result


def _pairing_attempt_path(state_directory: Path, token_hash: str) -> Path:
    if not isinstance(token_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", token_hash):
        raise AgentPairingError("The pairing attempt identity is invalid.")
    pairing_root = _ensure_private_directory(state_directory / "agent-pairing")
    root = _ensure_private_directory(pairing_root / "outgoing-attempts")
    return root / f"{token_hash}.json"


def create_pairing_request(
    state_directory: Path,
    *,
    invitation_bundle_text: str,
    display_name: str,
) -> dict[str, Any]:
    invitation = _parse_bundle(invitation_bundle_text, INVITATION_FORMAT)
    required_invitation_fields = {
        "format", "version", "manager_id", "token", "created_at",
        "expires_at", "listener", "endpoint_role", "manager_ca_pem",
    }
    if set(invitation) not in (
        required_invitation_fields,
        required_invitation_fields | {"websocket"},
    ):
        raise AgentPairingError("The invitation bundle contains unsupported fields.")
    manager_id = _canonical_manager_id(invitation.get("manager_id"))
    token = invitation.get("token")
    if not isinstance(token, str) or not PAIRING_TOKEN_PATTERN.fullmatch(token):
        raise AgentPairingError("The invitation token is invalid.")
    expires_at = invitation.get("expires_at")
    if isinstance(expires_at, bool) or not isinstance(expires_at, int) or expires_at <= int(time.time()):
        raise AgentPairingError("The invitation has expired. Create a new invitation on the other server.")
    endpoint = _endpoint(invitation.get("listener"))
    role = _endpoint_role(invitation.get("endpoint_role"))
    manager_ca_pem = invitation.get("manager_ca_pem")
    if not isinstance(manager_ca_pem, str) or len(manager_ca_pem) > 32 * 1024:
        raise AgentPairingError("The invitation public trust anchor is missing or too large.")
    try:
        _validate_server_ca(manager_ca_pem.encode("ascii"))
    except (UnicodeError, AgentPeerProfileError):
        raise AgentPairingError("The invitation public trust anchor is invalid.") from None
    if not isinstance(display_name, str) or not 1 <= len(display_name.strip()) <= 64:
        raise AgentPairingError("Enter a server name between 1 and 64 characters.")

    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    attempt_path = _pairing_attempt_path(state_directory, token_hash)
    if os.path.lexists(attempt_path):
        saved = _read_private_json(attempt_path)
        if set(saved) != {"token_sha256", "manager_id", "display_name", "expires_at", "bundle"}:
            raise AgentPairingError("The saved pairing attempt is invalid. Create a fresh invitation.")
        saved_bundle = saved.get("bundle")
        if (
            saved.get("token_sha256") != token_hash
            or saved.get("manager_id") != manager_id
            or saved.get("display_name") != display_name.strip()
            or saved.get("expires_at") != expires_at
            or not isinstance(saved_bundle, dict)
        ):
            raise AgentPairingError("A different pairing attempt is already stored for this invitation.")
        _verify_pairing_bundle_signature(bundle=saved_bundle, request=saved_bundle.get("request", {}))
        saved_request = saved_bundle.get("request", {})
        if (
            saved_request.get("token") != token
            or saved_request.get("manager_id") != manager_id
            or saved_request.get("display_name") != display_name.strip()
            or saved_bundle.get("listener") != endpoint
            or saved_bundle.get("endpoint_role") != role
        ):
            raise AgentPairingError("The saved pairing attempt does not match this invitation.")
        exchange_id = _canonical_manager_id(saved_bundle.get("exchange_id"))
        outgoing_path = _outgoing_exchange_path(state_directory, exchange_id)
        outgoing = _read_private_json(outgoing_path)
        if (
            outgoing.get("exchange_id") != exchange_id
            or outgoing.get("remote_manager_id") != manager_id
            or outgoing.get("token_sha256") != token_hash
        ):
            raise AgentPairingError("The saved pairing attempt metadata is inconsistent.")
        return saved_bundle

    private_key, public_key = _identity(state_directory)
    local_manager_id = get_or_create_manager_id(state_directory / "agents.sqlite3")
    try:
        signature = sign_enrollment_proof(
            _private_key_raw(private_key),
            manager_id,
            token,
            public_key,
        )
    except AgentRegistryError:
        raise AgentPairingError("The invitation could not be signed by this server's local identity.") from None
    exchange_id = str(uuid.uuid4())
    padding = "=" * (-len(public_key) % 4)
    local_public_key_raw = base64.urlsafe_b64decode(public_key + padding)
    outgoing_path = _outgoing_exchange_path(state_directory, exchange_id)
    _write_private_json(
        outgoing_path,
        {
            "exchange_id": exchange_id,
            "remote_manager_id": manager_id,
            "listener": endpoint,
            "endpoint_role": role,
            "server_ca_sha256": hashlib.sha256(manager_ca_pem.encode("ascii")).hexdigest(),
            "local_agent_fingerprint": "sha256:" + hashlib.sha256(local_public_key_raw).hexdigest(),
            "token_sha256": token_hash,
        },
    )
    request = {
        "version": 1,
        "manager_id": manager_id,
        "display_name": display_name.strip(),
        "token": token,
        "public_key": public_key,
        "proof_signature": signature,
    }
    bundle = {
        "format": REQUEST_FORMAT,
        "version": BUNDLE_VERSION,
        "exchange_id": exchange_id,
        "origin_manager_id": local_manager_id,
        "request": request,
        "listener": endpoint,
        "endpoint_role": role,
    }
    signed_payload = _pairing_bundle_signature_payload(
        exchange_id=exchange_id,
        origin_manager_id=local_manager_id,
        request=request,
        listener=endpoint,
        endpoint_role=role,
    )
    bundle["bundle_signature"] = base64.urlsafe_b64encode(
        private_key.sign(signed_payload)
    ).decode("ascii").rstrip("=")
    try:
        _write_private_json(
            attempt_path,
            {
                "token_sha256": token_hash,
                "manager_id": manager_id,
                "display_name": display_name.strip(),
                "expires_at": expires_at,
                "bundle": bundle,
            },
        )
    except (AgentEnrollmentCLIError, AgentPairingError):
        try:
            outgoing_path.unlink()
        except OSError:
            pass
        raise AgentPairingError("The signed pairing attempt could not be saved for a safe retry.") from None
    return bundle


def accept_pairing_request(
    state_directory: Path,
    *,
    request_bundle_text: str,
) -> dict[str, Any]:
    bundle = _parse_bundle(request_bundle_text, REQUEST_FORMAT)
    if set(bundle) != {
        "format", "version", "exchange_id", "origin_manager_id", "request", "listener", "endpoint_role",
        "bundle_signature",
    }:
        raise AgentPairingError("The pairing request contains unsupported fields.")
    exchange_id = _canonical_manager_id(bundle.get("exchange_id"))
    origin_manager_id = _canonical_manager_id(bundle.get("origin_manager_id"))
    endpoint = _endpoint(bundle.get("listener"))
    role = _endpoint_role(bundle.get("endpoint_role"))
    request = bundle.get("request")
    if not isinstance(request, dict) or set(request) != {
        "version", "manager_id", "display_name", "token", "public_key", "proof_signature",
    } or request.get("version") != 1:
        raise AgentPairingError("The pairing request is incomplete.")
    expected_manager_id = get_or_create_manager_id(state_directory / "agents.sqlite3")
    if _canonical_manager_id(request.get("manager_id")) != expected_manager_id:
        raise AgentPairingError("This invitation was created by a different Manager.")
    _verify_pairing_bundle_signature(bundle=bundle, request=request)

    replayed = False
    try:
        peer = complete_pairing(
            state_directory / "agents.sqlite3",
            token=request["token"],
            display_name=request["display_name"],
            public_key=request["public_key"],
            proof_signature=request["proof_signature"],
        )
    except (AgentRegistryError, KeyError, TypeError):
        # A TCP disconnect can occur after the one-use token is consumed but
        # before the response reaches the initiating Manager. Permit only the
        # exact same signed exchange to resume; never accept a new exchange ID.
        try:
            public_key_raw = base64.urlsafe_b64decode(
                request["public_key"] + "=" * (-len(request["public_key"]) % 4)
            )
            expected_fingerprint = "sha256:" + hashlib.sha256(public_key_raw).hexdigest()
            existing = next(
                (item for item in list_agents(state_directory / "agents.sqlite3")
                 if item.fingerprint == expected_fingerprint),
                None,
            )
            metadata = incoming_pairing_metadata(state_directory, existing.agent_id) if existing else None
        except (AgentPairingError, AgentRegistryError, KeyError, TypeError, ValueError):
            existing = None
            metadata = None
        if (
            existing is None
            or existing.status not in {"pending_approval", "approved"}
            or metadata is None
            or metadata.get("origin_manager_id") != origin_manager_id
            or metadata.get("exchange_id") != exchange_id
            or metadata.get("listener") != endpoint
            or metadata.get("endpoint_role") != role
            or existing.display_name != request.get("display_name")
        ):
            raise AgentPairingError(
                "The pairing request was rejected. The invitation may have expired or already been used."
            ) from None
        peer = existing
        replayed = True

    if not replayed:
        incoming_root = _ensure_private_directory(state_directory / "agent-pairing" / "incoming")
        metadata_path = incoming_root / f"{peer.agent_id}.json"
        try:
            _write_private_json(
                metadata_path,
                {
                    "origin_manager_id": origin_manager_id,
                    "exchange_id": exchange_id,
                    "agent_id": peer.agent_id,
                    "listener": endpoint,
                    "endpoint_role": role,
                },
            )
        except (AgentEnrollmentCLIError, AgentPairingError):
            # Leave the identity pending; never claim pairing completed without
            # its exact exchange metadata.
            raise AgentPairingError(
                "The Agent was registered as pending, but its connection metadata could not be saved. Review this peer and configure it manually."
            ) from None
    return {
        "agent_id": peer.agent_id,
        "manager_id": peer.manager_id,
        "display_name": peer.display_name,
        "fingerprint": peer.fingerprint,
        "status": peer.status,
        "administrator_approval_required": peer.status == "pending_approval",
        "endpoint_role": role,
    }


def incoming_pairing_metadata(state_directory: Path, agent_id: str) -> dict[str, Any] | None:
    try:
        canonical_agent_id = _canonical_manager_id(agent_id)
    except AgentPairingError:
        return None
    path = state_directory / "agent-pairing" / "incoming" / f"{canonical_agent_id}.json"
    if not os.path.lexists(path):
        return None
    payload = _read_private_json(path)
    if payload.get("agent_id") != canonical_agent_id:
        raise AgentPairingError("The saved Agent pairing metadata does not match this peer.")
    return payload


def create_connection_response_bundle(
    state_directory: Path,
    *,
    agent_id: str,
) -> dict[str, Any]:
    canonical_agent_id = _canonical_manager_id(agent_id)
    peers = list_agents(state_directory / "agents.sqlite3")
    peer = next((item for item in peers if item.agent_id == canonical_agent_id), None)
    if peer is None or peer.status != "approved":
        raise AgentPairingError("Approve this Agent before creating its connection package.")
    metadata = incoming_pairing_metadata(state_directory, canonical_agent_id)
    if metadata is None:
        raise AgentPairingError("This Agent was not enrolled through the panel pairing wizard.")
    try:
        issued = issue_approved_agent_certificate_from_store(
            state_directory / "agents.sqlite3",
            state_directory=state_directory,
            agent_id=canonical_agent_id,
        )
        trust_path = ensure_manager_ca_trust_file(state_directory)
        server_ca_pem = trust_path.read_text(encoding="ascii")
    except (AgentCertificateError, AgentRegistryError, ManagerCAStoreError, OSError):
        raise AgentPairingError("The approved Agent certificate could not be issued safely.") from None
    if b"PRIVATE KEY" in server_ca_pem.encode("ascii") or b"PRIVATE KEY" in issued.certificate_pem:
        raise AgentPairingError("Private key material was detected in the public connection package.")
    return {
        "format": RESPONSE_FORMAT,
        "version": BUNDLE_VERSION,
        "manager_id": issued.peer.manager_id,
        "agent_id": issued.peer.agent_id,
        "exchange_id": metadata["exchange_id"],
        "certificate_pem": issued.certificate_pem.decode("ascii"),
        "server_ca_pem": server_ca_pem,
        "listener": metadata["listener"],
        "endpoint_role": metadata["endpoint_role"],
        "fingerprint": issued.peer.fingerprint,
        "certificate_not_after": issued.not_after_epoch,
    }


def import_connection_response_bundle(
    state_directory: Path,
    *,
    response_bundle_text: str,
) -> dict[str, Any]:
    bundle = _parse_bundle(response_bundle_text, RESPONSE_FORMAT)
    required = {
        "format", "version", "manager_id", "agent_id", "exchange_id", "certificate_pem",
        "server_ca_pem", "listener", "endpoint_role", "fingerprint",
        "certificate_not_after",
    }
    if set(bundle) != required:
        raise AgentPairingError("The connection response contains unsupported or missing fields.")
    remote_manager_id = _canonical_manager_id(bundle.get("manager_id"))
    remote_agent_id = _canonical_manager_id(bundle.get("agent_id"))
    endpoint = _endpoint(bundle.get("listener"))
    role = _endpoint_role(bundle.get("endpoint_role"))
    exchange_id = _canonical_manager_id(bundle.get("exchange_id"))
    certificate_pem = bundle.get("certificate_pem")
    server_ca_pem = bundle.get("server_ca_pem")
    if (
        not isinstance(certificate_pem, str)
        or not certificate_pem.startswith("-----BEGIN CERTIFICATE-----")
        or len(certificate_pem) > 32 * 1024
        or not isinstance(server_ca_pem, str)
        or not server_ca_pem.startswith("-----BEGIN CERTIFICATE-----")
        or len(server_ca_pem) > 32 * 1024
    ):
        raise AgentPairingError("The public certificate material is incomplete.")
    try:
        _validate_server_ca(server_ca_pem.encode("ascii"))
        certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
        ca_certificate = x509.load_pem_x509_certificate(server_ca_pem.encode("ascii"))
        ca_public = ca_certificate.public_key()
        if not isinstance(ca_public, Ed25519PublicKey) or certificate.issuer != ca_certificate.subject:
            raise ValueError
        ca_public.verify(certificate.signature, certificate.tbs_certificate_bytes)
    except (ValueError, TypeError, UnicodeError):
        raise AgentPairingError("The response certificate is not signed by the supplied Manager CA.") from None

    outgoing_path = _outgoing_exchange_path(state_directory, exchange_id)
    outgoing = _read_private_json(outgoing_path)
    if (
        outgoing.get("exchange_id") != exchange_id
        or outgoing.get("remote_manager_id") != remote_manager_id
        or outgoing.get("listener") != endpoint
        or outgoing.get("endpoint_role") != role
        or outgoing.get("server_ca_sha256") != hashlib.sha256(server_ca_pem.encode("ascii")).hexdigest()
        or outgoing.get("local_agent_fingerprint") != bundle.get("fingerprint")
    ):
        raise AgentPairingError("The response does not match the Manager invitation and Agent identity created on this server.")
    try:
        _, private_key = _identity_private_key(state_directory)
        private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        profile = configure_outbound_agent_peer_profile(
            state_directory,
            remote_manager_id=remote_manager_id,
            remote_agent_id=remote_agent_id,
            local_role=role,
            host=endpoint["host"],
            port=endpoint["port"],
            server_hostname=endpoint["server_name"],
            client_certificate_pem=certificate_pem.encode("ascii"),
            client_private_key_pem=private_key_pem,
            server_ca_pem=server_ca_pem.encode("ascii"),
        )
    except (AgentEnrollmentCLIError, AgentPeerProfileError):
        raise AgentPairingError("This server's local Agent identity is missing or the response certificate does not match it.") from None
    try:
        outgoing_path.unlink()
    except OSError:
        pass
    token_hash = outgoing.get("token_sha256")
    if isinstance(token_hash, str) and re.fullmatch(r"[0-9a-f]{64}", token_hash):
        try:
            _pairing_attempt_path(state_directory, token_hash).unlink()
        except OSError:
            pass
    return {
        "status": "connected",
        "profile": public_outbound_agent_peer_profile(profile),
        "remote_manager_id": remote_manager_id,
        "remote_agent_id": remote_agent_id,
        "endpoint": endpoint,
        "endpoint_role": role,
    }


def grant_incoming_pairing_role(
    state_directory: Path,
    *,
    agent_id: str,
) -> str | None:
    metadata = incoming_pairing_metadata(state_directory, agent_id)
    if metadata is None:
        return None
    role = _endpoint_role(metadata.get("endpoint_role"))
    try:
        set_agent_deployment_permission(
            state_directory / "agents.sqlite3",
            agent_id,
            enabled=True,
            local_role=role,
        )
    except AgentRegistryError:
        raise AgentPairingError("The peer was approved, but its endpoint role could not be granted.") from None
    return role
