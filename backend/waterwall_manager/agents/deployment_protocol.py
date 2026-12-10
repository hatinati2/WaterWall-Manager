"""Strict, separate protocol contract for staged two-host deployment preparation.

This module defines data contracts only. It does not authenticate peers, stage
files, invoke the Core helper, commit a config, or control a service. The caller
must authenticate the mTLS peer and enforce replay protection before parsing.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, model_validator

DEPLOYMENT_PROTOCOL_VERSION = 1
MAX_DEPLOYMENT_MESSAGE_BYTES = 32 * 1024
MAX_DEPLOYMENT_REQUEST_TTL_SECONDS = 60
MAX_DEPLOYMENT_CLOCK_SKEW_SECONDS = 30
MAX_PREPARED_CANDIDATE_TTL_SECONDS = 600

_UUID_PATTERN = (
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_TOKEN_PATTERN = r"^[A-Za-z0-9_-]{43}$"

UUIDString = Annotated[str, Field(pattern=_UUID_PATTERN)]
EpochSeconds = Annotated[int, Field(ge=0, le=2**63 - 1)]
TopologyAddress = Annotated[str, Field(min_length=1, max_length=255, pattern=r"^[^\s/]+$")]
EndpointId = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]*$")]
EndpointLabel = Annotated[str, Field(min_length=1, max_length=128)]
Port = Annotated[int, Field(ge=1, le=65535)]


class DeploymentProtocolError(ValueError):
    """Raised when a deployment-preparation message is invalid."""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class EndpointIdentity(_StrictModel):
    id: EndpointId
    label: EndpointLabel


class ClientEndpointSettings(_StrictModel):
    listen_address: TopologyAddress
    listen_port: Port
    remote_address: TopologyAddress
    remote_port: Port


class ServerEndpointSettings(_StrictModel):
    listen_address: TopologyAddress
    listen_port: Port
    destination_address: TopologyAddress
    destination_port: Port


class EncryptionSettings(_StrictModel):
    password: Annotated[str, Field(min_length=1, max_length=256)]
    salt: Annotated[str, Field(max_length=32)] = "waterwall-encryption"
    kdf_iterations: Annotated[int, Field(ge=1, le=1_000_000)] = 12_000
    algorithm: Literal["chacha20-poly1305"] = "chacha20-poly1305"


class TopologyBlueprint(_StrictModel):
    template: Literal["tcp-forward", "tcp-encrypted"]
    client_endpoint: EndpointIdentity
    server_endpoint: EndpointIdentity
    client: ClientEndpointSettings
    server: ServerEndpointSettings
    encryption: EncryptionSettings | None = None

    @model_validator(mode="after")
    def validate_blueprint_contract(self) -> TopologyBlueprint:
        if self.client_endpoint.id == self.server_endpoint.id:
            raise ValueError("Client and server endpoint IDs must be different")
        if self.client.remote_port != self.server.listen_port:
            raise ValueError("Client remote_port must match server listen_port")
        if self.template == "tcp-encrypted":
            if self.encryption is None:
                raise ValueError("Encrypted topology requires encryption settings")
            if self.encryption.kdf_iterations > 1 and len(self.encryption.password.encode("utf-8")) > 32:
                raise ValueError("Encryption password exceeds the supported UTF-8 byte limit")
            if len(self.encryption.salt.encode("utf-8")) > 32:
                raise ValueError("Encryption salt exceeds the supported UTF-8 byte limit")
        elif self.encryption is not None:
            raise ValueError("Plain TCP topology must not include encryption settings")
        return self


class PrepareDeploymentRequest(_StrictModel):
    """Request sent by an approved Manager to prepare one local endpoint only."""

    deployment_protocol_version: Literal[1]
    request_id: UUIDString
    deployment_id: UUIDString
    issued_at: EpochSeconds
    expires_at: EpochSeconds
    operation: Literal["waterwall.config.prepare"]
    local_role: Literal["client", "server"]
    topology: TopologyBlueprint
    skip_runtime_validation: bool = False

    @model_validator(mode="after")
    def validate_request_window(self) -> PrepareDeploymentRequest:
        if self.expires_at <= self.issued_at:
            raise ValueError("Request expiry must follow its issue time")
        if self.expires_at - self.issued_at > MAX_DEPLOYMENT_REQUEST_TTL_SECONDS:
            raise ValueError("Request lifetime exceeds the deployment protocol limit")
        return self


class CancelPreparedDeploymentRequest(_StrictModel):
    """Cancel exactly one Manager-owned candidate using its one-time capability."""

    deployment_protocol_version: Literal[1]
    request_id: UUIDString
    deployment_id: UUIDString
    issued_at: EpochSeconds
    expires_at: EpochSeconds
    operation: Literal["waterwall.config.prepare.cancel"]
    candidate_id: Annotated[
        str,
        Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"),
    ]
    prepare_token: Annotated[str, Field(pattern=_TOKEN_PATTERN)]

    @model_validator(mode="after")
    def validate_request_window(self) -> CancelPreparedDeploymentRequest:
        if self.expires_at <= self.issued_at:
            raise ValueError("Request expiry must follow its issue time")
        if self.expires_at - self.issued_at > MAX_DEPLOYMENT_REQUEST_TTL_SECONDS:
            raise ValueError("Request lifetime exceeds the deployment protocol limit")
        return self


class ApplyPreparedDeploymentRequest(_StrictModel):
    """Apply one operation to an exact prepared candidate owned by this Manager."""

    deployment_protocol_version: Literal[1]
    request_id: UUIDString
    deployment_id: UUIDString
    issued_at: EpochSeconds
    expires_at: EpochSeconds
    operation: Literal[
        "waterwall.config.commit",
        "waterwall.config.verify",
        "waterwall.config.activate",
        "waterwall.config.health",
        "waterwall.config.rollback",
    ]
    candidate_id: Annotated[
        str,
        Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"),
    ]
    local_role: Literal["client", "server"]
    prepare_token: Annotated[str, Field(pattern=_TOKEN_PATTERN)]

    @model_validator(mode="after")
    def validate_request_window(self) -> ApplyPreparedDeploymentRequest:
        if self.expires_at <= self.issued_at:
            raise ValueError("Request expiry must follow its issue time")
        if self.expires_at - self.issued_at > MAX_DEPLOYMENT_REQUEST_TTL_SECONDS:
            raise ValueError("Request lifetime exceeds the deployment protocol limit")
        return self


DeploymentRequest = Annotated[
    PrepareDeploymentRequest | CancelPreparedDeploymentRequest | ApplyPreparedDeploymentRequest,
    Field(discriminator="operation"),
]


class PreparedDeploymentReceipt(_StrictModel):
    """Secret-minimised receipt returned after a candidate is durably staged."""

    deployment_protocol_version: Literal[1]
    request_id: UUIDString
    deployment_id: UUIDString
    candidate_id: UUIDString
    operation: Literal["waterwall.config.prepared"]
    local_role: Literal["client", "server"]
    topology_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    config_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    nodes_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    waterwall_version: Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9.+_-]*$")]
    prepare_token: Annotated[str, Field(pattern=_TOKEN_PATTERN)]
    prepared_at: EpochSeconds
    expires_at: EpochSeconds

    @model_validator(mode="after")
    def validate_candidate_window(self) -> PreparedDeploymentReceipt:
        if self.expires_at <= self.prepared_at:
            raise ValueError("Prepared candidate expiry must follow preparation time")
        if self.expires_at - self.prepared_at > MAX_PREPARED_CANDIDATE_TTL_SECONDS:
            raise ValueError("Prepared candidate lifetime exceeds the protocol limit")
        return self


_REQUEST_ADAPTER = TypeAdapter(DeploymentRequest)
_RECEIPT_ADAPTER = TypeAdapter(PreparedDeploymentReceipt)


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise DeploymentProtocolError("Duplicate JSON object keys are not allowed")
        result[key] = value
    return result


def parse_prepare_deployment_request(
    raw_message: bytes | bytearray,
    *,
    now_epoch: int | None = None,
) -> DeploymentRequest:
    """Parse a bounded deployment request; caller must authenticate/replay-check first."""
    if not isinstance(raw_message, (bytes, bytearray)):
        raise DeploymentProtocolError("Deployment messages must be UTF-8 bytes")
    if not raw_message or len(raw_message) > MAX_DEPLOYMENT_MESSAGE_BYTES:
        raise DeploymentProtocolError("Deployment message size is outside the protocol limit")
    try:
        decoded = bytes(raw_message).decode("utf-8")
    except UnicodeDecodeError:
        raise DeploymentProtocolError("Deployment message must be valid UTF-8") from None
    try:
        payload = json.loads(decoded, object_pairs_hook=_reject_duplicate_keys)
    except DeploymentProtocolError:
        raise
    except (json.JSONDecodeError, RecursionError):
        raise DeploymentProtocolError("Deployment message is not valid JSON") from None
    if not isinstance(payload, dict):
        raise DeploymentProtocolError("Deployment request must be a JSON object")
    try:
        request = _REQUEST_ADAPTER.validate_python(payload, strict=True)
    except ValidationError:
        raise DeploymentProtocolError("Deployment request does not match deployment protocol v1") from None

    if now_epoch is None:
        now_epoch = int(time.time())
    if isinstance(now_epoch, bool) or not isinstance(now_epoch, int) or now_epoch < 0:
        raise DeploymentProtocolError("Invalid deployment protocol clock value")
    if request.issued_at > now_epoch + MAX_DEPLOYMENT_CLOCK_SKEW_SECONDS:
        raise DeploymentProtocolError("Deployment request issue time is too far in the future")
    if request.expires_at <= now_epoch:
        raise DeploymentProtocolError("Deployment request has expired")
    return request


def validate_prepared_deployment_receipt(payload: object) -> PreparedDeploymentReceipt:
    """Validate a peer's prepared receipt before it can enter a coordinator decision."""
    try:
        return _RECEIPT_ADAPTER.validate_python(payload, strict=True)
    except ValidationError:
        raise DeploymentProtocolError("Prepared deployment receipt is invalid") from None


def topology_blueprint_sha256(blueprint: dict[str, object]) -> str:
    """Validate and hash a canonical high-level topology blueprint."""
    try:
        topology = TopologyBlueprint.model_validate(blueprint, strict=True)
    except ValidationError:
        raise DeploymentProtocolError("Topology blueprint does not match the prepare contract") from None
    canonical = json.dumps(
        topology.model_dump(mode="json"),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def topology_sha256(request: PrepareDeploymentRequest) -> str:
    """Return a canonical digest shared by both endpoints without exposing secrets."""
    return topology_blueprint_sha256(request.topology.model_dump(mode="json"))


# Protocol v2 is deliberately separate from v1. Its prepare message carries
# only bounded references to designs already saved on each Manager; it never
# transports endpoint graphs, node settings, credentials or private keys.
MAX_MULTI_TUNNEL_COUNT = 32
MULTI_TUNNEL_DEPLOYMENT_PROTOCOL_VERSION = 2


class MultiTunnelDesignReference(_StrictModel):
    """One locally saved design, identified by its canonical content digest."""

    name: Annotated[str, Field(min_length=1, max_length=80)]
    design_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]

    @model_validator(mode="after")
    def validate_reference(self) -> MultiTunnelDesignReference:
        if (
            self.name != self.name.strip()
            or any(ord(character) < 32 or ord(character) == 127 for character in self.name)
        ):
            raise ValueError("Tunnel reference name must be trimmed printable text")
        return self


class MultiTunnelGenerationManifest(_StrictModel):
    """Role-independent, bounded manifest shared by both endpoint Managers."""

    manifest_version: Literal[1]
    tunnels: Annotated[
        list[MultiTunnelDesignReference],
        Field(min_length=1, max_length=MAX_MULTI_TUNNEL_COUNT),
    ]

    @model_validator(mode="after")
    def validate_unique_references(self) -> MultiTunnelGenerationManifest:
        names = [item.name.casefold() for item in self.tunnels]
        digests = [item.design_sha256 for item in self.tunnels]
        if len(set(names)) != len(names):
            raise ValueError("Tunnel reference names must be unique")
        if len(set(digests)) != len(digests):
            raise ValueError("Tunnel design fingerprints must be unique")
        return self


class PrepareMultiTunnelDeploymentRequest(_StrictModel):
    """Prepare a matching multi-tunnel generation without transmitting designs."""

    deployment_protocol_version: Literal[2]
    request_id: UUIDString
    deployment_id: UUIDString
    issued_at: EpochSeconds
    expires_at: EpochSeconds
    operation: Literal["waterwall.multi_tunnel.prepare"]
    local_role: Literal["client", "server"]
    manifest: MultiTunnelGenerationManifest

    @model_validator(mode="after")
    def validate_request_window(self) -> PrepareMultiTunnelDeploymentRequest:
        if self.expires_at <= self.issued_at:
            raise ValueError("Request expiry must follow its issue time")
        if self.expires_at - self.issued_at > MAX_DEPLOYMENT_REQUEST_TTL_SECONDS:
            raise ValueError("Request lifetime exceeds the deployment protocol limit")
        for field in ("request_id", "deployment_id"):
            value = getattr(self, field)
            try:
                if str(uuid.UUID(value)) != value:
                    raise ValueError
            except (ValueError, AttributeError, TypeError):
                raise ValueError(f"{field} must be a canonical lowercase UUID") from None
        return self


class ValidatePreparedMultiTunnelDeploymentRequest(_StrictModel):
    """Run isolated runtime acceptance for one exact prepared multi-tunnel generation."""

    deployment_protocol_version: Literal[2]
    request_id: UUIDString
    deployment_id: UUIDString
    issued_at: EpochSeconds
    expires_at: EpochSeconds
    operation: Literal["waterwall.multi_tunnel.runtime.validate"]
    candidate_id: Annotated[
        str,
        Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"),
    ]
    generation_id: Annotated[
        str,
        Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"),
    ]
    local_role: Literal["client", "server"]
    manifest_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    generation_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    manifest: MultiTunnelGenerationManifest
    prepare_token: Annotated[str, Field(pattern=_TOKEN_PATTERN)]

    @model_validator(mode="after")
    def validate_request_window(self) -> ValidatePreparedMultiTunnelDeploymentRequest:
        if self.expires_at <= self.issued_at:
            raise ValueError("Request expiry must follow its issue time")
        if self.expires_at - self.issued_at > MAX_DEPLOYMENT_REQUEST_TTL_SECONDS:
            raise ValueError("Request lifetime exceeds the deployment protocol limit")
        for field in ("request_id", "deployment_id", "candidate_id", "generation_id"):
            value = getattr(self, field)
            try:
                if str(uuid.UUID(value)) != value:
                    raise ValueError
            except (ValueError, AttributeError, TypeError):
                raise ValueError(f"{field} must be a canonical lowercase UUID") from None
        if multi_tunnel_manifest_sha256(self.manifest) != self.manifest_sha256:
            raise ValueError("Manifest content does not match the candidate manifest fingerprint")
        return self


class CancelPreparedMultiTunnelDeploymentRequest(_StrictModel):
    """Cancel one exact multi-tunnel candidate using its local one-time capability."""

    deployment_protocol_version: Literal[2]
    request_id: UUIDString
    deployment_id: UUIDString
    issued_at: EpochSeconds
    expires_at: EpochSeconds
    operation: Literal["waterwall.multi_tunnel.prepare.cancel"]
    candidate_id: Annotated[
        str,
        Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"),
    ]
    generation_id: Annotated[
        str,
        Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"),
    ]
    local_role: Literal["client", "server"]
    manifest_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    generation_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    prepare_token: Annotated[str, Field(pattern=_TOKEN_PATTERN)]

    @model_validator(mode="after")
    def validate_request_window(self) -> CancelPreparedMultiTunnelDeploymentRequest:
        if self.expires_at <= self.issued_at:
            raise ValueError("Request expiry must follow its issue time")
        if self.expires_at - self.issued_at > MAX_DEPLOYMENT_REQUEST_TTL_SECONDS:
            raise ValueError("Request lifetime exceeds the deployment protocol limit")
        for field in ("request_id", "deployment_id", "candidate_id", "generation_id"):
            value = getattr(self, field)
            try:
                if str(uuid.UUID(value)) != value:
                    raise ValueError
            except (ValueError, AttributeError, TypeError):
                raise ValueError(f"{field} must be a canonical lowercase UUID") from None
        return self


MultiTunnelDeploymentRequest = Annotated[
    PrepareMultiTunnelDeploymentRequest
    | ValidatePreparedMultiTunnelDeploymentRequest
    | CancelPreparedMultiTunnelDeploymentRequest,
    Field(discriminator="operation"),
]


class PreparedMultiTunnelDeploymentReceipt(_StrictModel):
    """Secret-minimised receipt for a locally staged multi-tunnel generation."""

    deployment_protocol_version: Literal[2]
    request_id: UUIDString
    deployment_id: UUIDString
    candidate_id: UUIDString
    generation_id: UUIDString
    operation: Literal["waterwall.multi_tunnel.prepared"]
    local_role: Literal["client", "server"]
    manifest_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    generation_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    core_config_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    tunnel_count: Annotated[int, Field(ge=1, le=MAX_MULTI_TUNNEL_COUNT)]
    waterwall_version: Annotated[
        str,
        Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9.+_-]*$"),
    ]
    waterwall_binary_sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]
    prepare_token: Annotated[str, Field(pattern=_TOKEN_PATTERN)]
    prepared_at: EpochSeconds
    expires_at: EpochSeconds

    @model_validator(mode="after")
    def validate_candidate_window(self) -> PreparedMultiTunnelDeploymentReceipt:
        if self.expires_at <= self.prepared_at:
            raise ValueError("Prepared candidate expiry must follow preparation time")
        if self.expires_at - self.prepared_at > MAX_PREPARED_CANDIDATE_TTL_SECONDS:
            raise ValueError("Prepared candidate lifetime exceeds the protocol limit")
        return self


_MULTI_TUNNEL_REQUEST_ADAPTER = TypeAdapter(MultiTunnelDeploymentRequest)
_MULTI_TUNNEL_RECEIPT_ADAPTER = TypeAdapter(PreparedMultiTunnelDeploymentReceipt)


def parse_multi_tunnel_deployment_request(
    raw_message: bytes | bytearray,
    *,
    now_epoch: int | None = None,
) -> MultiTunnelDeploymentRequest:
    """Parse a bounded v2 prepare/cancel request after peer authentication."""
    if not isinstance(raw_message, (bytes, bytearray)):
        raise DeploymentProtocolError("Deployment messages must be UTF-8 bytes")
    if not raw_message or len(raw_message) > MAX_DEPLOYMENT_MESSAGE_BYTES:
        raise DeploymentProtocolError("Deployment messages are outside the size limit")
    try:
        decoded = bytes(raw_message).decode("utf-8")
    except UnicodeDecodeError:
        raise DeploymentProtocolError("Deployment messages must be valid UTF-8") from None
    try:
        payload = json.loads(decoded, object_pairs_hook=_reject_duplicate_keys)
    except DeploymentProtocolError:
        raise
    except (json.JSONDecodeError, RecursionError):
        raise DeploymentProtocolError("Deployment message is not valid JSON") from None
    if not isinstance(payload, dict):
        raise DeploymentProtocolError("Deployment request must be a JSON object")
    try:
        request = _MULTI_TUNNEL_REQUEST_ADAPTER.validate_python(payload, strict=True)
    except ValidationError:
        raise DeploymentProtocolError("Deployment request does not match multi-tunnel protocol v2") from None

    if now_epoch is None:
        now_epoch = int(time.time())
    if isinstance(now_epoch, bool) or not isinstance(now_epoch, int) or now_epoch < 0:
        raise DeploymentProtocolError("Invalid deployment protocol clock value")
    if request.issued_at > now_epoch + MAX_DEPLOYMENT_CLOCK_SKEW_SECONDS:
        raise DeploymentProtocolError("Deployment request issue time is too far in the future")
    if request.expires_at <= now_epoch:
        raise DeploymentProtocolError("Deployment request has expired")
    return request


def multi_tunnel_manifest_sha256(manifest: object) -> str:
    """Hash a validated manifest independent of list order or local endpoint role."""
    try:
        validated = MultiTunnelGenerationManifest.model_validate(manifest, strict=True)
    except ValidationError:
        raise DeploymentProtocolError("Multi-tunnel generation manifest is invalid") from None
    canonical = {
        "manifest_version": validated.manifest_version,
        "tunnels": [
            item.model_dump(mode="json")
            for item in sorted(validated.tunnels, key=lambda item: (item.name.casefold(), item.name))
        ],
    }
    encoded = json.dumps(
        canonical,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_prepared_multi_tunnel_deployment_receipt(
    payload: object,
) -> PreparedMultiTunnelDeploymentReceipt:
    """Validate a peer's v2 prepared receipt before a coordinator can use it."""
    try:
        return _MULTI_TUNNEL_RECEIPT_ADAPTER.validate_python(payload, strict=True)
    except ValidationError:
        raise DeploymentProtocolError("Multi-tunnel prepared receipt is invalid") from None
