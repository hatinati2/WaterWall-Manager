"""Resolve a shared multi-tunnel manifest against one Manager's private drafts.

The resolver is read-only. It compiles each selected local endpoint graph in
memory and returns an internal result for future candidate staging. Public API
callers must use the redacted summary and must never serialize the configs.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any

from pydantic import ValidationError

from waterwall_manager.agents.deployment_protocol import (
    DeploymentProtocolError,
    MultiTunnelGenerationManifest,
    multi_tunnel_manifest_sha256,
)
from waterwall_manager.config_compiler import ConfigCompileError, compile_config_pair
from waterwall_manager.tunnel_store import (
    TunnelDesignInvalid,
    TunnelDesignNotFound,
    TunnelStoreUnavailable,
    get_tunnel_design,
    list_tunnel_designs,
    tunnel_design_sha256,
)


class MultiTunnelResolutionError(ValueError):
    """A manifest entry cannot be resolved and compiled for this Manager."""

    def __init__(self, message: str, *, status_code: int = 422, code: str = "manifest_invalid"):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


def resolve_local_multi_tunnel_manifest(
    database_path: str | os.PathLike[str],
    manifest: object,
    local_role: str,
) -> dict[str, Any]:
    """Resolve and compile every manifest item for this Manager's selected role.

    The returned tunnel configs contain local credentials and are internal
    data. Callers must never include them in an HTTP response or Agent message.
    """
    if not isinstance(local_role, str) or local_role not in {"client", "server"}:
        raise MultiTunnelResolutionError(
            "Local endpoint role must be client or server.",
            status_code=422,
            code="invalid_local_role",
        )

    try:
        validated_manifest = MultiTunnelGenerationManifest.model_validate(manifest, strict=True)
        manifest_digest = multi_tunnel_manifest_sha256(validated_manifest.model_dump(mode="json"))
    except (ValidationError, DeploymentProtocolError):
        raise MultiTunnelResolutionError(
            "The multi-tunnel manifest is invalid.",
            status_code=422,
            code="invalid_manifest",
        ) from None

    listing = list_tunnel_designs(database_path)
    saved_items = listing.get("items")
    if not isinstance(saved_items, list):
        raise TunnelStoreUnavailable("Saved tunnel inventory is invalid")

    resolved: list[dict[str, Any]] = []
    summary_for_digest: list[dict[str, Any]] = []

    for reference in validated_manifest.tunnels:
        named_drafts = [
            item
            for item in saved_items
            if isinstance(item, dict)
            and isinstance(item.get("name"), str)
            and item["name"].casefold() == reference.name.casefold()
        ]
        if not named_drafts:
            raise MultiTunnelResolutionError(
                f"Saved design '{reference.name}' was not found on this Manager.",
                status_code=409,
                code="saved_design_not_found",
            )

        matches: list[dict[str, Any]] = []
        for summary in named_drafts:
            try:
                saved = get_tunnel_design(database_path, summary["tunnel_id"])
                digest = tunnel_design_sha256(saved["design"])
            except (KeyError, TypeError, ValueError):
                continue
            except (TunnelDesignInvalid, TunnelDesignNotFound):
                raise MultiTunnelResolutionError(
                    "A saved design entry could not be verified safely.",
                    status_code=409,
                    code="saved_design_invalid",
                ) from None
            if digest == reference.design_sha256:
                matches.append(saved)

        if not matches:
            raise MultiTunnelResolutionError(
                f"Saved design '{reference.name}' does not match the manifest fingerprint.",
                status_code=409,
                code="design_fingerprint_mismatch",
            )
        if len(matches) != 1:
            raise MultiTunnelResolutionError(
                f"Saved design '{reference.name}' is ambiguous in this Manager's library.",
                status_code=409,
                code="saved_design_ambiguous",
            )

        saved = matches[0]
        if saved.get("local_role") != local_role:
            raise MultiTunnelResolutionError(
                f"Saved design '{reference.name}' is not assigned to the selected local role.",
                status_code=409,
                code="saved_design_role_mismatch",
            )

        design = saved.get("design")
        if not isinstance(design, dict):
            raise MultiTunnelResolutionError(
                f"Saved design '{reference.name}' is invalid.",
                status_code=409,
                code="saved_design_invalid",
            )
        try:
            compiled = compile_config_pair(
                {
                    "client_endpoint": design["endpoints"]["client"],
                    "server_endpoint": design["endpoints"]["server"],
                    "client_config": design["client_config"],
                    "server_config": design["server_config"],
                    "pairs": design["pairs"],
                }
            )
        except (KeyError, TypeError, ConfigCompileError):
            raise MultiTunnelResolutionError(
                f"Saved design '{reference.name}' could not be compiled.",
                status_code=422,
                code="design_compile_failed",
            ) from None

        if compiled.get("compiled") is not True:
            raise MultiTunnelResolutionError(
                f"Saved design '{reference.name}' failed graph or pair validation.",
                status_code=422,
                code="design_validation_failed",
            )

        artifacts = compiled.get("artifacts")
        artifact = artifacts.get(local_role) if isinstance(artifacts, dict) else None
        config = artifact.get("config") if isinstance(artifact, dict) else None
        config_digest = artifact.get("sha256") if isinstance(artifact, dict) else None
        nodes = config.get("nodes") if isinstance(config, dict) else None
        if (
            not isinstance(config, dict)
            or not isinstance(nodes, list)
            or not isinstance(config_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", config_digest)
        ):
            raise MultiTunnelResolutionError(
                f"Saved design '{reference.name}' produced an incomplete local artifact.",
                status_code=503,
                code="design_artifact_invalid",
            )

        resolved_item = {
            "name": reference.name,
            "tunnel_id": saved["tunnel_id"],
            "local_role": local_role,
            "design_sha256": reference.design_sha256,
            "config_sha256": config_digest,
            "node_count": len(nodes),
            "config": config,
        }
        resolved.append(resolved_item)
        summary_for_digest.append(
            {
                "name": reference.name,
                "design_sha256": reference.design_sha256,
                "config_sha256": config_digest,
                "node_count": len(nodes),
            }
        )

    canonical_generation = {
        "manifest_sha256": manifest_digest,
        "local_role": local_role,
        "tunnels": sorted(
            summary_for_digest,
            key=lambda item: (item["name"].casefold(), item["name"]),
        ),
    }
    generation_digest = hashlib.sha256(
        json.dumps(
            canonical_generation,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    return {
        "resolved": True,
        "local_role": local_role,
        "manifest_sha256": manifest_digest,
        "generation_sha256": generation_digest,
        "tunnel_count": len(resolved),
        "tunnels": resolved,
    }


def public_multi_tunnel_resolution(result: dict[str, Any]) -> dict[str, Any]:
    """Return only non-secret plan metadata; never expose local graphs or IDs."""
    tunnels = result.get("tunnels")
    if not isinstance(tunnels, list):
        raise MultiTunnelResolutionError(
            "The local multi-tunnel resolution result is invalid.",
            status_code=503,
            code="resolution_result_invalid",
        )
    return {
        "resolved": result.get("resolved") is True,
        "local_role": result.get("local_role"),
        "manifest_sha256": result.get("manifest_sha256"),
        "generation_sha256": result.get("generation_sha256"),
        "tunnel_count": result.get("tunnel_count"),
        "tunnels": [
            {
                "name": item["name"],
                "design_sha256": item["design_sha256"],
                "config_sha256": item["config_sha256"],
                "node_count": item["node_count"],
            }
            for item in tunnels
            if isinstance(item, dict)
        ],
        "core_files_written": False,
        "core_service_changed": False,
        "peer_contacted": False,
        "runtime_validation_required": True,
        "runtime_validation_performed": False,
    }
