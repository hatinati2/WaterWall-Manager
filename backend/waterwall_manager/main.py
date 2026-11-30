from typing import Any

from fastapi import FastAPI, HTTPException, Query

from waterwall_manager import __version__
from waterwall_manager.catalog_service import (
    CatalogError,
    get_catalog_node,
    get_catalog_summary,
    get_core_settings_catalog,
    get_legacy_nodes,
    list_catalog_nodes,
)
from waterwall_manager.core_validator import validate_core_config

app = FastAPI(
    title="WaterWall Manager API",
    version=__version__,
    description="Local control plane for a WaterWall host.",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.get("/api/health", tags=["system"])
async def health() -> dict[str, str]:
    """Non-sensitive liveness endpoint; it exposes no host paths or secrets."""
    return {
        "status": "ok",
        "service": "waterwall-manager-api",
        "version": __version__,
        "stage": "catalog-api",
    }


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
