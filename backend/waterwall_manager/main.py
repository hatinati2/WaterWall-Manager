from fastapi import FastAPI

from waterwall_manager import __version__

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
        "stage": "foundation",
    }
