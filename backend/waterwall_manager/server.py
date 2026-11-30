"""Production entry point for the WaterWall Manager HTTP panel."""
from __future__ import annotations

import os

import uvicorn

from waterwall_manager.main import app


def main() -> None:
    raw_port = os.environ.get("WATERWALL_MANAGER_PORT", "")
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise SystemExit("WATERWALL_MANAGER_PORT must be set by the installer") from exc
    if not 1024 <= port <= 65535:
        raise SystemExit("WATERWALL_MANAGER_PORT must be between 1024 and 65535")

    # The panel is deliberately HTTP-only. Disable request-line access logs so
    # the random secret URL path is never written to journald.
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=port,
        log_level="info",
        access_log=False,
        proxy_headers=False,
    )


if __name__ == "__main__":
    main()
