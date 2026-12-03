"""Start an isolated Manager API and serve the production-built SPA for Playwright."""

from __future__ import annotations

import base64
import os
import re
import secrets
import sys
import tempfile
from pathlib import Path

import uvicorn

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = REPOSITORY_ROOT / "backend"
FRONTEND_DIST = REPOSITORY_ROOT / "frontend" / "dist"
sys.path.insert(0, str(BACKEND_ROOT))

from waterwall_manager.auth import hash_password  # noqa: E402

BASE_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9_-]{32,100}$")
base_path = os.environ.get(
    "E2E_PANEL_BASE_PATH",
    "/waterwall-manager-browser-smoke-path-2026-12-03-abcdef0123456789",
)
if not BASE_PATH_PATTERN.fullmatch(base_path):
    raise SystemExit("E2E_PANEL_BASE_PATH must be a 32-100 character secret-style URL path.")

if not (FRONTEND_DIST / "index.html").is_file():
    raise SystemExit("Build the frontend before starting the browser smoke server.")

port = int(os.environ.get("E2E_PANEL_PORT", "4173"))
username = os.environ.get("E2E_ADMIN_USERNAME", "admin_user")
password = os.environ.get("E2E_ADMIN_PASSWORD", "browser-smoke-admin-password-2026")

with tempfile.TemporaryDirectory(prefix="waterwall-manager-e2e-") as raw_state_dir:
    state_dir = Path(raw_state_dir).resolve()
    state_dir.chmod(0o700)

    os.environ.update(
        {
            "WATERWALL_MANAGER_BASE_PATH": base_path,
            "WATERWALL_MANAGER_ADMIN_USERNAME": username,
            "WATERWALL_MANAGER_ADMIN_PASSWORD_HASH": hash_password(password),
            "WATERWALL_MANAGER_SESSION_SECRET": base64.urlsafe_b64encode(
                secrets.token_bytes(48)
            ).decode("ascii"),
            "WATERWALL_MANAGER_STATE_DIR": str(state_dir),
            "WATERWALL_MANAGER_FRONTEND_DIR": str(FRONTEND_DIST.resolve()),
            "WATERWALL_MANAGER_ALLOWED_HOSTS": "127.0.0.1,localhost",
            "WATERWALL_MANAGER_PORT": str(port),
        }
    )

    uvicorn.run(
        "waterwall_manager.main:app",
        host="127.0.0.1",
        port=port,
        log_level="warning",
    )
