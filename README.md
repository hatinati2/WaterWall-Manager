# WaterWall Manager

A per-server, self-hosted management panel for the [WaterWall networking core](https://github.com/radkesvat/WaterWall).

> **Status: foundation / active development.** This repository does not yet contain a production-ready panel, authentication, deployment engine, or a complete schema-backed configuration generator. See [the roadmap](docs/ROADMAP.md).

## Product goals

- One local panel and Agent on every server that runs WaterWall.
- Exactly one administrator account per installation. No public registration, reseller accounts, or multi-tenant roles.
- HTTP panel access on the explicitly requested port, reachable through both public and VPN interfaces. The panel URL includes a cryptographically random secret path.
- Visual chain builder plus an expert JSON editor.
- Version-aware catalog of WaterWall nodes and settings, validated against the installed WaterWall binary before deployment.
- Safe multi-server deployment: generate both sides, validate, back up, apply atomically, restart, health-check, and roll back on failure.
- Monitoring, logs, backups, audit history, and per-tunnel lifecycle management.

## Documentation

- [Product scope and capability requirements](docs/PRODUCT-SCOPE.md)
- [Architecture and safe deployment](docs/ARCHITECTURE.md)
- [Security model and HTTP warning](docs/SECURITY.md)
- [WaterWall core.json settings](docs/CORE-SETTINGS.md)
- [WaterWall node catalog](docs/NODE-CATALOG.md)
- [Development roadmap](docs/ROADMAP.md)

## Repository layout

- `backend/` — FastAPI control plane and local host manager.
- `frontend/` — React + TypeScript web interface.
- `catalog/` — documented WaterWall node inventory and verified node schemas as they are added.
- `docs/` — product scope, architecture, security and implementation roadmap.

## Local development

Backend:

```bash
cd backend
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
uvicorn waterwall_manager.main:app --reload --host 127.0.0.1 --port 8000
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

Open the Vite URL printed in the terminal. The development server proxies `/api` to FastAPI on localhost:8000.

## Security warning

HTTP is an explicit product requirement and is not silently replaced with HTTPS. Plain HTTP does **not** encrypt credentials, cookies, or configuration in transit. A secret URL path is not encryption. Before public exposure, use a unique strong admin password, TOTP, rate limiting, firewall/IP restrictions where practical, and prefer a trusted VPN for routine access. The current scaffold is for development only and must not be exposed to the public internet.

See [Security](docs/SECURITY.md) before deployment.
