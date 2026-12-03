# Browser smoke tests

The frontend browser smoke suite uses Playwright Chromium against the production-built SPA
served by the real local FastAPI Manager application. The test server provisions a temporary
administrator, a fresh session-signing key and a private temporary state directory for each
test run. It serves the panel below an installer-style non-root base path.

No production WaterWall host, installed WaterWall binary, systemd service, or remote Agent
transport is needed. The Agent inventory test supplies one deterministic API fixture; the
pairing-invitation request still goes to the isolated local Manager backend.

## Requirements

- Python 3.11
- Node.js 22
- npm
- Chromium system dependencies supported by Playwright

## Run locally

From the repository root:

```bash
python -m pip install -e ./backend
cd frontend
npm install
npx playwright install chromium
npm run build
npm run test:e2e
```

Playwright starts `e2e/test_server.py` automatically. It binds only to `127.0.0.1:4173`,
uses an isolated secret-style panel path, and removes its temporary state directory when the
server exits. The test administrator credentials and path are test fixtures only; do not reuse
them for a deployed Manager instance.

The suite checks the installer-provisioned sign-in screen, authenticated and unauthenticated
API access, CSRF rejection and acceptance through the UI, logout, production asset loading
under the non-root panel path, catalog search/schema inspection, graph validation, primary
view navigation, and the Agent registry presentation. Console errors and uncaught page
exceptions fail the tests.

## CI

The frontend CI job installs the backend dependencies, builds the production SPA, installs
Playwright Chromium, and runs `npm run test:e2e`.

## Additional error and Backup-view coverage

The browser suite also verifies that invalid installer credentials stay on the sign-in
screen with a visible error; catalog and graph-validation API failures are surfaced in
their respective views; and the Agent registry's Retry action can recover from a temporary
local API failure.

The Backups view uses the real local Manager API to create private mode-0600 archives
and verify their manifests and file digests. Browser tests cover create/verification success
and failure, and the verified-only offline restore guide. The guide displays commands but
does not execute them: no restore endpoint, download, delete, or retention cleanup is exposed
to the panel. The root-only CLI remains the only restore path; it requires systemd to report
the Manager service as inactive and creates/verifies a fresh pre-restore snapshot before
writing. The backup CLI and API are covered by `backend/tests/test_backup_cli.py` and
`backend/tests/test_backup_api.py`; safety constraints are documented in
[BACKUP-RESTORE.md](./BACKUP-RESTORE.md).

