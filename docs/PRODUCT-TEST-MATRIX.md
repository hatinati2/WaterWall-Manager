# WaterWall Manager — Structured Product Test Matrix

**Inventory date:** 14 December 2026  
**Inventory baseline:** `main` at `fa1c900603bbeb0de5b9a2374528ef214a19820a`  
**Purpose:** map implemented product areas to the automated test inventory and identify what evidence is still missing before product acceptance.

> **Evidence rule:** a test file existing, a CI job passing, or static validation succeeding does not prove a live WaterWall tunnel works. Keep source/schema validation, exact installed-build capability, Core configuration acceptance, service startup, protocol handshake, application traffic, health, rollback, and performance as separate evidence levels.

## 1. Current automated test inventory

The repository currently contains:

| Area | Inventory on `main` | CI execution |
|---|---:|---|
| Backend tests | 100 Python test modules under `backend/tests` | Backend job installs the package, checks catalog provenance, runs `python -m pytest -q`, then Ruff. |
| Installer / lifecycle script tests | 9 Python test modules under `scripts/tests` | Shell job runs Bash syntax validation and 8 script test modules; the uninstall integration module is run separately. |
| Browser end-to-end | 1 Playwright spec: `frontend/e2e/panel.spec.ts` plus its test server and constants | Frontend job builds the production frontend, installs Chromium, then runs `npm run test:e2e`. |
| Uninstall integration | `scripts/tests/test_uninstall_integration.py` | Separate `ubuntu-24.04` GitHub-hosted disposable runner; uses real absolute install paths only inside that disposable VM. |
| Static analysis | CodeQL for Python, JavaScript/TypeScript, and GitHub Actions | Separate CodeQL workflow. |

Latest verified post-merge runs for this inventory baseline:
- [CI run 49177226840](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49177226840) — `backend`, `frontend`, `shell`, and `uninstall-integration` all succeeded.
- [CodeQL run 49177226798](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49177226798) — `Analyze (python)`, `Analyze (javascript-typescript)`, and `Analyze (actions)` all succeeded.

These results confirm that the configured repository checks passed for the baseline commit. They are not code-coverage measurements, do not prove every feature path has a test, and do not provide live-host or production acceptance evidence.

## 2. Feature-to-test inventory

The references below are an initial file-level mapping based on the test modules present in the repository. They are starting points for case-level review, not a claim that every behavior or edge case in a feature is covered.

| Product area | Existing test references | Initial assessment |
|---|---|---|
| Authentication, admin session, API security | `test_auth.py`, `test_security_store.py`, `test_server.py`, `test_admin_installer_prompt.py`, browser checks in `panel.spec.ts` | Automated coverage exists; review expiry, CSRF, Host/Origin, throttling, session invalidation, and secret-path handling case by case. |
| Node catalog, schemas, and Core settings | `test_catalog.py`, `test_catalog_api.py`, `test_node_schemas.py`, `test_core_schema.py`, `test_core_validation.py`, `test_catalog_*_schemas.py`, `test_official_waterwall_examples.py` | Broad schema/catalog test inventory exists. Documentation-derived schema validity must remain distinct from exact-binary support. |
| Graph, layer, pair, and config compilation | `test_graph_validation.py`, `test_pair_validation.py`, `test_layer_validation.py`, `test_layer_validator.py`, `test_config_compiler.py`, `test_config_inspector.py`, `test_topology_builder.py`, `test_modular_builder.py` | Broad static-validation inventory exists; negative and ambiguous-topology cases require traceability review. |
| Advanced Graph Editor and saved designs | `test_advanced_tunnel_bundle.py`, `test_tunnel_bundle.py`, `test_tunnel_bundle_api.py`, `test_tunnel_store.py`, `test_tunnel_store_api.py`, browser checks in `panel.spec.ts` | Data/API and UI paths are represented; verify lossless round trips and legacy compatibility independently. |
| Guided tunnel templates | `test_guided_halfduplex_template.py`, `test_guided_packet_gateways.py`, `test_reverse_tls_pair.py`, `test_reverse_reality_pair.py`, `test_reverse_mux_pair.py`, `test_wireguard_connection_mode.py`, plus catalog pair/schema tests | Some template-specific tests exist. Do not infer complete coverage of every guided TCP, UDP, proxy, reverse, WireGuard, multi-path, or packet-gateway template from this list. |
| Client-only transfer and compatibility formats | `test_client_template_bundle.py`, `test_client_template_bundle_api.py`, `test_transferable_client_templates.py`, `test_advanced_tunnel_bundle.py`, `test_tunnel_bundle.py`, `test_wireguard_connection_mode.py` | Transfer-related tests exist. Explicitly trace `WWM1`, `WWM-ADVANCED1`, `WWM-TEMPLATE1`, and `WWM-WGCLIENT1` round-trip, rejection, expiry/replay, and secret-exclusion cases. |
| Multi-tunnel storage and generation | `test_multi_tunnel_generation.py`, `test_tunnel_store.py`, `test_tunnel_store_api.py`, `test_agent_deployment_coordinator.py` | Core workflows are represented; verify cross-tunnel isolation, partial failure, idempotency, and exact-generation semantics. |
| Agent identity, pairing, transport, and authorization | `test_agent_*.py` modules, including `test_agent_manager_tls.py`, `test_agent_transport.py`, `test_agent_pairing_workflow.py`, `test_agent_registry.py`, `test_agent_server_identity.py`, `test_agent_protocol.py` | Extensive module inventory exists; review negative identity, wrong-role, replay, expiry, malformed envelope, and permission-denial paths. |
| Two-Manager deployment coordination | `test_agent_deployment_coordinator.py`, `test_agent_deployment_coordinator_api.py`, `test_agent_deployment_dispatch.py`, `test_agent_deployment_protocol.py` | Protocol/API tests exist. They do not replace the separately authorized two-host operational acceptance. |
| Manager-owned Core discovery and lifecycle | `test_core_lifecycle.py`, `test_core_lifecycle_api.py`, `test_manager_owned_discovery.py`, `test_manager_owned_runtime_probe.py`, `test_runtime_probe.py`, `test_service_discovery.py`, `test_service_main_pid_discovery.py`, `test_core_lifecycle_helper.py`, `test_core_lifecycle_bridge.py` | Ownership and lifecycle tests exist; case-level review must prove unknown/unowned resources fail closed and never get adopted or modified. |
| Installed-build capability and runtime evidence | `test_runtime_evidence_api.py`, `test_runtime_evidence_store.py`, `test_runtime_config_api.py`, `test_runtime_probe.py`, `test_manager_owned_runtime_probe.py` | Evidence APIs and stores are tested; the installed binary's real configuration acceptance and application traffic remain separate operational gates. |
| Backup and restore | `test_backup_api.py`, `test_backup_cli.py` | Automated tests exist; review integrity, tampering, partial restore, ownership mismatch, and exact rollback behavior. |
| Installer, access recovery, upgrade, and uninstall | `test_installer.py`, `test_installer_port_prompt.py`, `test_uninstall_script.py`, `test_upgrade_script.py`, plus `scripts/tests/test_install_*.py`, `test_access_recovery.py`, `test_upgrade.py`, `test_ensure_core.py`, `test_uninstall_integration.py` | Automation exists, including disposable-runner uninstall integration. Never run destructive acceptance against a production or unidentified host. |
| Monitoring, operation history, and diagnostics | `test_health.py`, `test_host_metrics.py`, `test_network_metrics.py`, `test_port_observer.py`, `test_runtime_*_metrics_api.py`, `test_service_*metrics.py`, `test_operations_history*.py`, `test_diagnostics_bundle_api.py` | Read-only and API test modules exist; review attribution limits, unavailable/partial states, and secret redaction. |
| Frontend workflows | `frontend/e2e/panel.spec.ts`, `frontend/e2e/test_server.py` | One large Playwright spec runs against a temporary local Manager API and a production-built SPA. Browser tests do not establish live Core traffic. |

## 3. Evidence that is explicitly not yet available

The following are not marked complete by the passing CI/CodeQL runs:

1. **Real non-production Core acceptance:** the documented two-Manager procedure is designed but not executed. Exact installed-Core config acceptance, Manager-owned service startup, protocol handshake, controlled application request/response, endpoint health, exact rollback after a staged failure, and resource/performance observations remain unproven.
2. **First-time operator usability:** the 180-second protocol is prepared, but no qualifying human study has been performed. The three-minute goal remains unverified.
3. **Per-template acceptance:** a test file for one template or one pair family is not evidence that every guided template is correct on its own exact Core build.
4. **Future Core versions/assets:** each different release, asset digest, architecture, or build recipe needs its own source/build audit and exact artifact-bound capability profile.
5. **Production readiness:** no CI result, schema result, test inventory, or non-production test authorizes production installation, deployment, traffic cutover, or operational claims.

## 4. Prioritized test work

### P0 — safe automated regression review (current phase)

- [ ] Read the actual test cases behind every high-risk test module; map each requirement to a named test, not just a filename.
- [ ] For ownership and lifecycle paths, verify unknown owner, foreign service, occupied path, stale identity, and mismatched hash all fail closed without side effects.
- [ ] For Agent and deployment paths, verify wrong identity/role, expired approval, replay, duplicate request, lost peer response, partial Commit/Verify, and unknown rollback result.
- [ ] For formats and transfer, verify legacy round trips, malformed/truncated input, expiry/replay, cross-role rejection, and absence of Server/private-key/PSK/secret material from Client transfers and logs.
- [ ] For backup/restore and uninstall, verify corrupt archive, ownership mismatch, interrupted step, rollback, retained data, and unrelated-resource sentinels.
- [ ] Record missing test cases as discrete additions; do not broaden product behavior merely to make a test pass.

### P1 — template-by-template offline validation

Review and execute tests for each supported family independently: linear TCP presets; VLESS/TLS, VMess/TLS, VMess/WebSocket/TLS and Trojan/TLS; QUIC, KCP, UDP-over-TCP, ENet and GNS; RTMP/RTMPS; TCP Reverse; Half-Duplex; ConnectionStripe; both WireGuard modes; SOCKS5/HTTP local proxies; and TUN/RawSocket packet gateways.

For each family record: canonical Client/Server graph, node schemas, pair constraints, generated config shape, installed-build gate, warning comprehension, negative cases, import/export behavior, and whether activation is blocked when evidence is unknown. These are offline/CI tasks only at this stage.

### P2 — recovery and observability regression

Run targeted backup/restore, upgrade/uninstall, operations-history, metrics, and diagnostics groups. Inspect failure injection and sanitization; do not infer service-level correctness from API-level tests.

### P3 — separately authorized non-production operational acceptance

Only after written authorization identifies the exact two disposable hosts, roles, test window, allowed Manager-owned service actions, pre-approved network path, baseline, and rollback authority may the documented two-host plan be executed. Use only actual Manager-owned Core services; never use the frozen Runtime Sandbox or a second disposable Core process. No firewall, route, NAT, sysctl, interface, or unrelated service changes are in scope.

### P4 — first-time operator study

Run the prepared 180-second study with genuinely inexperienced participants. Measure task completion, time, warning comprehension, errors, and recovery separately for each supported template. Do not remove warnings to improve scores.

## 5. Rules for updating this matrix

For every test case added or reviewed, record:
- Requirement / risk.
- Exact test file and test function name.
- Positive and negative conditions.
- Fixture type (pure unit, mocked host, disposable CI host, or authorized staging host).
- Side-effect boundary and ownership assertion.
- Secret-redaction assertion, when relevant.
- Last run / CI job and result.
- Remaining limitation.

Use only these evidence labels:
- **Automated — CI:** named test has run in repository CI.
- **Automated — local/staging:** named test has run in the stated non-production environment.
- **Designed — not executed:** procedure or test protocol exists, but no execution evidence.
- **Not tested:** no matching test/evidence was found.
- **Unknown:** evidence is unavailable or inconclusive.

Do not convert a test-file inventory into a coverage percentage without a real coverage report and an agreed measurement scope.
