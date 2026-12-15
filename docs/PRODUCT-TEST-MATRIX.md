# WaterWall Manager — Structured Product Test Matrix

**Inventory date:** 15 December 2026  
**Inventory baseline:** `main` at `3339ff11d4ad1bfef4813fe58fbad5842063eff0`
**Purpose:** map implemented product areas to the automated test inventory and identify what evidence is still missing before product acceptance.

> **Evidence rule:** a test file existing, a CI job passing, or static validation succeeding does not prove a live WaterWall tunnel works. Keep source/schema validation, exact installed-build capability, Core configuration acceptance, service startup, protocol handshake, application traffic, health, rollback, and performance as separate evidence levels.

## 1. Current automated test inventory

The repository currently contains:

| Area | Inventory on `main` | CI execution |
|---|---:|---|
| Backend tests | 100 Python test modules under `backend/tests` | Backend job installs the package, checks catalog provenance, runs `python -m pytest -q`, then Ruff. |
| Installer / lifecycle script tests | 9 Python test modules under `scripts/tests` | Shell job runs Bash syntax validation and 8 script test modules; the uninstall integration module is run separately. |
| Browser end-to-end | 1 Playwright spec file, containing 70 named test cases: `frontend/e2e/panel.spec.ts`, plus its test server and constants | Frontend job builds the production frontend, installs Chromium, then runs `npm run test:e2e`. |
| Uninstall integration | `scripts/tests/test_uninstall_integration.py` | Separate `ubuntu-24.04` GitHub-hosted disposable runner; uses real absolute install paths only inside that disposable VM. |
| Static analysis | CodeQL for Python, JavaScript/TypeScript, and GitHub Actions | Separate CodeQL workflow. |

Latest verified post-merge runs for this inventory baseline:
- [CI run 49177226840](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49177226840) — `backend`, `frontend`, `shell`, and `uninstall-integration` all succeeded.
- [CodeQL run 49177226798](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49177226798) — `Analyze (python)`, `Analyze (javascript-typescript)`, and `Analyze (actions)` all succeeded.

These results confirm that the configured repository checks passed for the baseline commit. They are not code-coverage measurements, do not prove every feature path has a test, and do not provide live-host or production acceptance evidence.

## 2. Feature-to-test inventory

### 2.1 High-risk test cases inspected by name

The following source files were opened and their test functions enumerated during this first case-level review. Counts below are for the named test functions/cases in the listed file only; they are not a suite-wide coverage metric.

| Risk area | File-level count | Representative named cases observed |
|---|---:|---|
| Authentication and browser boundary | 14 | `test_api_requires_session_and_csrf_for_mutations`, `test_session_signature_and_expiry_are_checked`, `test_panel_rejects_unlisted_hostnames_and_wrong_ports`, `test_login_rejects_foreign_null_and_https_origins`, `test_cross_site_fetch_metadata_and_referer_are_rejected` |
| Manager-owned service discovery | 4 | `test_discovery_queries_only_the_fixed_manager_owned_unit`, `test_discovery_refuses_an_unexpected_service_name`, `test_discovery_does_not_adopt_unexpected_execstart` |
| Core lifecycle boundary | 21 | `test_register_core_config_rejects_unknown_role_before_helper`, `test_discard_prepared_config_keeps_token_out_of_command_arguments`, `test_rollback_core_config_invokes_only_fixed_rollback_command`, `test_list_core_tunnels_rejects_malformed_or_secret_bearing_history` |
| Agent deployment coordination | 34 | `test_wrong_remote_manager_identity_is_untrusted_and_local_candidate_is_cancelled`, `test_remote_prepare_outage_cancels_only_local_candidate_and_marks_remote_unknown`, `test_activation_failure_automatically_rolls_back_both_exact_candidates`, `test_incomplete_automatic_rollback_can_be_retried_without_reverting_new_candidates` |
| Agent TLS / transport | 17 | `test_tls_contexts_enforce_tls13_and_both_certificate_directions`, `test_agent_certificate_uri_must_match_the_approved_registry_peer`, `test_authenticated_agent_request_is_durable_and_replay_is_rejected`, `test_revoked_agent_certificate_is_rejected_on_next_request` |
| Client endpoint transfer constraints | 12 | `test_rejects_remote_exit_graphs_that_break_security_contract`, `test_rejects_unrecognized_or_non_linear_remote_exit_graph`, `test_rejects_datagram_graphs_outside_generated_security_contract`, `test_rejects_extra_nodes_and_broken_datagram_chain` |
| Backup and restore | 28 | `test_verify_rejects_modified_archive_content`, `test_verify_rejects_path_traversal_archive`, `test_restore_rolls_back_both_targets_if_second_swap_fails`, `test_restore_cli_fails_closed_when_systemctl_cannot_confirm_state` |
| Uninstall integration on disposable CI VM | 27 | `test_dry_runs_are_read_only`, `test_apply_keep_state_preserves_core_runtime_and_unmanaged_resources`, `test_full_uninstall_core_preflight_failure_is_non_destructive`, `test_mid_uninstall_failure_rolls_back_application_and_service_state` |
| Browser workflows | 70 | `installer-provisioned login, session and CSRF protection, and logout`, `Advanced Graph Editor reports compatible, ambiguous, unknown and incompatible endpoint connections`, `Multi-Tunnel v2 keeps incomplete rollback visible and offers an exact-generation retry`, `network family provides a browser-only WireGuard Client handoff without sending Client private keys or PSK to Manager APIs` |

This spot review confirms that several important negative and recovery paths are explicitly represented in tests. It does not establish that all feature requirements are covered, nor that all fixtures behave like live hosts. In particular, the coordinator's simulated/two-manager code-path tests and browser tests do not replace the separately authorized operational acceptance on two non-production Managers.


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

### 2.2 First focused regression review — Manager-owned Core discovery

A focused source/test review of `backend/waterwall_manager/service_discovery.py` found four fail-closed branches that were implemented but not directly asserted by the original four-test module. Four new test functions (one parametrized across two metadata-tampering variants) have been added to `backend/tests/test_manager_owned_discovery.py`:

| New test | Expected safety property | Status |
|---|---|---|
| `test_discovery_fails_closed_when_ownership_record_cannot_be_verified` | Ownership-marker verification error returns unavailable, exposes no raw helper error, and does not query systemd. | Automated — CI (PR #227) |
| `test_discovery_fails_closed_when_no_trusted_systemctl_exists` | Missing trusted systemctl returns unavailable; no fallback command is attempted. | Automated — CI (PR #227) |
| `test_discovery_rejects_manager_unit_metadata_outside_owned_contract` | Both a replaced unit fragment path and a redirected Core config path are rejected; the service is not adopted. | Automated — CI (PR #227) |
| `test_discovery_fails_closed_when_systemctl_query_times_out` | A timed-out read-only systemd metadata query returns unavailable with no alternate command or service mutation. | Automated — CI (PR #227) |

The existing tests already cover absence of a Manager-owned installation, querying only the fixed unit, rejection of an unexpected ownership-record unit name, and rejection of an unexpected executable path. The new cases close the direct-assertion gaps above. They are mocked/unit-level tests and do not query or change a real host.

### 2.3 Browser-only WireGuard Client handoff — format-specific security contract

The `WWM-WGCLIENT1` code is intentionally different from the other transfer formats. Its full Client config, private key, and optional PSK live in browser memory and in the user-carried code. The receiver sends only a redacted Client graph to `/api/validate/config`; the real private key and PSK are not sent to Manager APIs or saved in Manager storage. The UI explicitly warns that this code is not encrypted, has no signature or sender authentication, and has no expiry or replay protection. These are documented properties of this format, not missing controls to silently infer.

The existing Playwright scenario already checks a successful export/import/download round trip, presence of the Client private key/PSK in the user-held code, absence of the Server private key, redaction of the validation request, absence of Manager-side persistence, and one malformed-prefix rejection.

Additional negative browser checks have now been added for:
- Unsupported envelope version and unexpected envelope fields.
- Invalid Client graph node count and malformed WireGuard private key.
- Non-canonical Base64URL, valid Base64URL containing invalid JSON, and invalid UTF-8.
- Oversized code input.
- Duplicate JSON object keys in both the top-level envelope and a nested Client graph object; reject before any validation API request.
- No validation API request and no API mutation for any of the rejected inputs.

**Status:** Existing round-trip and malformed-input cases are Automated — CI on PR #228. Duplicate-key rejection is pending CI on PR #257. The Frontend job completed **72 Playwright tests successfully**, including these malformed-input checks; Backend completed 1,373 tests, Shell completed 73 helper tests, Uninstall Integration passed, all three CodeQL analyses passed, and Dependency Review passed. Do not claim sender authenticity, confidentiality, expiry, replay prevention, or tamper-proof integrity for this format. Its safety boundary is strict supported-graph validation plus browser-only secret handling and an explicit trusted-channel warning.

### 2.4 Diagnostics bundle projection and failure handling

The initial review found only two endpoint-level Diagnostics tests. The bundle builder uses an explicit allowlist, but two malformed-input cases were not safe: extremely large integers could raise during numeric conversion, and non-string Audit event fields could raise during set membership. These are now normalized/ignored without exposing source values or failing the whole bundle.

Additional tests added:

| Test | Safety / correctness property | Status |
|---|---|---|
| `test_diagnostics_bundle_skips_unhashable_audit_fields_and_oversized_timestamps` | Unhashable event/outcome values are ignored; oversized timestamps are omitted; valid allowlisted audit summaries remain. | Automated — CI (PR #229) |
| `test_diagnostics_bundle_sanitizes_huge_and_non_finite_numeric_inputs` | Huge integers, NaN and infinities become null rather than raising or leaking raw values. | Automated — CI (PR #229) |
| `test_diagnostics_bundle_bounds_history_events_and_alerts_and_drops_unknown_fields` | Tunnel history, alerts, events and audit aggregation remain bounded; unknown fields and secret sentinels are omitted. | Automated — CI (PR #229) |
| `test_empty_fallback_reports_are_marked_unavailable` | Empty fallback dictionaries are not misreported as successful Operations/Audit reads. | Automated — CI (PR #229) |
| `test_diagnostics_endpoint_degrades_safely_when_dependencies_fail_and_foreign_service_is_seen` | Core/history/audit read failures produce sanitized unavailable sections; foreign service paths and PIDs are never inspected. | Automated — CI (PR #229) |

The existing endpoint tests continue to cover a successful secret-free ZIP for a verified Manager-owned Core and complete exclusion of unowned service/process inspection. All added fixtures are pure unit or monkeypatched API tests; they do not call systemd or inspect a real host.

### 2.5 Backup/Restore lock integrity and concurrency

The current Backup/Restore suite covers archive integrity, traversal, permissions, stopped-service checks, pre-restore snapshots, second-target swap rollback, and service-state rechecks. A targeted review of `_restore_lock` found that its most important guarantees were implemented but not directly asserted:

- A second restore cannot acquire the same lock while one restore holds it.
- The lock must be a private, regular, single-link file owned by the expected UID.
- A pre-existing permissive or hard-linked lock is rejected.
- A symlink at the lock path is not followed and its target is not changed.

Four regression tests have been added to `backend/tests/test_backup_cli.py`:

| Test | Safety property | Status |
|---|---|---|
| `test_restore_lock_refuses_a_second_active_restore_and_releases_cleanly` | Exclusive non-blocking lock rejects a concurrent restore and is released after the owner exits. | Automated — CI (PR #230) |
| `test_restore_lock_rejects_a_permissive_preexisting_lock_file` | Existing lock permissions are verified; unsafe mode is not silently repaired or accepted. | Automated — CI (PR #230) |
| `test_restore_lock_rejects_a_hardlinked_lock_file` | Lock must have exactly one hard link. | Automated — CI (PR #230) |
| `test_restore_lock_rejects_a_symlink_without_touching_its_target` | `O_NOFOLLOW`/fail-closed behavior preserves the symlink target. | Automated — CI (PR #230) |

These are temporary-directory unit tests using the host's file-lock primitive. They do not stop services, write Manager state, or operate on a real host.

### 2.6 Backup archive path and TAR member validation

The current verifier rejects symlink archive paths, hard-linked archive files, duplicate archive members, and non-regular TAR members. A focused regression gap remained: these checks existed in `verify_backup`, but had no direct test cases.

Additional tests added to `backend/tests/test_backup_cli.py`:

| Test | Safety property | Status |
|---|---|---|
| `test_verify_rejects_symlink_or_hardlinked_archive_path` | Rejects an archive path that resolves through a symlink or has more than one hard link. | Automated — CI (PR #231) |
| `test_verify_rejects_duplicate_archive_members` | Rejects a repeated member name even when the member's content and manifest otherwise match. | Automated — CI (PR #231) |
| `test_verify_rejects_non_regular_archive_members` | Rejects both symbolic-link and hard-link TAR entries in place of a declared regular file. | Automated — CI (PR #231) |

The archive fixtures are created in a private temporary directory and are never extracted to a host path. No restore is performed by these tests.

### 2.7 Operations and network metrics — numeric overflow boundaries

A targeted case-level review found that Operations History converts bounded numeric inputs with `float(value)` without handling integer conversion overflow. It also accepted injected sample clocks above SQLite's signed 64-bit integer range. Network metrics had the same unbounded-clock boundary before persisting nanosecond timestamps into SQLite.

The numeric conversion now maps conversion failures to `OperationsHistoryInvalid`; Operations History and Network Metrics clocks are bounded to the SQLite integer range before any database or procfs access.

New regression tests:

| Test | Safety / correctness property | Status |
|---|---|---|
| `test_history_rejects_numeric_values_too_large_for_float_conversion` | Extremely large numeric input is rejected as a controlled OperationsHistoryInvalid error; no database is created. | Automated — CI (PR #232) |
| `test_history_rejects_timestamp_outside_sqlite_integer_range` | Out-of-range timestamps are rejected before SQLite is opened. | Automated — CI (PR #232) |
| `test_network_metrics_rejects_timestamp_outside_sqlite_integer_range_before_sampling` | Out-of-range nanosecond clocks are rejected before procfs is read or history is written. | Automated — CI (PR #232) |
| `test_operations_sample_api_rejects_oversized_numeric_value_safely` | API returns a sanitized 400 response instead of an unhandled server error; no history DB is created. | Automated — CI (PR #232) |

All tests use temporary directories and mocked host metric sources. They do not inspect or modify a real host, network interface, cgroup, service, or database.


### 2.8 Agent Client-transfer lock — direct file-lock regression coverage

A source/test comparison of `backend/waterwall_manager/agents/dispatch.py::_acquire_client_tunnel_transfer_lock` found that all existing Client-transfer dispatcher tests replaced the real lock acquire/release functions with a no-op fixture (`_patch_transfer_lock`). The dispatcher behavior had tests, but the lock's own filesystem and concurrency contract had no direct test.

Five focused tests have been added to `backend/tests/test_agent_tunnel_transfer_dispatch.py`:

| Test | Safety property | Status |
|---|---|---|
| `test_client_tunnel_transfer_lock_excludes_concurrent_transfer_and_releases` | A second independent open cannot enter while the first transfer holds the lock; a new transfer can acquire after release. | Automated — CI (PR #273) |
| `test_client_tunnel_transfer_lock_rejects_non_private_state_directory` | A state directory with group/other permissions is rejected. | Automated — CI (PR #273) |
| `test_client_tunnel_transfer_lock_rejects_permissive_lock_file_without_repairing_it` | A pre-existing permissive lock is rejected and not silently chmodded. | Automated — CI (PR #273) |
| `test_client_tunnel_transfer_lock_rejects_hardlinked_lock_file` | A lock with more than one hard link is rejected. | Automated — CI (PR #273) |
| `test_client_tunnel_transfer_lock_rejects_symlink_without_touching_target` | A symlink lock is rejected without following or changing its target. | Automated — CI (PR #273) |

All cases use pytest temporary directories, local file descriptors and the host file-lock primitive only. They do not create Manager state, register a tunnel, call systemd, start/stop Core, inspect a production VPS, or change firewall/network settings. Keep the existing no-op lock fixture for tests that are specifically testing dispatcher policy; these new tests exercise the real lock implementation directly.


### 2.9 Noise pairing transport — unauthenticated session rejection

A focused review of the invitation-bound Noise-PSK server path found that the positive direct-TCP and WebSocket pairing flows were covered, but two pre-bootstrap rejection boundaries had no direct regression assertions:

| Test | Safety property | Status |
|---|---|---|
| `test_noise_pairing_rejects_unknown_invitation_before_protocol_io` | Unknown invitation IDs are rejected before reading or writing any Noise frame. | Automated — CI (PR #275) |
| `test_noise_pairing_rejects_unauthenticated_request_before_bootstrap` | Invalid encrypted request data is rejected before the pairing bootstrap dispatcher runs or creates a peer. | Automated — CI (PR #275) |

Both tests use temporary private state directories and in-memory frame callbacks. They do not open a listener, perform network I/O, start Core, or touch a VPS.



### 2.10 Agent listener — pairing bootstrap remains opt-in

A review of the public Agent listener front door confirmed that Noise pairing is disabled by default and is enabled only through the explicit `allow_pairing_bootstrap` option. The regression case below exercises the actual TCP front door with the default policy, sends the Noise preface, and verifies that the connection is closed before the Agent registry is created.

| Test | Safety property | Status |
|---|---|---|
| `test_agent_listener_rejects_noise_pairing_when_bootstrap_is_not_enabled` | The default listener rejects the Noise pairing preface and creates no Agent registry when bootstrap is not explicitly enabled. | Pending CI |

The test uses a local ephemeral TCP listener, TLS test certificates, and a private temporary directory only. It does not pair a peer, start Core, or touch a VPS.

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

Backup/restore now has 32 named CLI tests covering archive integrity, path traversal, permissions, stopped-service checks, pre-restore snapshots, partial-swap rollback, restore lock integrity/concurrency, and exact rollback. PR #231 adds three more archive-verifier test functions (with four parametrized variants) for linked paths, duplicate members, and non-regular TAR entries. Diagnostics now has 7 endpoint/module tests in PR #229, covering secret-free output, unowned/foreign-service exclusion, malformed Audit/numeric values, bounded projection, and unavailable-state reporting for failed history reads. Operations History has 9 existing unit cases and 3 API tests; Network Metrics has 12 parser/store cases and 4 API tests. PR #232 adds four numeric overflow and SQLite clock-boundary cases across these paths; CI passed with 1,391 backend tests and 72 Playwright tests. Next inspect remaining monitoring-history corruption and recovery gaps. Do not infer service-level correctness from API-level tests.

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
