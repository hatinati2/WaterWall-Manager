# WaterWall Manager — Master Project Handoff & Operating Brief

**Status date:** 14 December 2026  
**Repository:** https://github.com/hatinati2/WaterWall-Manager  
**Official WaterWall Core:** https://github.com/radkesvat/WaterWall  
**Primary branch:** `main`  
**Live main branch:** [`main`](https://github.com/hatinati2/WaterWall-Manager/tree/main). Resolve its current tip from GitHub before acting; the test-matrix baseline for this update is recorded separately in `PRODUCT-TEST-MATRIX.md`.

This document consolidates project context, product purpose, technical boundaries, non-negotiable safety rules, current status, and continuation instructions. An assistant receiving it must treat these rules as established context. Do not ask the owner to repeat the background. If a new request conflicts with a red line below, preserve the red line and explain the conflict.

---

## 1. Project identity and purpose

WaterWall Manager is a self-hosted management panel for the official WaterWall networking Core.

Its purpose is to make tunnel design, validation, configuration, lifecycle management, monitoring, and coordinated deployment safer and easier, especially for operators without deep networking experience.

It is not merely a JSON editor or a collection of shell scripts. The intended product is a bounded management system with:

- One Manager panel and its local management components on each participating server.
- A beginner-oriented guided Tunnel Builder and an expert Advanced Graph Editor.
- Full expert JSON editing and lossless import/export.
- A source-backed, version-aware WaterWall node and global settings catalog.
- Accurate schema, graph, protocol-pair, compatibility, and exact-installed-build validation.
- Strictly ownership-bound management of Core installations created by that Manager.
- Optional, explicitly paired Managers for coordinated two-server deployments.
- Carefully controlled backup, restore, upgrade, uninstall, rollback, monitoring, operations history, and sanitized diagnostics.

The product must explain what will change, where it will change, why it is necessary, and what recovery path exists.

**The project is in active development and is not production-ready.**

## 2. Source of truth and technical authority

The official WaterWall Core source and official WaterWall documentation are authoritative for all WaterWall-specific behavior.

Do not invent or reinterpret node types, settings, defaults, protocol semantics, Stream/Datagram/Packet behavior, Client/Server pairing, `next` paths, named branches, bridge semantics, routing behavior, or global `core.json` options.

The catalog and schemas are derived from pinned official source and documentation evidence. A schema describes documented structure; it does not prove that a particular installed Core binary supports the node.

Keep these evidence levels separate:

1. Official documentation.
2. Pinned upstream source behavior.
3. Manager schema, graph, and pair validation.
4. Exact installed-build capability evidence.
5. Authorized non-production runtime and application-traffic evidence.
6. Separately approved production operation.

Never turn evidence from a lower level into a stronger claim.

## 3. Product goals

The intended product includes:

- Beginner-first guided setup for supported tunnel families.
- Advanced Graph Editor for uncommon designs.
- Full expert JSON editing, import, and export.
- A complete source-backed node catalog and global `core.json` settings reference.
- Accurate Client/Server generation and compatibility checks.
- Multiple tunnels per host.
- Safe, ownership-aware Core installation and lifecycle control.
- Optional Agent pairing and authenticated Manager-to-Manager communication.
- Explicit two-host deployment coordination using Prepare, Commit, Verify, Server-first Activate, Health, and exact Rollback.
- Monitoring, logs, metrics, operation history, configuration diffs, and sanitized diagnostic bundles.
- Verified backup, restore, upgrade, and uninstall workflows.
- Clear documentation of limitations and operational risks.

The beginner experience has a target of allowing a true first-time operator to complete an applicable design-and-handoff task within three minutes. This target is **not yet proven**. It requires timed testing with genuinely inexperienced users, not developer walkthroughs or Playwright alone.

A green schema or graph validation result is never proof that a live tunnel works.

## 4. Non-negotiable red lines

These rules override convenience, speed, feature requests, and broad statements of permission.

### 4.1 Existing installations and strict ownership

- Never interfere with an existing WaterWall installation, service, tunnel, configuration, listener, or related resource unless the exact resource is proven to be owned by this Manager and the requested operation is explicitly authorized.
- Never adopt, import, take over, modify, stop, restart, overwrite, or delete an unmanaged or manually installed WaterWall resource.
- If ownership is uncertain, ambiguous, missing, inconsistent, or cannot be verified, **fail closed**. Never guess.
- Never assume that a service, port, file, process, configuration, firewall rule, route, or interface belongs to this Manager because its name or behavior looks related.
- Preserve unrelated services and installations, including manually installed WaterWall and third-party tools.
- Protect existing installations, credentials, network connectivity, and user data above all other priorities.

### 4.2 Repository permission is not server permission

The owner has authorized repository changes and necessary Pull Request merges.

That permission is limited to repository work. It does **not** authorize:

- Installing or upgrading software on a real server.
- Starting, stopping, restarting, or activating a live Core service.
- Deploying or changing a live tunnel.
- Changing firewall rules, cloud security groups, routes, NAT, sysctl values, interfaces, or forwarding.
- Changing production configurations or credentials.
- Running destructive actions on production hosts.
- Performing production acceptance tests.

Every live-host or production operation requires separate, explicit authorization for the exact operation, host, scope, and intended effect. Permission to edit or merge code is never deployment approval.

### 4.3 No production operations without explicit authorization

- Never use production hosts as test environments.
- Never deploy merely because code has merged or CI passes.
- Never start a live cutover or alter real traffic without separate explicit authorization.
- A staging plan is not permission to execute it.
- Never claim production deployment, successful traffic, failover, recovery, or performance without actual evidence.

### 4.4 Runtime Sandbox prohibition

The historical isolated runtime validation / Runtime Sandbox direction is frozen for this project.

Do not introduce, restore, enable, require, or invoke:

- Bubblewrap-based Core execution.
- Linux namespaces or isolated network namespaces for Core validation.
- A separate disposable Core process for validation.
- `/dev/net/tun` sandbox arrangements.
- Equivalent disposable or isolated Core-startup validation workflows.

Historical implementation and procedures remain archived/dormant. They are not active product features, test prerequisites, or release gates.

For separately authorized non-production operational staging, use the actual **Manager-owned Core service instances** on the two designated test Managers. Do not create a second disposable Core process to imitate the service.

### 4.5 Secrets and sensitive information

- Never commit, print, expose, echo, log, or include secrets in screenshots, comments, CI artifacts, diagnostics, or ordinary reports.
- This includes passwords, tokens, private keys, WireGuard private keys and PSKs, Agent credentials, pairing invitations, session secrets, secret panel URL paths, and real tunnel configuration values.
- Keep private keys on their owning hosts or in the explicitly intended browser-only flow.
- Never transmit a Server private key to the Client Manager.
- Never expose sensitive configuration contents through monitoring, diagnostics, API responses, logs, or configuration diffs.
- Sanitization must be deliberate and tested.

### 4.6 No arbitrary remote administration interface

Never introduce a generic remote root shell, arbitrary command execution, arbitrary filesystem-path access, unrestricted systemd access, unrestricted process termination, or a generic remote privileged administration API.

Remote Agent operations must remain:

- Typed and allowlisted.
- Bound to a known Agent identity.
- Role-scoped.
- Authenticated and encrypted.
- Protected against replay.
- Bounded in size and execution scope.
- Explicitly authorized for sensitive operations.
- Fail-closed when identity, ownership, approval, or expected state is uncertain.

Do not let browser input select arbitrary root paths, PIDs, commands, systemd properties, or host operations.

### 4.7 HTTP-only panel contract

The panel is intentionally HTTP-only under the established product requirements.

- Do not silently change the panel to HTTPS-only.
- Do not add a mandatory HTTPS redirect or replace the specified HTTP access model.
- Preserve the configurable panel port and default port `18765`.
- Preserve the cryptographically random secret URL path of at least 256 bits.
- Preserve authentication, CSRF protection, Host/Origin validation, rate limiting, and audit controls.
- Keep the HTTP security warning explicit: HTTP does not encrypt credentials, cookies, configurations, or API responses in transit.
- Recommend private VPN access and appropriate source-address restrictions.
- Do not take over ports 80 or 443.
- Do not change unrelated reverse proxies, Hiddify, HAProxy, GOST, WaterWall listeners, or other network services.

A random URL path is not encryption and is not a replacement for authentication.

### 4.8 Administrator and account model

Each Manager installation has exactly one administrator.

Do not add public registration, multiple administrators per installation, reseller accounts, multi-tenant roles, an implicit second operator account, or a mandatory TOTP step that conflicts with the product contract.

Do not impose a required independent Pull Request approval that makes the single-admin repository workflow impossible. PR-based merging and required automated checks are appropriate; a non-zero human approval requirement is not currently part of the agreed operating model.

### 4.9 Agent listener and pairing

- The optional Agent listener remains inactive/disabled by default.
- Never enable it automatically during installation, upgrade, pairing, or unrelated operations.
- Never open firewall ports automatically for the Agent.
- Enabling the listener or granting a deployment role requires an explicit operator action.
- Pairing uses the established one-time invitation and identity model.
- Normal Agent operations use the established authenticated TLS 1.3 mutual-authentication model, exact identity binding, role authorization, expiry, and durable replay protection.
- The one-time bootstrap flow is a narrowly scoped exception, not a general unauthenticated remote operation path.
- Keep Manager private identity keys on their respective hosts.

### 4.10 Preserve old formats and existing semantics

New functionality must be additive and must not silently break established data formats or user workflows.

Preserve, as applicable:

- `WWM1`
- `WWM-ADVANCED1`
- `WWM-TEMPLATE1`
- `WWM-WGCLIENT1`
- Advanced Graph Editor
- Existing wizard semantics
- Existing saved-design and transfer behavior
- Existing configuration import/export compatibility

Do not collapse different formats into one generic format or change their security/data-transfer semantics without explicit design review and compatibility tests.

### 4.11 Accurate networking and protocol claims

Never make these inaccurate claims:

- Mux is encryption or authentication. It is not.
- Plain TCP provides encryption. It does not.
- TLS with a verified Server certificate is automatically mutual TLS. It is not.
- A reverse-tunnel shared secret is equivalent to cryptographic peer authentication. It is not.
- WaterWall Reality V2 is the same as Xray Reality. It is not.
- ConnectionStripe is OS-level MPTCP or a generic failover mechanism. It is not.
- A successful TCP listener check proves application health. It does not.
- A successful TCP connection proves UDP or application-level health. It does not.
- Schema, graph, pair, or JSON validation proves the installed Core accepts the configuration. It does not.
- A successful Core service start proves a protocol handshake or application traffic works. It does not.
- CI proves real-world throughput, reliability, failover, recovery, or production readiness. It does not.

Use precise, evidence-backed wording for every networking feature and result.

### 4.12 Safe operations and rollback

- Never perform destructive or live lifecycle actions without explicit scope and authorization.
- Verify ownership and exact target identity before every Manager-owned operation.
- Use backups, integrity checks, atomic writes, and exact-generation rollback where specified.
- Do not delete, overwrite, or restore unowned data.
- Do not claim rollback succeeded when a peer response is missing, a network partition exists, or the exact generation cannot be verified.
- Keep uncertain distributed outcomes visible as uncertain / rollback-required.
- Do not silently change firewall, routing, NAT, sysctl, or interface configuration to make a test pass.

### 4.13 Beginner usability and warnings

- Beginner usability must not hide operational danger.
- Do not remove or weaken a correct warning merely to reduce clicks or improve a timed result.
- Explain when a feature only generates or downloads JSON and does not activate Core.
- Clearly separate static validation from installed-build support and real traffic.
- Do not claim the three-minute target until qualifying first-time user testing demonstrates it for the supported templates.
- Do not force beginners into the Advanced Graph Editor to compensate for a broken beginner flow.

### 4.14 Production readiness claims

The Manager is still under active development. Never claim that it is production-ready, that a tunnel works end-to-end, or that performance/failover/recovery has been proven unless the relevant tests were actually completed and documented with appropriate evidence.

## 5. Important technical and product decisions

- Official WaterWall source and documentation govern all node/protocol semantics.
- The node catalog contains 96 documented public node types. Schemas are source/documentation-derived; runtime support is a separate exact-build gate.
- The current exact-build audit covers WaterWall Core v1.6.3 and the five Linux assets selectable by the Manager. A future release, different asset, digest, architecture, or build recipe requires its own separate audit. Never inherit a capability profile automatically.
- Unknown or unsupported installed-build capability blocks activation.
- Manager-owned Core remains stopped until a valid configuration created by that Manager is registered and explicitly deployed.
- Existing WaterWall resources are never automatically adopted or managed.
- The two-host deployment path is explicit: Prepare → Commit → Verify → Server-first Activate → Client Activate → Health → exact Rollback when required.
- The two-host staging plan uses actual Manager-owned Core services, not disposable Core processes.
- The panel remains single-admin and HTTP-only.
- The optional Agent listener remains inactive until explicitly enabled.
- Keep local structural validation, exact installed-build capability, service startup, protocol handshake, application traffic, health, rollback, and performance evidence as separate levels.

## 6. Implementation status

The following broad areas are implemented in the repository and have associated code, tests, and/or documentation:

### Foundation and repository automation
- Backend and frontend application scaffolding.
- CI for backend, frontend, shell, and uninstall integration.
- CodeQL analysis for Python, JavaScript/TypeScript, and GitHub Actions.
- Weekly Dependabot version-update configuration.
- Dependency Review workflow configuration; it completed successfully for PR #224 (run `49175258211`) on 14 December 2026. It is not yet a required status check.

### Catalog, schemas, and validation
- Pinned public WaterWall node inventory and extracted schemas.
- Global `core.json` settings reference.
- Node Catalog API and UI.
- Schema workbench.
- Core Settings editor and validation.
- Full graph validation and protocol-pair validation.
- Stream/datagram/packet compatibility diagnostics.
- Source-pinned exact-build capability profiles for currently audited v1.6.3 Linux assets.
- Lossless JSON import/export.

### Tunnel design and user experience
- Beginner-first guided Tunnel Builder.
- Advanced Graph Editor with full node palette and structured settings support.
- Dedicated guided templates across supported TCP, UDP, proxy, reverse, WireGuard, half-duplex, multi-path, and packet-gateway families.
- Client-only transfer workflows for supported paired templates.
- Browser-only static-peer WireGuard Client handoff.
- Saved designs and multi-tunnel design workflows.

### Host and Core lifecycle
- Ubuntu installer.
- Single-admin HTTP panel setup.
- Manager-owned Core installation and ownership record.
- Restricted local privileged helper.
- Manager-owned Core start/stop/restart boundaries.
- Configuration generation, validation, staging, backup, rollback, and upgrade/uninstall paths.
- Strict refusal to manage unrelated WaterWall resources.

### Agent and multi-host operations
- Agent identity, pairing, and approval foundations.
- TLS 1.3 mTLS for normal Agent operations.
- Role-scoped deployment protocol.
- Fixed outbound peer profiles.
- Explicit multi-host Prepare/Commit/Verify/Activate/Health/Rollback coordination.
- No automatic firewall changes or automatic listener activation.

### Monitoring and operations
- Bounded host and Manager/Core metrics.
- TCP connection counts with explicit attribution limitations.
- Network-interface byte-counter history.
- Manager-owned Core operational samples and read-only alerts.
- Operation history.
- Sanitized configuration-generation metadata and tunnel-level diffs.
- Sanitized diagnostic bundles.

These are implementation categories, not a blanket claim that every end-to-end operational behavior has been accepted on real hosts.

## 7. Repository status as of 14 December 2026

Repository: `hatinati2/WaterWall-Manager`

- PR #224 (master handoff/security status) and PR #225 (deferral of branch-policy hardening) were merged successfully into `main`.
- Live `main` tip: resolve from the [main branch page](https://github.com/hatinati2/WaterWall-Manager/tree/main). The product-test matrix records the exact pre-PR baseline SHA used for its evidence so that a later documentation merge does not make this handoff's live-tip claim stale.
- Post-merge CI run [49177226840](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49177226840) completed successfully for `backend`, `frontend`, `shell`, and `uninstall-integration`.
- Post-merge CodeQL run [49177226798](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49177226798) completed successfully for `Analyze (python)`, `Analyze (javascript-typescript)`, and `Analyze (actions)`.
- Dependency Review also completed successfully on PR #225 (run [49176828497](https://github.com/hatinati2/WaterWall-Manager/actions/runs/49176828497)).
- These are automated repository checks. They do not prove live tunnel traffic, deployment acceptance, or production readiness.

### Current main Ruleset

The repository Ruleset named `main` was verified through GitHub's Rulesets API:

- Ruleset ID: `29435449`.
- Enforcement: `active`.
- Target: exactly `refs/heads/main`.
- Bypass list: empty.
- Pull Request required: enabled.
- Required human approval count: zero.
- Branch deletion blocked.
- Force pushes / non-fast-forward updates blocked.
- Merge commit, squash, and rebase methods allowed.
- Required status-check rule exists, but its list is empty.
- Strict up-to-date enforcement is off.

Thus, basic branch lifecycle protection and PR-based change control are active. Passing CI and CodeQL are **not yet mandatory merge conditions**. The Ruleset is not fully configured until its actual required-check list is populated and verified.

Seven job names were present and successful in the last inspected main CI/CodeQL runs:

- CI: `backend`, `frontend`, `shell`, `uninstall-integration`.
- CodeQL: `Analyze (actions)`, `Analyze (javascript-typescript)`, `Analyze (python)`.

Configuring required checks and strict up-to-date enforcement is intentionally deferred to the **final project close-out**. Do not treat this repository-hardening task as a prerequisite for the current product-testing phase. When resumed, use exact names from GitHub's status-check picker; consider Dependency Review only after its prerequisite and a fresh successful run are verified.

### Dependency Graph and Dependabot settings

Dependency Review completed successfully on PR #224 (run `49175258211`) on 14 December 2026, providing functional evidence that the workflow could access dependency data for that PR. The owner reported that two related security checkboxes were already selected and manually enabled the remaining one, but the exact mapping to individual settings was not recorded. Do not infer the live states of Dependabot alerts or Dependabot security updates; verify those controls by their exact GitHub UI labels.

## 8. Remaining roadmap and release gates

### Immediate repository maintenance
1. Keep roadmap and security setup documentation synchronized with the active `main` Ruleset.
2. Verify Dependency Graph, Dependabot alerts, and Dependabot security updates individually.
3. Keep the current empty required-check list and disabled strict up-to-date policy accurately documented; do not change them during the product-testing phase.
4. Preserve the successful Dependency Review evidence and obtain a fresh successful run before considering it as a required check at project close-out.

### Temporary product testing
The first-pass feature-to-test inventory and prioritized evidence gaps are maintained in [Structured product test matrix](PRODUCT-TEST-MATRIX.md). The repository currently has 100 backend test modules, 9 script-test modules, and one Playwright spec; the configured CI jobs pass on the current main baseline. This is an inventory, not a measured coverage percentage or proof that every feature path is covered.

Next, review the actual test functions for high-risk positive/negative paths, then run and extend focused offline/CI tests for templates, ownership boundaries, transfer compatibility, failure handling, redaction, and rollback. Keep real Core configuration acceptance, service startup, tunnel traffic, and two-host rollback separate: the operational acceptance plan is designed but not executed.

Do not use production hosts. Tests that start or alter a live Manager-owned Core require separate written authorization for the exact non-production hosts and operations.

### Permanent/stability and regression testing
- Identify regressions across the previously merged PR chain.
- Verify backward compatibility and all established transfer/config formats.
- Verify safe failure modes, ownership boundaries, idempotency, exact-target behavior, and rollback.
- Report errors and partial reads as unavailable/partial instead of guessing.
- Keep CI and CodeQL green.

### Two-host non-production operational acceptance

A detailed plan is documented but has **not been executed**.

The first candidate is the guided Half-Duplex TCP over TLS template. Before execution, separate written project-owner authorization must identify both disposable non-production hosts, Client/Server roles, test window, permitted Manager-owned operations, already-approved network path, test service, exact Core build identities, recovery baseline, and rollback authority.

Acceptance must separately prove exact installed-Core configuration acceptance, Manager-owned Core service startup, protocol handshake, controlled application-payload traversal and response, endpoint health, exact-generation rollback/failure recovery, and performance/resource observations.

No production deployment is part of this test.

### Beginner usability study

The timed protocol is prepared, but human first-time-operator testing has not been performed. The three-minute target remains unverified until supported templates are tested separately with qualifying users and results are recorded.

### Future Core releases

Every new WaterWall release or selected binary asset requires a separate source/build audit and exact artifact-bound capability profile. Never infer support from a version number alone.

### Final project close-out — repository branch-policy hardening (deferred)

Perform these repository-administration tasks only after the product-testing, regression/stability, authorized non-production acceptance, and beginner-usability work has been reviewed. They are deliberately postponed and are **not blockers** for the current testing phase.

- [ ] Add and verify the exact CI required checks on the `main` Ruleset: `backend`, `frontend`, `shell`, and `uninstall-integration`.
- [ ] Add and verify the exact CodeQL required checks: `Analyze (actions)`, `Analyze (javascript-typescript)`, and `Analyze (python)`.
- [ ] Consider `Dependency Review` only after its prerequisite and a fresh successful run are verified.
- [ ] Enable strict up-to-date enforcement for `main` and verify the persisted Ruleset.


## 9. Repository collaboration and change-management rules

1. Inspect the current repository state and relevant source/docs before planning a change.
2. Preserve this master brief and every red line above.
3. Prefer small, reviewable feature branches and focused Pull Requests.
4. Run relevant backend, frontend, shell, uninstall-integration, CodeQL, and other applicable checks.
5. Investigate failures rather than hiding or bypassing them.
6. Do not mark a Draft PR ready or merge without verifying its scope and checks.
7. The owner has authorized necessary repository PR merges. This is not production authorization.
8. Update documentation when implementation or repository policy changes.
9. Never claim success beyond the evidence available.
10. If an administration endpoint is unavailable to the integration, explain that limitation honestly and guide the owner through the GitHub UI. Do not infer the repository's settings from an integration permission error.

## 10. Instructions for future conversations

When this brief is provided in a new conversation:

- Treat it as established project context.
- Do not ask the owner to explain the project again or repeat information already contained here.
- Check the current repository and branch state before making claims about current status.
- Compare code and docs against this brief.
- Identify the next safe, high-value task.
- Explain what is implemented, what remains incomplete, and what evidence exists.
- Perform repository work within the granted repository scope when appropriate.
- Obtain separate explicit authorization before any live-host or production operation.

**Guiding principle: Build a capable product, but never confuse implementation with proof, repository permission with deployment permission, or technical possibility with authorization.**
