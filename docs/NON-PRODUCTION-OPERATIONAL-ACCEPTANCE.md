# Non-production operational acceptance plan

**Status: DESIGNED, NOT EXECUTED.** This document is a preparation artifact for the separate release-acceptance stage. It is not approval to access a host, install or start Core, change network settings, deploy a tunnel, or perform rollback.

## 1. Purpose and evidence boundary

This plan defines a controlled two-Manager acceptance run for a disposable, non-production Client and Server pair. It closes the gap between static schema/graph/pair validation and real operational evidence:

1. The exact Manager-owned Core binary accepts the generated configuration.
2. The Manager-owned Core service starts on each host.
3. The selected protocol handshake succeeds.
4. A controlled application payload traverses the tunnel in both directions where the topology is full-duplex.
5. The expected endpoint health is observed.
6. Exact-generation rollback restores the pre-test Manager-owned state.
7. Throughput and resource measurements are recorded without generalizing beyond the tested hosts and build.

The first candidate is the guided **Half-Duplex TCP over TLS** template because its graph, pair mapping, IPv4 peer boundary and TLS verification path have just passed source, Backend, Frontend and CI validation. This is a staged test target, not a claim that the tunnel already works.

A successful static validator, pair validator, capability report, CI run, TCP listener probe or Core service start is not a substitute for application-payload evidence.

## 2. Current Core release and build identity

The latest stable release returned by the official WaterWall GitHub Releases API at the time this plan was prepared (2026-12-13) is **v1.6.3**, published 2026-12-11:

- Release: https://github.com/radkesvat/WaterWall/releases/tag/v1.6.3
- Release source commit: `68c1046a994925e2dd80c6b7c481aa53867e3316`
- Canonical build-recipe manifest: `docs/CORE-BUILD-PROFILE-MANIFEST-v1.6.3.json`
- Manifest SHA-256: `469379dd5f9da3222ebdcf41e3ccf6fdbe239ae3eaf7d35eedb6c0e3290ab9cf`

The project has exact artifact-bound compile-time profiles for the five Linux assets that the current Manager selector can choose:

| Architecture | Official release asset | Published archive SHA-256 |
|---|---|---|
| amd64 | `Waterwall-linux-clang-x64.zip` | `e9f4e87414934b333838e0a8890c40511f08f859ba9dfb24964f86d08ab90aa7` |
| amd64 | `Waterwall-linux-gcc-x64.zip` | `013e27df71452d04180bb6e209a63dba43cc4a9f214abea1c5baf32b1e02ff9d` |
| amd64 | `Waterwall-linux-gcc-x64-old-cpu.zip` | `62d6252a255f4431dc3dd43baa3a6b80559db44eadac94d3ad9028293933372d` |
| arm64 | `Waterwall-linux-gcc-arm64.zip` | `d8cea094b2ddf9dd1789cd2ac60fbd7b6e7033260b296f5531297fe6711894d1` |
| arm64 | `Waterwall-linux-gcc-arm64-old-cpu.zip` | `c2f713bdf08c39473a08de9faba52b528ac8b2d1497e3d59a36c8833607fdc31` |

Before each host participates, its own Manager must report the exact installed version, architecture, selected official asset, published archive digest, verified installed-binary digest and matching profile. A profile for another version, asset name, architecture, archive digest or build recipe is not transferable. Unknown or unsupported nodes remain a hard activation deny.

The profile proves compile-time inclusion for the listed inventory nodes; it does not prove that a configuration is accepted, that a certificate is valid, or that traffic works. Release asset SHA-256 values identify the downloaded archives; they are not digital signatures. The v1.6.3 release notes also describe new PreConnect nodes and a changed external-node ABI. Do not silently add those nodes to the test inventory or infer support from the release notes: they require their own official documentation/source, schema, catalog and exact-build audit first.

## 3. Mandatory authorization and host prerequisites

No staging action begins until a separate, written project-owner authorization records all of the following:

- The two disposable non-production hosts by stable host/Manager identity, with explicit Client and Server roles.
- Confirmation that neither host carries production traffic or an unrelated WaterWall installation that could be affected.
- The exact test window, permitted Manager-owned service operations, expected duration and person responsible for abort/rollback.
- The selected tunnel design/template and the approved local test service.
- The already-approved network path, peer address, ports and Client public IPv4 egress address.
- The approved TLS DNS name and confirmation that the Server certificate and private key are already provisioned on the Server host.
- The pre-test generation to restore, or explicit confirmation that the disposable Manager-owned Core starts from an empty baseline.
- The exact rollback authority and the out-of-band operator who can stop the test if Manager or peer state becomes uncertain.

The Manager does not open ports, modify provider security groups, change host firewalls, routes, NAT, sysctl, interfaces or forwarding. The operator must arrange and document the test network path separately, before the window. If that path is absent, do not compensate by changing a host from this workflow.

Each host must have its own Manager installation, its own root-owned ownership record and its own fixed `waterwall-manager-core.service`. The two Managers must be paired and approved through the existing Agent identity workflow. The remote Agent listener must remain inactive until its administrator explicitly enables it; its role-specific deployment permission must be granted separately and narrowly for the test. No generic shell, arbitrary command or arbitrary filesystem path may be used.

If ownership is missing, ambiguous or inconsistent; a reserved path is occupied by unowned data; an unrelated WaterWall service is discovered in the intended resource boundary; a build fingerprint is unknown; or a rollback baseline cannot be verified, **abort before Prepare** and leave the host untouched.

## 4. Test fixture and secret handling

Use a disposable local TCP test service on the Server host, bound only to the explicitly selected local address/port. Use a deterministic test driver on the Client host. The fixture must not be another WaterWall Core process. Its start/stop method must already be approved for the staging window and must not require a general-purpose remote-command feature in Manager.

The test driver sends a bounded, non-sensitive payload with a unique run identifier and verifies the returned bytes or application response. Record only payload length, expected/observed digest, timestamps and pass/fail status. Do not record payload contents when they could contain user data.

The Server certificate and private key remain on the Server host. Only their local file paths appear in the Server config. Never copy a private key to the Client Manager, commit a real credential, print a secret, or place credentials in CI artifacts or the acceptance report. Treat generated endpoint configs, saved designs, backups, Agent credentials and recovery tokens as sensitive. Store only sanitized receipts and hashes in the evidence bundle.

For Half-Duplex, verify that both transport lines use the same documented Server peer listener and the same primary HalfDuplexServer. Each logical application connection creates two TCP carrier connections. The 17-byte pairing intro is routing metadata, not peer authentication. TLS verifies the Server certificate from the Client; this template is server-authenticated TLS, not mutual TLS.

## 5. Execution sequence

Run one topology at a time. The first run should use the Half-Duplex TCP template and one test service. Do not combine unrelated template experiments into the same acceptance result.

### A. Preflight — read-only

1. Record each Manager ID, explicit local role, exact Core version, architecture, asset name, archive digest, installed-binary digest and capability-profile ID.
2. Confirm that every node in both generated graphs is reported supported by that exact local build. Unknown or unsupported node evidence is a hard stop.
3. Record the current Manager-owned generation UUID and verified file hashes on each host. Confirm that the documented rollback target is present and hash-valid; for a fresh disposable installation, record the empty baseline.
4. Confirm both endpoint graph validations and all explicit node-pair mappings pass. Review warnings separately; a warning about certificate-file existence/SAN or runtime support is not silently treated as success.
5. Confirm the pre-arranged network path, expected listener ports and local test-service endpoint. Do not run a port-wide inventory or modify host network settings.
6. Capture sanitized before-state receipts. Do not collect config contents, credentials, private keys, Agent tokens or unrelated service details.

### B. Prepare both endpoints

1. Resolve the same saved Client/Server design pair locally on the two Managers using the existing private design library and manifest/fingerprint contract.
2. Each Manager independently recompiles both endpoint graphs and selects only its own explicitly assigned role.
3. Prepare the local candidate on each Manager through its existing Manager-owned lifecycle boundary.
4. Verify the two sanitized prepared receipts: opposite roles, same deployment ID and canonical manifest, expected tunnel count, valid expiry, role-specific generation hashes, exact per-host Core version and exact per-host installed-binary hash.
5. Confirm Prepare has not changed either active Core generation or service state. Confirm neither Manager has opened ports, changed firewall rules or activated Core.

A lost or mismatched remote response is an unknown outcome, not proof that no remote candidate exists. Do not create a replacement candidate or guess at cleanup. Use only the exact recorded deployment/candidate identity and its supported cancellation/recovery operation.

### C. Commit and verify while stopped

1. Enter the explicitly approved cutover boundary only after both Prepare receipts have been verified and stored.
2. Commit each exact prepared candidate through its owning Manager. The service must remain stopped after Commit.
3. Verify both exact generation IDs, wrapper/config hashes, graph hashes, roles, manifest fingerprint and ownership records.
4. If either side fails Commit or Verify, do not activate either side. Use exact-generation compensating rollback for both known candidates. If a peer is unreachable or its result is unknown, stop and report `rollback_required`; do not claim recovery.

### D. Activate Server first, then Client

1. Activate only the exact Manager-owned Server Core service through the Manager lifecycle API.
2. Check the Server service state and the expected Server peer-listener TCP reachability.
3. Activate only the exact Manager-owned Client Core service through its Manager lifecycle API.
4. Confirm both Manager-owned services are active and their exact generation identities still match the approved receipts.

Do not run a second Core binary or start an unmanaged service. A successful service start is not proof of protocol or application health.

### E. Protocol and application-payload acceptance

1. Verify the Client-to-Server TLS handshake against the approved SNI and Server certificate. Check certificate chain and SAN on the exact Client binary; do not disable certificate verification to make the test pass.
2. Verify the Half-Duplex association and that the two transport lines reach the same Server peer listener and primary HalfDuplexServer.
3. Send a bounded application request through the local Client listener to the Server-side local test service.
4. Verify the response returns through the opposite direction and exactly matches the expected response/digest.
5. Repeat with a small, pre-agreed set of payload sizes and concurrent logical connections. Record failures, resets and latency; do not infer general reliability from one successful exchange.
6. Keep TCP reachability, TLS handshake, Half-Duplex association and application response as separate evidence fields.

For additional templates, repeat this acceptance sequence with their own topology-specific protocol checks. A successful Half-Duplex result does not certify TCP Reverse, ConnectionStripe, UDP, WireGuard, proxy or packet-gateway designs.

### F. Failure recovery and exact rollback

Test one pre-agreed failure case at a time on the disposable hosts. Examples include an intentionally invalid certificate on a separately prepared test-only endpoint, a refused local test-service target, or a controlled test-driver disconnect. Do not manipulate production routes, firewalls or interfaces. Any service-stop or network-fault injection on staging must be named in the separate authorization.

For each failure:

1. Record which exact phase failed and the last confirmed receipt from each Manager.
2. Invoke only the documented exact-deployment Rollback/retry operation through the initiating Manager.
3. Verify both Managers acknowledge the exact candidate/generation being rolled back.
4. Verify the immediately previous Manager-owned generation and its hashes are restored on each host.
5. Verify the Manager-owned Core service is left stopped after rollback, as specified by the lifecycle contract.
6. Verify no unrelated service, config, file, port, firewall rule or route changed.

A network partition or missing peer receipt must remain `rollback_required` until the exact peer confirms rollback. Never mark it successful because a request timed out.

### G. Performance and resource observations

Only after functional traffic and rollback tests pass, measure a pre-agreed set of throughput, latency, CPU, memory and connection-count observations. Record host architecture, exact Core asset/profile, test service, payload sizes, concurrency, measurement interval and environmental constraints. Compare only like-for-like runs. These are staging observations, not production throughput or performance guarantees.

## 6. Abort conditions

Stop the run and do not proceed to the next phase when any of the following occurs:

- Manager ownership or exact Core build identity cannot be proved.
- A required node is unknown/unsupported for either exact build.
- The generated graph, pair mapping, role or manifest fingerprint differs between Managers.
- A port check is conflicting or inconclusive.
- The peer identity, certificate, SNI or deployment permission is wrong or uncertain.
- A candidate receipt, one-time token or generation hash is missing, expired or mismatched.
- The test attempts to change an unrelated service, file, route, firewall, NAT, sysctl or interface.
- A rollback target cannot be verified.
- A Manager or peer reports an unknown/partial result that cannot be reconciled by its exact status/recovery operation.
- Any secret is exposed in logs, artifacts, output or an unintended Manager API request.

Do not bypass a guard, disable TLS verification, widen an allowlist, adopt an existing installation or retry against a different host to get a green result.

## 7. Evidence bundle and exit criteria

The sanitized evidence bundle should contain:

- Authorization reference, test window and two non-production Manager identities/roles.
- Exact per-host Core version, architecture, asset name, archive SHA-256, installed-binary SHA-256 and profile ID.
- Design/manifest fingerprints, candidate/generation IDs, sanitized receipts and timestamps.
- Graph/pair/capability validation outcomes and warning disposition.
- Service-state transitions for each exact Manager-owned Core unit.
- TLS handshake and certificate/SNI result.
- Application request/response sizes, expected/observed digest, latency and pass/fail outcomes.
- Failure-injection scenario, exact rollback receipts and post-rollback hashes/service state.
- Throughput/resource measurements and the precise tested conditions.
- Explicit list of checks not run and limitations.

Do not include endpoint config bodies, private key material, passwords, PSKs, Agent tokens, invitation codes, recovery tokens or unrelated host logs.

The operational acceptance item may be marked complete only when the authorized run has confirmed exact-build configuration acceptance, Server-first startup, the selected protocol handshake, actual application payload, endpoint health appropriate to that topology, exact rollback/failure recovery and recorded performance observations. CI and this runbook alone do not satisfy that gate.

## 8. Prohibited methods and non-goals

This plan does **not** authorize or require:

- Bubblewrap, namespaces, runtime sandboxing or isolated Core startup.
- A second/disposable WaterWall Core process.
- Production VPS testing or use of the working production tunnel.
- Adoption, discovery, modification or restart of an unrelated WaterWall installation.
- Arbitrary shell/remote command execution or arbitrary filesystem paths.
- Automatic firewall, route, NAT, sysctl, port or interface changes.
- Disabling TLS certificate verification or treating the Half-Duplex intro, IP allowlist or SHA-256 digest as authentication.
- Automatic PR merge, release, or production deployment.

The test uses only each Manager's own registered Core instance on disposable non-production hosts. Production deployment remains a later, separate owner-authorized operation.
