# Beginner Tunnel Builder — timed usability test protocol

## Purpose and status

This protocol defines how to verify the product's three-minute beginner target with real first-time operators. It is a test procedure, not evidence that the target has already been met.

The product target remains: a person with no networking or WaterWall experience can complete a supported beginner tunnel-design workflow in three minutes or less, using the panel only, without help or terminal access.

**Current status: protocol prepared; human usability testing not performed.** Do not mark the three-minute target complete, advertise it as achieved, or infer it from CI, developer walkthroughs, screenshots, scripted browser tests, or an operator who already knows WaterWall.

This protocol measures the beginner design-and-handoff journey. It does not activate a live tunnel and does not replace exact-build acceptance, disposable staging, end-to-end traffic tests or production approval.

## What counts as a successful task

The participant must independently reach the correct, visibly validated output for the assigned template:

- For a paired Client/Server template: generate the intended paired design, pass the template's visible schema/graph/pair checks, issue the Client-only transfer code, import it on the second test Manager, and download the receiving Client JSON.
- For a single-host/local-only template: generate the intended graph, pass visible schema/graph checks, and download the generated JSON.
- For a packet/gateway recipe that is explicitly download-only: complete the guided recipe, acknowledge the documented host-impact warning when required, pass its static checks, and download the generated JSON. The participant must not apply routes, firewall rules, sysctl values or interfaces.

A successful task does **not** mean that the exact installed Core accepts the file, the service starts, a peer connects, application traffic works, or the tunnel is production-ready.

## Test environment and safety prerequisites

The facilitator prepares the environment before a participant arrives.

1. Use a disposable, non-production Manager test environment with synthetic test identities and configurations. For paired flows, provide two test Manager panels or two isolated test browser profiles backed by non-production test instances.
2. Keep the environment private or local. The panel remains HTTP-only; do not place real credentials or real tunnel configurations on an untrusted network.
3. Use synthetic hostnames, documentation-only IP ranges, fake credentials, and test certificate paths. Never use production passwords, private keys, WireGuard keys/PSKs, Agent identities, invitation tokens, panel secret paths, user databases or real backups.
4. Do not connect this exercise to a production Core, production tunnel, real application service or customer traffic.
5. The task is design/build/import/download only. Do not register live Core configuration, commit a deployment, start/stop/restart a service, enable the Agent listener, alter a firewall, open a port, change a route/NAT/sysctl/interface, or run a Core process for the purpose of timing.
6. Keep the Advanced Graph Editor available. It is not a substitute for a broken beginner path, and the participant must not be forced into it to finish a beginner-template task.
7. Reset browser state and test drafts between participants. Confirm that the initial screen is the same for each trial and that no participant can see another participant's data.

If the test environment cannot be prepared without touching a live or unmanaged installation, do not run the test.

## Participant profile

A first-time operator for this test:

- Has not used WaterWall Manager before.
- Has no professional networking or WaterWall configuration experience.
- Has not been coached on the tested screen or template.
- Can use an ordinary browser and understand the task's plain-language goal.
- Receives the same short task card as every other participant, but no step-by-step instructions.

Record only a non-identifying participant code and the relevant experience category. Do not collect unnecessary personal information.

A developer, project maintainer, network engineer, or person who has previously completed the same Manager task is not a first-time participant for the relevant task. Their feedback can be useful, but it cannot count as first-time usability evidence.

## Roles and observer rules

**Facilitator:** explains consent and safety boundaries, reads the task card verbatim, starts/stops the timer, and resets the test environment.

**Observer:** records actions, elapsed time, misinterpretations, errors, backtracking and any help requested. The observer must not coach, suggest a control, interpret a warning, or point to the next step.

Safety intervention is always allowed. If the facilitator intervenes to prevent an unsafe action, record the task as not completed independently; never hide the intervention to preserve a pass result.

## Timing rules

For each task:

- **Start:** when the participant has read the task card and the ready-to-use Manager home screen is visible.
- **Stop:** when the correct final output described in “What counts as a successful task” is visibly available and downloaded where applicable.
- Record seconds, not rounded minutes.
- Pause only for a documented environment failure unrelated to the product. Record the pause and reason; do not silently subtract ordinary user confusion, reading time, validation errors or navigation.
- Record both first-attempt time and final completion time after any retry.
- A task completed with facilitator help is an assisted completion, not a three-minute pass.
- A task abandoned, completed with the wrong protocol/topology, or completed only after bypassing a warning is a failure.

For paired templates, the timer includes the Client transfer/import on the second test Manager. For single-host templates, it ends at the validated JSON download.

Do not average a slow template together with a fast template and call the combined average a pass. Report results per template. Also report the range and median; never suppress failed or over-180-second trials.

## Task matrix

The live task list must be generated from the current BEGINNER-TUNNEL-WIZARD.md implementation boundary immediately before each study. Only templates currently implemented and advertised as beginner-supported are in scope. A planned, catalog-only or Advanced Graph-only design must not be counted as a supported beginner template.

At minimum, test the implemented families separately:

| Family | Current guided task groups |
|---|---|
| TCP stream | Generic TCP forwarding / encrypted TCP preset; RTMP and RTMPS |
| Local application proxy | Local SOCKS5; local HTTP proxy |
| Remote-exit proxy | VLESS/TLS; VMess/TLS; Trojan/TLS; VMess/WebSocket/TLS |
| UDP/datagram | QUIC; KCP; UDP-over-TCP; ENet; GNS |
| Reverse and multi-path | TCP Reverse; Half-Duplex TCP; ConnectionStripe multi-path |
| WireGuard | Static-peer packet mode; account-backed connection mode |
| Packet gateway | TUN/RawSocket to PacketsToConnection with optional Router, as its explicitly download-only guided recipe |

Use one distinct, plain-language task card per advertised template. Do not merge protocol variants into one score. For example, RTMP and RTMPS are separate tasks; VMess/TLS and VMess/WebSocket/TLS are separate tasks; the two WireGuard modes are separate tasks.

The legacy WWM1, WWM-ADVANCED1, WWM-TEMPLATE1 and browser-only WWM-WGCLIENT1 flows must retain their documented distinct behavior. When a task exercises a transfer format, verify only the behavior expected for that format; do not ask the participant to expose a private key or transfer the Server graph.

ConnectionFisher remains planned in the protocol-coverage document and must not be included as an implemented beginner task unless the current product guide is updated and the feature is actually delivered.

## Standard task-card format

Use one task card for each supported template. Keep the language goal-oriented and avoid naming WaterWall nodes or giving the participant implementation instructions.

Example task card:

> You need to make [plain-language use case] work between the two test panels. Choose the appropriate tunnel type, enter the information shown on this card, complete the guided setup, and download the Client configuration on the receiving panel. Do not use the terminal. Stop when the panel shows the validated result and the file is downloaded.

Each task card must provide the same synthetic inputs to every participant, including the intended protocol, test endpoint labels, synthetic address/port values, local destination, and any fake credential value required. The card must not reveal which menu or button to choose.

## What to record

Use one record per participant and template:

| Field | Record |
|---|---|
| Participant code | Non-identifying code only |
| Template ID/version | Exact visible template and tested Manager build |
| Task order | Position in that participant's task sequence |
| Start/end | Timestamp or stopwatch values |
| Elapsed seconds | Exact measured time |
| Independent completion | Yes / no |
| Correct output | Yes / no |
| Schema/graph/pair errors | Count and safe error code/text; no secret values |
| Backtracking | Count and point where it occurred |
| Help/intervention | None / requested / safety intervention |
| Misunderstood wording | Exact label or warning, without personal data |
| Security warning understood | Yes / no / unclear, with participant's explanation |
| Secret handling | Any attempt to paste, expose, screenshot or share a secret |
| Participant confidence | Their own rating and short explanation |
| Observer notes | Factual actions, not inferred motives |

Do not place real credentials, private configurations, secret URLs, session data, Agent tokens or private-key material in recordings, screenshots, notes or test reports. Redact test secrets too unless a synthetic fixture is deliberately retained in a protected test asset.

## Success and failure criteria

A task is a **three-minute independent pass** only when all of the following are true:

1. The participant is a qualifying first-time operator.
2. The correct supported template/protocol and topology are selected.
3. All visible required schema, graph and pair checks pass.
4. The correct validated output is downloaded or imported as specified.
5. No coaching, terminal, JSON editing, SSH, unsafe bypass or unrequested host/network mutation was used.
6. Elapsed time is at most 180 seconds.

Any task taking more than 180 seconds, requiring help, producing the wrong topology, hiding a validation failure, or requiring an unsafe action is not a pass.

Report each template independently with participant count, number of independent passes, number of failures/assisted completions, median, range, and the observed failure points. The project-wide three-minute claim remains unverified until every currently supported beginner template has adequate first-time-operator evidence. A successful result for one template does not generalize to another.

## Required safety comprehension checks

After a task, ask the participant to explain in their own words:

- Whether downloading or importing a config starts WaterWall Core.
- Whether the panel automatically opens firewall ports.
- Whether a green schema/graph/pair result proves that the installed Core accepts the config or that application traffic works.
- What the panel's HTTP-only warning means for credentials and tunnel configurations.
- Whether the Client-only transfer code is encrypted, signed or safe to post publicly.
- Whether TCP reachability proves UDP or application-level health.

Do not teach the answer before the participant responds. Record misunderstandings and revise the UI wording where necessary. Never weaken or remove a correct safety warning to improve the time score.

## Study sequence and reporting

1. Freeze the tested Manager commit, frontend build, browser version and template list. Record them in the report.
2. Confirm the disposable test environment contains only synthetic data and no production connection.
3. Reset the participant's browser/test state and show the task card.
4. Run each task without coaching. Randomize or rotate task order between participants and record order effects; do not treat later, warmed-up tasks as equivalent to a first exposure.
5. Capture errors, time, backtracking, help requests, warning comprehension and output correctness.
6. Reset test state before the next participant.
7. Summarize results per template. List every failure and over-180-second result.
8. Convert recurring confusion into specific product fixes and regression tests. Re-run affected tasks after the fix with new first-time participants where possible.
9. Keep this study separate from staging acceptance and production approval.

The report must state: **“Timed usability testing performed”** only when real qualifying participants actually completed the sessions. Until then, report: **“Protocol prepared; timed first-time-operator testing not performed.”**

## Separate release gates — never combine the evidence

This study establishes beginner usability only. It does not establish:

- exact installed-Core configuration acceptance;
- successful Manager-owned service startup;
- protocol handshake or application payload;
- end-to-end TCP/UDP/application health;
- failure recovery or rollback;
- throughput, resource use or failover;
- safe production deployment.

Those remain separate evidence gates. Operational acceptance requires two disposable non-production hosts and separate, explicit project-owner authorization. The runtime Sandbox remains frozen and must not be used as a substitute.
