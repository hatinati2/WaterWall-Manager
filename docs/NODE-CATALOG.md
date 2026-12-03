# WaterWall node catalog

## Source of truth

The catalog is synchronized from the current source documentation repository, not only from the published documentation website:

- Repository: https://github.com/radkesvat/WaterWall-Docs
- Inventory file: docs/02-noderefs/all-nodes.mdx
- Inventory documentation version: 157
- WaterWall-Docs source commit: `1ce8d08171ffc73bb22db2988fb151a757b80e53`
- WaterWall core source commit: `560377f5f07d4617e86f84649c04755edcd9f031` (core version 1.6.1)
- Machine-readable snapshot: catalog/waterwall-nodes.json
- Core source: https://github.com/radkesvat/WaterWall

The pinned source inventory contains **96 public configurable nodes**, including the explicitly deprecated `UdpStatelessSocket`. Deprecated entries are retained for existing-config compatibility and are not recommended for new configurations. Each individual node reference has its own documentation version; the inventory version must not be used as a substitute for the setting-page version.

## Coverage families

| Family | Coverage |
|---|---|
| Control/authentication | APIServer, AuthenticationClient/Server, UserController |
| Stream I/O | TCP, TCP+UDP and UDP listeners/connectors |
| Proxy protocols | SOCKS5, HTTP Proxy, VLESS, VMess, Trojan, BGP4 |
| Transports/framing | TLS, Reality, HTTP/HTTP2/h2c, WebSocket, QUIC, KCP, UDP-over-TCP, ENet, GNS, RTMP |
| Encryption/obfuscation | AEAD Encryption, Obfuscator, FakeTcpHeader |
| Multiplexing/resilience | Mux, ConnectionStripe, KeepAlive, Reverse, HalfDuplex, ConnectionFisher |
| Routing/policy | Router, SniffRouter, Bridge, SoftIpLimiter, SpeedLimit, SynReply |
| Packet/L3 | TUN, WireGuard client/server, raw IP, packet/connection/stream bridges, IP manipulation, Ping/Ping6 and input hints |
| Diagnostics | Logger, Tester, SpeedTest, PacketCounter/Generator, Disturber |
| Utilities | BlackHole, DomainResolver, StreamFragmenter, JunkDatagramSender |

## Legacy or unlisted references

`UdpStatelessSocket` appears in the current source All Nodes inventory but is explicitly deprecated. It remains in the current catalog with a deprecated lifecycle marker for compatibility and must not be recommended for new configs; consult its official migration note before replacing existing use. `WireGuardDevice` is not in the current public inventory and remains a legacy/unlisted reference; current documented WireGuard nodes are `WireGuardClient` and `WireGuardServer`. The product must not automatically insert legacy/unlisted types into new graphs, and imported JSON must be preserved losslessly and validated against the target runtime.

Template is a developer scaffold, not an ordinary end-user node.

## Schema completeness policy

The 96-node inventory includes each node's official purpose, common placement, source URL and paired node where the documentation identifies one. Per-node settings schemas are being extracted separately. The 96 extracted schemas (out of 96 catalog entries at this snapshot) are under `catalog/schemas/nodes/` and are served through `/api/catalog/schemas`. Their status is `reference-extracted`, not runtime-verified. The frontend Node Catalog exposes these schemas through a read-only workbench with field metadata, example JSON and a validation report; it does not save or deploy.

For every node, extract and test exact setting keys, JSON types, defaults, required/conditional fields, numeric bounds, accepted input/output models, pair constraints and placement rules from its own official reference.

Until a node's schema is extracted and tested:
- show it as catalogued but not visually configurable;
- permit it only in Expert JSON mode;
- preserve original JSON without lossy rewriting;
- validate against the installed core when that build provides a documented validation mode;
- do not claim it is deployable until the target host capability probe passes.

The graph model must distinguish stream, datagram, packet and control paths. Packet nodes cannot be inserted into a normal TCP chain solely because the UI can display them.


## First extracted schema batch

| Node | Source documentation version |
|---|---:|
| TcpListener | 154 |
| TcpConnector | 156 |
| UdpListener | 158 |
| UdpConnector | 164 |
| EncryptionClient / EncryptionServer | 154 |
| MuxClient / MuxServer | 163 |
| HeaderClient | 155 |
| HeaderServer | 154 |

These are separate per-node documentation versions. The schema files preserve unknown JSON keys for Expert mode and include conditional/semantic validation notes where JSON Schema alone cannot express the WaterWall parser rule. Passing local schema validation does not establish support in a custom or installed binary.


## Second extracted schema batch

| Node | Source documentation version |
|---|---:|
| Socks5Client | 159 |
| Socks5Server | 162 |
| VlessClient | 165 |
| VlessServer | 159 |
| TrojanClient | 163 |
| TrojanServer | 158 |

This batch adds protocol command selection, final destination aliases, proxy-side DNS policy, paired SOCKS credentials, SOCKS server no-auth or AuthenticationClient mode, UUID/password local-user modes, database authentication references, fallback controls and TCP/UDP enablement constraints. Pair references and AuthenticationClient existence still need graph-wide configuration validation; these per-node schemas cannot establish those cross-node references alone.


## Third extracted schema batch

| Node | Source documentation version |
|---|---:|
| HttpClient | 155 |
| HttpServer | 155 |
| TlsClient | 161 |
| TlsServer | 157 |

This batch captures HTTP/1.1 and HTTP/2 modes, h2c upgrade, WebSocket, request metadata, split upload/download pairing, TLS certificate paths and verification, version bounds, ALPN, session cache, SNI fallback, ECH options, StreamFragmenter integration and experimental TLS 1.3 record shaping. Nested and version-dependent behavior is supplemented by semantic validation. The installed binary still must be probed before deployment.

## Fourth extracted schema batch

| Node | Source documentation version |
|---|---:|
| VmessClient | 7 |
| VmessServer | 4 |

This batch models VMess identity aliases and UUIDv5 short IDs, final destination fields, DNS resolution modes, body security/framing options, local or AuthenticationClient-backed server users, replay/authentication budgets, packetaddr settings and fallback controls. Client settings reject unknown keys because the current WaterWall Client parser does so; Server settings preserve unrecognized keys because its current parser does not expose a strict unknown-key rejection pass. The schema files still declare `must-probe-installed-build`: they do not prove that the target binary includes VMess or has the required OpenSSL cipher provider.



## Fifth extracted schema batch

| Node | Source documentation version |
|---|---:|
| RealityClient | 154 |
| RealityServer | 155 |

This batch captures Reality's required visitor SNI and shared password, algorithm
aliases, salt and KDF defaults, plus the server's visitor destination, sniffing
limits and TLS 1.2 GCM nonce policy. Pair validation compares only the four
shared settings and confirms that the server visitor destination references a
node in the server config. These schemas remain reference-extracted and do not
establish support in a particular installed WaterWall binary.


## Sixth extracted schema batch

| Node | Official reference |
|---|---|
| QuicClient | WaterWall QuicClient node reference |
| QuicServer | WaterWall QuicServer node reference |

These schemas cover each node's own settings. The pair validator compares
only the exact shared ALPN identifier (`protocol`); trust, certificates,
timeouts and resource limits remain local settings.

## Seventh extracted schema batch

| Node | Official reference |
|---|---|
| KcpClient | WaterWall KcpClient node reference |
| KcpServer | WaterWall KcpServer node reference |

These schemas cover KCP-local tuning and bounds. Pair validation compares
the FEC negotiation fields and reports the smaller negotiated close-drain
interval; MTU, KCP windows and timing/tuning settings remain local.

## Eighth extracted schema batch

| Node | Source documentation version |
|---|---:|
| UdpOverTcpClient | 153 |
| UdpOverTcpServer | 153 |

These two nodes have no tunnel-specific settings. Their fixed 2-byte
big-endian datagram-length framing is documented in the node references
and recorded by pair validation.

## Ninth extracted schema batch

| Node | Source documentation version |
|---|---:|
| KeepAliveClient | 156 |
| KeepAliveServer | 155 |

KeepAliveClient exposes its documented local ping and optional reply-watchdog
settings. KeepAliveServer has no server-specific settings or periodic timer.
Both nodes use the same fixed five-byte frame prefix and must be paired across
a path that preserves the framed byte stream. Pair validation warns that
config-only checks cannot prove intermediate-node byte preservation; target
WaterWall runtime support still requires an installed-build probe.

## Tenth extracted schema batch

| Node | Source documentation version |
|---|---:|
| ConnectionFisherClient | 153 |
| ConnectionFisherServer | 153 |

ConnectionFisherClient creates a configurable number of candidate child lines
per incoming line (`simultaneous-tries-perline`, default 2, minimum 1).
ConnectionFisherServer has no parsed settings. The peers exchange fixed public
five-byte `FISH?` / `FISH!` markers over a TCP-capable stream; these markers do
not provide authentication, encryption or integrity protection. Pair validation
checks the client-local count and warns about this security and transport
boundary, but cannot prove remote reachability or end-to-end TCP capability.

## Eleventh extracted schema batch

| Node | Source documentation version |
|---|---:|
| BlackHole | 154 |

BlackHole requires `settings.mode`, accepts the documented passive/active
aliases case-insensitively, and has no default mode. It is a chain-end adapter;
the schema rejects `next` because the current WaterWall implementation rejects
any next node. Passive mode consumes and drops upstream payload, while active
mode immediately finishes the previous side.

## Twelfth extracted schema batch

| Node | Source documentation version |
|---|---:|
| SpeedLimit | 153 |

SpeedLimit requires exactly one positive numeric rate field, a case-sensitive
`limit-mode`, and a case-sensitive `work-mode`. `token-recharge-rate` is an
optional positive millisecond interval with default 10. Pair-independent
semantic validation mirrors the source's unsigned 64-bit rate, bucket-capacity,
and refill-math overflow checks. `pause` applies stream backpressure and
queues ordered data; `drop` discards whole chunks that do not fit. Runtime
support still requires an installed-build probe.

## Thirteenth extracted schema batch

| Node | Source documentation version |
|---|---:|
| Disturber | 154 |

Disturber's settings are optional. Direction flags default to upstream enabled
and downstream disabled; all eight chance fields default to 0. Values <= 0
never trigger and values >= 100 always trigger, while values 1..99 use
non-cryptographic independent percentage gates. Delay minimum/maximum fields
default to 0; the implementation clamps a negative minimum to 0 and clamps a
maximum below the effective minimum up to that minimum. This node is intended
for testing and validation, not production traffic.

## Fourteenth extracted schema batch

| Node | Source documentation version |
|---|---:|
| PacketCounter | 154 |

PacketCounter requires one or more IPv4 CIDR source ranges and a protocol
selection. Protocol names are case-insensitive; arrays may mix names and
numbers but reject duplicates after normalization. `ALL` is standalone only
and selects protocol numbers 0 through 254. Expected packet count and report
delay default to 1 and 1000 ms respectively. The report path is passed directly
to WaterWall and opened with truncating write mode; Manager does not inspect or
touch that path. When the report timer expires, WaterWall writes the report and
requests normal program shutdown after a successful write. Runtime support
still requires an installed-build probe.

## Fifteenth extracted schema batch

| Node | Source documentation version |
|---|---:|
| PacketSplitStream | 153 |

PacketSplitStream is a special packet-line chain end with two required named
branch entries: `settings.up` and `settings.down`. Both references must exist,
be different, not point to the splitter itself, and not already have another
previous tunnel. The normal top-level `next` field is forbidden. The graph
validator treats both named branches as directed edges for reference, cycle,
and predecessor checks; it does not prove runtime layer compatibility or
resolve internal nodes inserted during WaterWall chain construction.

## Sixteenth extracted schema batch

| Node | Source documentation version |
|---|---:|
| IpOverrider | 153 |

IpOverrider supports the new multi-rule `up/down` format and the legacy
single-rule `direction/mode` format. `chance` (default 100) and `only120`
(default false) are node-level options; they are rejected inside individual
rule objects. IPv4 accepts a single address or non-empty round-robin array;
IPv6 is parsed and stored but is not rewritten by the current runtime path.
When both address keys are present in one rule, IPv4 takes precedence.










## Additional extracted schema batch

The following 13 schemas are also reference-extracted and available in the schema API. Their individual schema files carry the source documentation version; all remain subject to installed-build capability probing.

| Node | Schema |
|---|---|
| Bgp4Client | [Bgp4Client](../catalog/schemas/nodes/Bgp4Client.schema.json) |
| Bridge | [Bridge](../catalog/schemas/nodes/Bridge.schema.json) |
| ConnectionToPackets | [ConnectionToPackets](../catalog/schemas/nodes/ConnectionToPackets.schema.json) |
| HttpProxyClient | [HttpProxyClient](../catalog/schemas/nodes/HttpProxyClient.schema.json) |
| HttpProxyServer | [HttpProxyServer](../catalog/schemas/nodes/HttpProxyServer.schema.json) |
| PacketsToConnection | [PacketsToConnection](../catalog/schemas/nodes/PacketsToConnection.schema.json) |
| RawSocket | [RawSocket](../catalog/schemas/nodes/RawSocket.schema.json) |
| Router | [Router](../catalog/schemas/nodes/Router.schema.json) |
| SniffRouter | [SniffRouter](../catalog/schemas/nodes/SniffRouter.schema.json) |
| SoftIpLimiter | [SoftIpLimiter](../catalog/schemas/nodes/SoftIpLimiter.schema.json) |
| TunDevice | [TunDevice](../catalog/schemas/nodes/TunDevice.schema.json) |
| WireGuardClient | [WireGuardClient](../catalog/schemas/nodes/WireGuardClient.schema.json) |
| WireGuardServer | [WireGuardServer](../catalog/schemas/nodes/WireGuardServer.schema.json) |


## Seventeenth extracted schema batch

| Node | Source documentation version |
|---|---:|
| PingClient | 161 |
| PingServer | 161 |
| Ping6Client | 4 |
| Ping6Server | 4 |
| TesterClient | 153 |
| TesterServer | 153 |

This batch adds the ICMPv4 Ping pair, the ICMPv6 packet-transform pair, and
the synthetic Tester source/sink nodes. Ping schemas preserve the documented
ICMP type/code names, optional identifier/sequence/reply controls and strict
settings allowlist. Ping6 schemas model the direct and IPv6-in-IPv4 modes and
the required/forbidden inner IPv6 endpoint fields. Tester schemas describe
the stream and packet modes, chunk bounds, packet IPv4 envelope and mode-only
options.

These are documentation-derived schemas and Manager-side validation tests
only. No WaterWall runtime tests are added or run as part of this extraction.
The existing installed-build capability boundary remains unchanged.


## Eighteenth extracted schema batch

| Node | Source documentation version |
|---|---:|
| HalfDuplexClient | 163 |
| HalfDuplexServer | 156 |
| ReverseClient | 156 |
| ReverseServer | 158 |

This batch adds HalfDuplex's shared-next and named upload/download path modes,
the primary/secondary server relationship, and Reverse's spare-pool,
handshake-secret and variable activation-prefix settings. Conditional root
fields are encoded in JSON Schema; ReverseServer's activation minimum/maximum
ordering is handled by the Manager's semantic validator.

These are reference-derived schemas and Manager-side validation checks only.
No WaterWall runtime tests are added or run.


## Nineteenth extracted schema batch

| Node | Source documentation version |
|---|---:|
| EnetClient | Not declared in the node reference |
| EnetServer | Not declared in the node reference |
| GnsClient | Not declared in the node reference |
| GnsServer | Not declared in the node reference |
| ObfuscatorClient | 155 |
| ObfuscatorServer | 155 |

This batch adds the native ENet and GameNetworkingSockets stream-over-datagram
pairs plus the XOR Obfuscator pair. ENet's strict settings allowlist and
ping/receive-timeout ordering are represented in the Manager schema and
semantic validator. GNS records its per-endpoint send rate, MTU, queue and
buffer limits without treating them as negotiated peer settings. Obfuscator
captures the required XOR mode/key, documented skip modes and deprecated
TLS-header alias; pair validation compares the effective low-byte XOR key,
skip mode and record-header behavior.

The ENet and GNS reference pages do not declare an individual documentation
version, so their schemas intentionally omit that field rather than invent a
version. All six schemas remain reference-extracted, not runtime-verified.
This batch adds only Manager schema/pair-validator tests; no WaterWall node
runtime tests are added or run.


## Twentieth extracted schema batch

| Node | Source documentation version |
|---|---:|
| RtmpClient | Not declared in the node reference |
| RtmpServer | Not declared in the node reference |

This batch adds the RTMP full-duplex stream publisher/receiver schemas.
RtmpClient requires an RTMP or RTMPS URL with a host and non-empty application
path; RtmpServer accepts the matching application and stream names. The
Manager's semantic validator enforces the documented UTF-8 byte limits for
the application name, stream name and client URL. Pair validation compares
the effective application and stream names, while payload-block-size and
timeout values remain local peer choices.

The RTMP node reference pages do not declare an individual documentation
version, so the version field is intentionally omitted rather than inferred.
Only Manager schema and pair-validation tests are added; no WaterWall runtime
tests are added or run.


## Twenty-first extracted schema batch

| Node | Source documentation version |
|---|---:|
| SynReply | Not declared in the node reference |
| HintConnectionIN | Not declared in the node reference |
| HintPacketIN | Not declared in the node reference |
| LoggerTunnel | 153 |
| PacketGenerator | 155 |
| PacketsToStream | 153 |
| StreamToPackets | 153 |

This batch adds the internal SYN-ACK helper, two unresolved portable-profile
input hints, the transparent LoggerTunnel, the IPv4 PacketGenerator, and the
headerless PacketsToStream/StreamToPackets bridge pair. The Manager validator
checks SynReply's optional IPv4 source address, PacketGenerator's IPv4 CIDR
source ranges, and the shared sensitive-mode heartbeat setting across the
packet/stream pair.

The three node references without an individual documentation version do not
receive an invented version field. Hint nodes are portable profile markers and
must be replaced with concrete input nodes before WaterWall startup. No
WaterWall runtime tests are added or run.


## Twenty-second extracted schema batch

| Node | Source documentation version |
|---|---:|
| DomainResolver | 166 |

This batch captures standalone DomainResolver's native, direct and chain DNS
modes; address-selection strategies; optional verbose logging; numeric DNS
server endpoints; and optional DNS-only next branch. The schema models the
mode-specific requirements and disabled-resolution form. Manager semantic
validation checks the documented endpoint grammar (numeric IPv4/IPv6 only,
no interface scopes or hostnames, and valid optional ports).

Native mode remains tied to core DNS settings. Direct and chain modes require
explicit DNS servers and do not silently fall back to native resolution; the
selected chain is encrypted only when that branch provides encryption. The
Manager tests validate documented schema and request behavior only; no
WaterWall runtime tests are added or run.


## Twenty-third extracted schema batch

| Node | Source documentation version |
|---|---:|
| StreamFragmenter | Not declared in the node reference |
| JunkDatagramSender | 157 |

StreamFragmenter's schema models counter and timed eligibility, the exact
three-element cut tuple, bounded cut count and delay/chance values, and the
TLS ClientHello mode's timeout gate. Manager semantic validation enforces
strictly increasing offsets. Zero count, zero duration or an empty cut list
remain valid disable-shaping choices; wait-for-est still defaults to true.

JunkDatagramSender's schema captures its per-line trigger counts, protocol
allowlist (including documented case-insensitive aliases), optional empty
selection and delayed duplicate timing. Clamp behavior is deliberately
preserved rather than converted into stricter numeric minimums: negative
counts/timing values are accepted where the implementation clamps or disables
them, and the maximum/trigger values retain their documented clamp rules.

No WaterWall node runtime tests are added or run; the tests cover only the
Manager's JSON Schema and validation behavior.


## Twenty-fourth extracted schema batch

| Node | Source documentation version |
|---|---:|
| Bgp4Server | 154 |
| ConnectionStripeClient | Not declared in the node reference |
| ConnectionStripeServer | Not declared in the node reference |

This batch adds the Bgp4Server schema and the ConnectionStripe client/server
pair. Stripe's client connection count is bounded from 1 to 32; the server's
max-connections defaults to 32. The Manager pair validator checks only that
the client's requested member count does not exceed that server cap.
Receive-window, buffer, timeout and session settings remain endpoint-local
and are not forced to match.

The BGP4 pair validator checks the documented client/server framing pair.
The legacy password field is accepted but ignored on both peers, so even
different values do not create or imply authentication or encryption; the
Manager emits a warning when the field is present.

The two ConnectionStripe node references do not declare individual
documentation versions; those metadata fields are intentionally omitted.
No WaterWall runtime tests are added or run.


## Twenty-first extracted schema batch

| Node | Source documentation version |
|---|---:|
| TesterClient | 153 |
| TesterServer | 153 |
| SpeedTestClient | 153 |
| SpeedTestServer | 153 |
| Disturber | 154 |
| LoggerTunnel | 153 |
| PingClient | 161 |
| PingServer | 161 |
| KeepAliveClient | 156 |
| KeepAliveServer | 155 |

This batch was source-audited against WaterWall main commit
`9ed31cd11554fdef73b4198413da3baebc951a83` and cross-checked against the
matching official WaterWall-Docs node references. Source file links and the
inspected commit are recorded in each schema's `x-waterwall` provenance.

The existing Tester schemas were corrected to match the actual C startup
guards: explicit false/zero values are not rejected merely because the key is
present; protocol numbers for synthetic IPv4 TCP/UDP/ICMP headers are derived
when omitted and checked when explicit; packet-stateless permits
max-payload-size=0 but rejects positive caps; and TesterServer's optional
`next` is allowed only with packet-mode=true. Manager semantic validation
also checks the packet-header minimum sizes and TesterClient destination
domain byte limit.

SpeedTestClient and SpeedTestServer schemas are newly extracted from their
`instance/create.c`, node metadata and structure headers. The client schema
covers mode/direction aliases, dynamic defaults, payload ceilings, exclusive
bandwidth choices and the computed timeout requirement. The server schema
contains only its local reporting/quiet settings and rejects `next`, matching
its chain-end node metadata.

Ping code-name/type compatibility is checked by the Manager semantic
validator using the same ICMPv4 type/code name table as PingCommon.
LoggerTunnel's `level` and `output-mode` constraints now apply only in the
modes where the C parser actually reads them. Disturber and KeepAlive metadata
also include pinned C source provenance.

Validation in this batch is limited to JSON Schema and Manager-side tests.
No WaterWall node runtime tests or binary startup tests are added or run.
The catalog now has 86 reference-extracted schemas out of 96 nodes.


The 88 reference-extracted schemas also include `TcpUdpConnector` and `TcpUdpListener`. Their wrapper settings are checked against the pinned C implementations of both internal TCP and UDP child nodes; runtime capability remains unverified.


The final eight reference-extracted schemas complete the 96-node documentation catalogue: APIServer, AuthenticationClient, AuthenticationServer, FakeTcpHeaderClient, FakeTcpHeaderServer, IpManipulator, UdpStatelessSocket (deprecated compatibility node), and UserController. Their provenance is pinned to WaterWall core commit `9ed31cd11554fdef73b4198413da3baebc951a83`; official per-node documentation versions are recorded where the upstream references publish one. No WaterWall runtime or binary startup tests are implied by this extraction.
