# Beginner-first multi-protocol tunnel setup

## Product target

A person with no networking or WaterWall experience should be able to create a supported tunnel in **three minutes or less**, using the panel only. The goal is not to force every design into one template. The user must be able to choose the tunnel family and protocol that matches the real use case.

This document is a product target and implementation plan. It does not claim that every catalogue node already has a ready-made beginner wizard.

## Intended user flow

1. **Choose what you need:** forward one TCP service, use a proxy protocol, carry UDP/datagrams, connect two networks, create a reverse path, or build a custom graph.
2. **Choose the actual protocol/model:** show the supported models for that goal with a short plain-language explanation, typical use and compatibility warnings.
3. **Enter only essential information:** the Server address, local destination, client-side local bind and any protocol-specific credentials. Generate shared random secrets automatically where appropriate. Keep expert-only fields collapsed and prefilled with validated defaults.
4. **Build both sides together:** generate the Client and Server graphs from one design, select matching protocol counterparts automatically, and run schema, graph, pair and local port checks.
5. **Transfer one setup code:** produce one short-lived, integrity-checked, private transfer code that contains exactly the data required by the receiving endpoint. It must not contain host-private service destinations, Manager private keys, or credentials unrelated to the selected tunnel.
6. **Import on the other panel:** the second operator pastes the code, confirms only the local values that cannot be known remotely, and the Manager validates and prepares its own endpoint.
7. **Finish with a clear result:** show whether the local endpoint is prepared, active and healthy. Do not equate a successful local start request with end-to-end traffic.

The normal path must not ask the beginner to edit JSON, copy shell commands, SSH between panels, create certificates manually, understand node names, or choose arbitrary graph edges.

## Protocol coverage model

The product must not be restricted to one fixed TCP+AEAD example. The wizard should organize supported designs by topology family and then present the appropriate protocol choices.

| Family | Examples to cover with guided templates |
|---|---|
| TCP stream and transport layers | TCP forwarding, RTMP / RTMPS, Encryption, Header, Mux, Obfuscator, TLS, Reality |
| Application proxy protocols | SOCKS5, HTTP proxy, VLESS, VMess, Trojan, HTTP/WebSocket |
| UDP and datagram transports | QUIC, KCP, UDP-over-TCP, ENet, GNS, UDP/TCP connector pairs |
| Reverse and multi-path designs | Reverse client/server, HalfDuplex, ConnectionFisher, ConnectionStripe |
| Packet and network interfaces | WireGuard, TUN, RawSocket, packet/stream bridges, Router and packet split layouts |
| Special service/control nodes | Authentication, KeepAlive, Ping, Tester, SpeedTest and other source-paired nodes |

The list is a coverage plan, not a claim that every example can be safely composed by the current linear builder. Some are middle-layer pairs; others are complete transports, packet carriers, interface endpoints, branches or supporting nodes. Each needs a correct topology recipe rather than a generic TCP wrapper.

## Current implementation boundary

- The first-run Tunnel Builder asks the operator to choose a family in plain language: TCP service forwarding, application proxy, UDP/datagram, network/reverse, or custom graph. TCP opens the paired stream composer, quick encrypted TCP preset and dedicated RTMP/RTMPS template. Application proxy opens the local SOCKS5/HTTP generator and the remote VLESS-over-TLS SOCKS5 exit template. UDP/datagram opens guided QUIC, KCP, UDP-over-TCP, ENet and GNS templates; other network/reverse and custom graph designs remain available in Advanced tools until their own templates are ready.
- The existing WWM1 two-panel wizard is a fast, copy/paste preset for one encrypted TCP topology within the TCP family. It is not presented as the only tunnel model.
- The local-proxy generator provides two complete single-host templates: SOCKS5 with TCP CONNECT + UDP ASSOCIATE (`TcpUdpListener -> Socks5Server -> TcpUdpConnector`) and HTTP proxy with HTTP + CONNECT (`TcpListener -> HttpProxyServer -> TcpConnector`). Both unauthenticated listeners are fixed to `127.0.0.1`; users choose only a local port. The Manager statically validates the generated graph and offers a JSON download. This does not start WaterWall, check live port availability, or validate the exact installed Core binary.
- The guided remote VLESS-over-TLS template follows the official SOCKS5 remote-exit example: Client `TcpUdpListener -> Socks5Server -> VlessClient -> TlsClient -> TcpConnector`; Server `TcpListener -> TlsServer -> VlessServer -> TcpUdpConnector`. The client SOCKS5 endpoint is fixed to `127.0.0.1`, uses no-auth only on loopback, and supports TCP CONNECT plus UDP ASSOCIATE. One generated UUID is shared by the client and the server's local UUID allowlist. VLESS command selection follows the SOCKS destination context; UDP datagrams are carried inside the TCP/TLS stream and restored to UDP at the server. Client-side DNS resolution is disabled so requested hostnames are forwarded to the remote exit. TLS verification remains enabled; only the VLESS server certificate is authenticated by TLS, while the UUID authenticates the VLESS request. The Server certificate/key paths must already exist on that host. The template is base VLESS v0 over TLS, not Vision/flow/WebSocket/gRPC/REALITY, and only static graph/pair validation is performed.
- VMess, Trojan and HTTP/WebSocket remote-exit templates remain planned; the VLESS preset does not claim support for their wire formats or extensions.
- The first guided datagram template generates a QUIC-over-UDP Client/Server pair from the pinned official `quic-datagram` graph shape. It keeps QUIC ALPN at `h3`, TLS verification enabled, and checks both graphs plus the explicit `QuicClient`/`QuicServer` pair before allowing separate Client and Server downloads. The Server UDP listener is bound to `0.0.0.0`; the Manager does not open firewall ports, copy certificate files, write Core configuration, or start services. The Client CA path and Server certificate/private-key paths are local file paths on their respective hosts. This is static validation and not proof that the installed Core binaries support the template.
- The guided KCP template carries a local TCP stream through `TcpListener -> KcpClient -> UdpConnector` and reconstructs it on the Server through `UdpListener -> KcpServer -> TcpConnector`. It validates the two graphs and explicit KCP pair together. Optional FEC is enabled on both endpoints with matching data/parity shard counts (positive values, combined maximum 255). KCP tuning and MTU remain on documented Core defaults. KCP provides no encryption or peer authentication; FEC is error recovery only. The Manager does not open the Server UDP port, write Core configuration, or start services. This static validation does not prove support in either installed Core binary.
- The guided UDP-over-TCP template accepts datagrams on a loopback-only Client `UdpListener`, applies the fixed 2-byte big-endian datagram-length frame through `UdpOverTcpClient`, and carries that stream over `TcpConnector`. On the Server, `TcpListener -> UdpOverTcpServer -> UdpConnector` restores datagrams to the selected UDP destination. The nodes have no tunnel-specific JSON settings or framing negotiation. The UI warns that this pair does not encrypt or authenticate the connection, records the 65,505-byte outbound datagram limit and notes that empty-datagram handling requires exact-build verification. The Manager does not open the Server TCP port, write Core configuration or start services. Static graph/pair validation is not proof of installed-Core support.
- The guided ENet template carries each local TCP stream through `TcpListener -> EnetClient -> UdpConnector` and accepts the datagrams on the Server through `UdpListener -> EnetServer -> TcpConnector`. It uses native ENet 1.3.18 reliable ordered channel-0 behavior and schema defaults; each stream gets its own ENet connection. Endpoint settings remain local except for the negotiated datagram size and reliable window. ENet does not encrypt or authenticate peers, so use security nodes on the stream side when needed. The Manager does not open the Server UDP port, write Core configuration or start services. Static validation is not proof of installed-Core support.
- The guided GNS template carries each local TCP stream through `TcpListener -> GnsClient -> UdpConnector` and accepts it on the Server through `UdpListener -> GnsServer -> TcpConnector`. Each stream gets a separate native GameNetworkingSockets connection and is exposed as an ordered byte stream; application payload boundaries are not retained. GNS encrypts data packets with AES-256-GCM using a Curve25519 key exchange, but it does not authenticate peer identity and the Server accepts any peer completing the handshake. GNS has no congestion control and does not reduce its configured rate when packets are lost; the default `send-rate` is 262,144 bytes/s per connection and direction, and Client/Server rate settings are independent and not negotiated. The template exposes both rates separately and exposes independent `send-mtu` values, initially 1,400 bytes on both sides to match the official runnable example. Each `send-mtu` applies only to that endpoint's outgoing datagrams. Use an additional security/authentication layer on the stream side when peer identity must be verified. The initial GNS handshake packet is a 512-byte datagram that is mostly zero-filled and may be dropped by some networks. The official advanced example places `ObfuscatorClient` after `GnsClient` and `ObfuscatorServer` before `GnsServer` to change those packet bytes; that is a path-compatibility measure, not encryption or peer authentication, and is not silently added to this preset. The Manager does not open the Server UDP port, write Core configuration or start services. Static validation is not proof of installed-Core support.
- The guided RTMP/RTMPS template follows the official TCP topology: Client `TcpListener -> RtmpClient -> TcpConnector` and Server `TcpListener -> RtmpServer -> TcpConnector`; RTMPS inserts `TlsClient` before the Client connector and `TlsServer` before `RtmpServer`. It creates one ordered, full-duplex byte stream per RTMP session using WaterWall's `ww.data` profile, not ordinary video ingest/playback. `tc-url`, the actual TCP carrier endpoint and TLS SNI remain separate; `app` and `stream` must match but are not authentication credentials. RTMPS keeps certificate verification enabled on the Client and requires existing certificate/key paths on the Server. Empty ALPN lists follow the official dedicated RTMPS example. Plain RTMP is clearly marked as unencrypted. Both modes use static graph/pair validation only; installed-Core support, certificate files and end-to-end traffic are not confirmed.
- The guided linear composer currently supports the schema-backed stream pairs that can be safely inserted into one linear TCP chain: Encryption, Header, Mux, Obfuscator, TLS and Reality. In Guided settings it shows only required protocol fields and keeps optional tuning on schema defaults; Expert settings exposes the full schema. Shared passwords for Encryption and Reality can be generated automatically.
- The full catalogue, pair validator and Advanced Graph Editor retain the other documented protocol pairs and graph primitives. They are not yet all exposed as one-click beginner templates.
- The three-minute completion target has not yet been usability-tested with first-time operators.
- The 96-node schema inventory is documentation-derived. A schema or successful graph compilation is not proof that the exact Core binary installed on both hosts supports the design.

## Safety and release requirements

- Never adopt, stop, restart, overwrite or reconfigure an existing WaterWall service that is not owned by this Manager.
- Only operate on the explicitly selected Manager-owned Core endpoint. Keep unrelated tunnels, Hiddify/HAProxy, proxy services, ports and firewall rules outside the workflow.
- Detect and explain local listener conflicts before activation. Never open firewall ports automatically as part of tunnel creation.
- Generate and compare protocol counterpart settings automatically. Do not silently drop unsupported fields or coerce packet/datagram graphs into stream chains.
- Check every selected endpoint against its own installed Core version and binary. Unknown or unsupported capability must stop activation with a readable explanation.
- Keep prepare/validate separate from live activation. Show a clear live-cutover confirmation, take verified backups, activate in a safe order, run applicable health checks and roll back the exact prior Manager-owned generation on failure.
- TCP checks must not be presented as proof of UDP, application-proxy or Telegram traffic. Each family needs the right health probe or an explicit limitation.
- Keep engineering validation, automated tests and recovery procedures available to developers, but out of the three-minute beginner journey.

## Acceptance criteria

A release is not complete until:
- A first-time operator completes each supported beginner template in three minutes or less in a timed usability test, without help or terminal access.
- Every advertised protocol has a version-bound template, valid paired graphs, generated-config tests, exact-build capability evidence and documented limitations.
- A template that is not supported by either installed Core is blocked before activation with a specific, beginner-readable reason.
- Importing a transfer code on the second Manager creates only that Manager's local endpoint and never reveals or overwrites the first host's private destination.
- A failed activation yields an explicit failed/recovery state and a verifiable rollback path; it is never reported as a successful connection.
- Users can still open the full graph editor for uncommon or custom WaterWall designs.

## Preserved engineering archive

Runtime-isolation and staging-acceptance procedures are retained in the repository archive, with their contents preserved for later retrieval:
[Deferred runtime-validation archive](../archive/deferred-runtime-validation-2026-12-11/README.md).
