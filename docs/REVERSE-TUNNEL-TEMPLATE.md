# Guided TCP Reverse tunnel template

## Scope

This recipe creates one conventional WaterWall `ReverseClient` /
`ReverseServer` TCP reverse tunnel with the documented reciprocal `Bridge`
branches. It is not a generic reverse-topology composer. The guided template
now offers a verified TLS peer carrier by default and retains plain TCP only
for trusted/private networks.

## Topology

Client-side graph:

- `Bridge(local target)` points to the local `TcpConnector`.
- Its paired `Bridge(to ReverseClient)` points directly to `ReverseClient`.
- In TLS mode, `ReverseClient.next` points to `TlsClient`, followed by the
  peer `TcpConnector`. In plain mode, `ReverseClient.next` points directly
  to that connector.

Server-side graph:

- In TLS mode, the reverse-peer `TcpListener` feeds `TlsServer`, then
  `ReverseServer`. In plain mode, the listener feeds `ReverseServer`
  directly.
- `ReverseServer.next` points directly to the paired `Bridge(reverse)`.
- The user-facing `TcpListener` feeds the paired `Bridge(users)`.
- The two Server-side Bridge nodes point to each other by name. They are
  terminal branch nodes and therefore do not need a `next` field.

The direct adjacency rules remain mandatory in both modes:
`Bridge -> ReverseClient` and `ReverseServer -> Bridge`. The TLS nodes are
outside these two required adjacency gaps.

## TLS peer carrier (default)

The generated TLS pair uses:

- Client `TlsClient` with `verify: true`, the configured DNS SNI, and
  `alpns: ["http/1.1"]`.
- Server `TlsServer` with the same SNI filter, matching ALPN selection, and
  user-supplied certificate-chain and private-key file paths.
- The documented default TLS Server version range (TLS 1.2 through TLS 1.3).
  The Client's compatible versions depend on the installed WaterWall /
  BoringSSL build.

The Client uses SNI both for the TLS ClientHello and for certificate
verification. The certificate presented by the Server must chain to a CA
trusted by the installed Client build and cover the configured SNI in its
subject alternative names. Static config validation can compare the SNI and
the pair's ALPN settings, but cannot inspect the real certificate, private key,
trust store, expiration, file permissions, or installed Core behavior.

This is server-authenticated TLS, not mutual TLS: the Client verifies the
Server certificate, but this template does not configure a client certificate
for the Server to verify. Keep the required Server-side IPv4 whitelist and
generated reverse handshake. The reverse secret remains only a transformation
of WaterWall's internal reverse-link handshake; it is not encryption or
cryptographic peer authentication.

The private key file stays on the Server host. The generated JSON contains
only its configured file path; the Manager does not read, upload, copy, or
display the private-key contents.

## Reality V2 peer carrier

The guided template also offers an opt-in WaterWall Reality V2 peer carrier.
It preserves the required Reverse topology rather than treating Reality as a
TLS node pair:

- Client: `Bridge -> ReverseClient -> RealityClient -> TcpConnector`.
- Server protected path: `TcpListener -> RealityServer -> ReverseServer -> Bridge`.
- The Server's `RealityServer.destination` is a separate visitor branch:
  a `TcpConnector` to the selected public cover-site DNS name on TCP 443.
  It is not the peer Manager address and is not the protected `next` branch.
- The Client uses the same cover-site DNS name as `RealityClient.sni` with
  certificate verification enabled. The Server must be able to reach the
  cover website. Do not select a destination that resolves back to the
  Manager's own reverse-peer listener.

The wizard generates a 24-byte cryptographically random Reality password and
encodes it as a 32-character Base64URL string. The Client and Server share
exactly that password, `algorithm: chacha20-poly1305`, the default
`waterwall-reality` salt and `kdf-iterations: 12000`. The password is not
shown in the panel, but is present in both downloaded endpoint configs; keep
those files private. The reverse handshake secret remains separate from the
Reality password.

This is WaterWall's own Reality V2 protocol, not an Xray Reality profile and
not mutual TLS. Static validation checks the shared settings, visitor-target
reference and direct TCP visitor hostname/SNI match. It cannot verify the
actual visitor site's certificate, the Server's outbound reachability, the
installed Core implementation/version, or end-to-end operation. The exact
installed WaterWall build on both Managers must support the same Reality V2
implementation before deployment. See the [RealityClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/RealityClient)
and [RealityServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/RealityServer)
references.

## Mux Reverse carrier

Mux is an optional parent-transport multiplexing layer. It does not encrypt or
authenticate the peer. Keep TLS or Reality enabled when the peer stream must be
cryptographically protected; plain TCP plus Mux is still plain TCP.

When enabled, the generated topology is:

- Client: `Bridge -> ReverseClient -> MuxClient -> [TlsClient / RealityClient] -> TcpConnector`.
- Server: `TcpListener -> [TlsServer / RealityServer] -> MuxServer -> ReverseServer -> Bridge`.
- In plain mode, omit the TLS/Reality node and connect the peer `TcpListener`
  directly to `MuxServer`.
- With Reality, `RealityServer.destination` remains a separate visitor
  `TcpConnector`; it does not pass through MuxServer and is not the reverse
  peer transport.

The direct Reverse boundaries remain unchanged:
`Bridge -> ReverseClient` and `ReverseServer -> Bridge`. The Mux nodes are
placed on the peer-facing side of those boundaries. `MuxClient.next` is the
shared parent stream; `MuxServer.next` emits the reconstructed child streams
directly to `ReverseServer`.

The wizard leaves Mux disabled by default. When enabled it configures matching
per-parent `max-children: 10000` caps and enables the MuxServer Ping/Pong
responder. The Client-only rotation mode is configurable:

- `counter`: default capacity 128 child streams per parent.
- `timer`: default parent rotation interval 30,000 ms; minimum 61 ms.
- `fixed-connections-count`: default two selectable parent connections per
  worker. The total pool therefore scales with the configured worker count.

The Client and Server Mux settings are intentionally not identical: rotation
is a Client policy, while the Server's keepalive responder and admission limits
are server-side controls. The pair validator checks keepalive compatibility,
per-parent child limits, Reverse/Mux adjacency, the paired TCP parent endpoint,
and the direct TCP/TLS/Reality stream path used by this guided template.
Advanced Graph designs with other parent transport stacks remain subject to
their own complete reliable-stream review.

Mux is a stream-multiplexing protocol, not a tunnel security feature. The
existing reverse handshake remains separate and is not encryption or peer
authentication. Before activation, each selected Manager must have an exact
audited installed-build capability profile covering every node in its graph.
Memory behavior under the chosen worker/RAM profile and end-to-end operation
remain separate non-production operational acceptance gates. No runtime
sandbox or disposable Core startup is part of this validation path.

## Plain TCP option

Plain TCP is retained only for an operator-controlled trusted/private network
or a separately protected lower-level network. It does not encrypt the peer
traffic. Do not treat the shared reverse secret or the IPv4 whitelist as
substitutes for cryptographic transport protection.

## Generated settings

The wizard generates:

- A fresh 32-byte random ASCII-hex `reverse-secret`, embedded identically in
  the two downloaded endpoint files. The value is not displayed in the UI.
- `reverse-secret-length: 640` on both `ReverseClient` and `ReverseServer`.
- The documented default activation-prefix range of 64–1024 bytes, including
  the four-byte activation header.
- A Server peer listener bound to `0.0.0.0` with a required IPv4 whitelist.
  The allowlist must be the Client host's public egress IPv4 address or CIDR,
  as seen by the Server.
- A Server user listener bound to `127.0.0.1` by default. Binding it to
  `0.0.0.0` requires an explicit selection in the UI.
- A Client local service address and port, with loopback address default.

The optional `ReverseClient.minimum-unused` is omitted so WaterWall uses its
worker-derived default.

## Validation and release boundary

The panel runs reference-schema, complete-graph, direct-adjacency and
Client/Server pair validation, then offers separate Client and Server JSON
downloads. TLS pair validation checks Client/Server node types, SNI
compatibility, ALPN overlap, TLS Server version ordering, and the presence of
certificate/key paths. It warns that certificate-chain and SAN validation
require the exact installed Core and real certificate files.

It does not write Core configuration, select an installed Core version, test
certificate files, change firewall rules, or start/stop services. Static
validation is not runtime support evidence or an end-to-end connectivity test.
The template remains subject to exact-build testing before production use.

## Official references

- [ReverseClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/ReverseClient)
- [ReverseServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/ReverseServer)
- [Bridge](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/Bridge)
- [TlsClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TlsClient)
- [TlsServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TlsServer)
