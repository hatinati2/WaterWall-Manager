# Guided TCP Reverse tunnel template

## Scope

This recipe creates one conventional WaterWall `ReverseClient` / `ReverseServer`
TCP reverse tunnel with the documented reciprocal `Bridge` branches. It is
not a generic reverse-topology composer. The first guided version uses a plain
TCP peer carrier and does not add TLS, Reality, HTTP, Mux, or another carrier
layer.

## Topology

Client-side graph:

- `Bridge(local target)` points to the local `TcpConnector`.
- Its paired `Bridge(to ReverseClient)` points directly to `ReverseClient`.
- `ReverseClient.next` points to the peer `TcpConnector`, which dials the
  Server's reverse-peer listener.

Server-side graph:

- The reverse-peer `TcpListener` feeds `ReverseServer`.
- `ReverseServer.next` points directly to the paired `Bridge(reverse)`.
- The user-facing `TcpListener` feeds the paired `Bridge(users)`.
- The two Server-side Bridge nodes point to each other by name. They are
  terminal branch nodes and therefore do not need a `next` field.

The direct adjacency rules are mandatory: `Bridge -> ReverseClient` and
`ReverseServer -> Bridge`. The graph validator enforces these relationships.
The Bridge schema allows `next` to be omitted for terminal branch endpoints,
while still validating reciprocal `settings.pair` references.

## Generated settings

The wizard generates:

- A fresh 32-byte random ASCII-hex `reverse-secret`, embedded identically in
  the two downloaded endpoint files.
- `reverse-secret-length: 640` on both `ReverseClient` and `ReverseServer`.
- The documented default activation-prefix range of 64–1024 bytes, including
  the four-byte activation header.
- A Server peer listener bound to `0.0.0.0` with a required IPv4 whitelist.
  The allowlist must be the Client host's public egress IPv4 address or CIDR,
  as seen by the Server.
- A Server user listener bound to `127.0.0.1` by default. Binding it to
  `0.0.0.0` requires an explicit selection in the UI.

The optional `ReverseClient.minimum-unused` is omitted so WaterWall uses its
worker-derived default.

## Security boundary

The reverse secret changes the bytes in WaterWall's internal reverse-link
handshake. It helps the reverse server distinguish the pre-opened reverse
links from ordinary user-side lines; it does **not** encrypt payload and is
not cryptographic peer authentication.

The initial template's peer carrier is plain TCP. Do not expose it to an
untrusted network as a protected tunnel. A TLS/Reality or other suitable
protected carrier must be added as a separately reviewed graph before such a
deployment. Keep the peer listener restricted to the Client host's public
egress address and apply host/network access controls independently.

The user-entry listener is loopback-only by default. Selecting `0.0.0.0`
binds it to all Server interfaces; the Manager does not open firewall ports
or configure the service behind that listener.

## Validation and release boundary

The panel runs reference-schema, complete-graph, direct-adjacency and
Client/Server pair validation, then offers separate Client and Server JSON
downloads. It does not write Core configuration, select an installed Core
version, test certificate files, change firewall rules, or start/stop services.
Static validation is not runtime support evidence or an end-to-end connectivity
test. The template remains subject to exact-build testing before production
use.

## Official references

- [ReverseClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/ReverseClient)
- [ReverseServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/ReverseServer)
- [Bridge](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/Bridge)
