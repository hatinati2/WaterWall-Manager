# Guided Multi-Path TCP tunnel template

## Scope

This template carries one ordinary TCP application stream across a group of independent, reliable TCP transport connections. It uses WaterWall's paired \`ConnectionStripeClient\` and \`ConnectionStripeServer\` nodes. It is not TCP Multipath (MPTCP), a packet tunnel, a Router graph, or a generic multi-route failover system.

The first guided version uses one fixed Server-side TCP service and a single peer listener. All members of one group must arrive at the same \`ConnectionStripeServer\` instance in the same WaterWall process. A load balancer must preserve group affinity; distributing members across separate replicas breaks the group.

## Generated topology

Default TLS mode:

- Client: \`TcpListener(127.0.0.1) -> ConnectionStripeClient -> TlsClient -> TcpConnector(Server peer)\`.
- Server: \`TcpListener(peer allowlist) -> TlsServer -> ConnectionStripeServer -> TcpConnector(local service)\`.

Trusted/private-network-only plain mode:

- Client: \`TcpListener(127.0.0.1) -> ConnectionStripeClient -> TcpConnector(Server peer)\`.
- Server: \`TcpListener(peer allowlist) -> ConnectionStripeServer -> TcpConnector(local service)\`.

Each member created by ConnectionStripeClient traverses the same Client-side next path and independently establishes its transport connection. In TLS mode, each member therefore has its own TLS session. The Server decrypts each member before it reaches ConnectionStripeServer.

The template declares these pairs:

- ConnectionStripeClient ↔ ConnectionStripeServer.
- Client peer TcpConnector ↔ Server peer TcpListener.
- TlsClient ↔ TlsServer in TLS mode.

The local application-facing Client TcpListener and Server service TcpConnector are local endpoints, not peer node pairs.

## Settings and defaults

- Client local listener: \`127.0.0.1:1080\`. It is loopback-only.
- Server peer listener: \`0.0.0.0:9443\`, restricted by a required Client public IPv4 address/CIDR allowlist.
- Server application destination: \`127.0.0.1:8080\`.
- Client \`ConnectionStripeClient.settings.connections\`: default 4, valid range 1–32.
- Server \`ConnectionStripeServer.settings.max-connections\`: 32. The validator rejects a Client group count above this ceiling.
- Receive windows use the documented default 1 MiB on each endpoint. Each endpoint's pending FIFO/member-parser buffer cap uses the documented default 4 MiB. These are local settings and are not multiplied by the number of members.

Start with one connection as a baseline, then measure larger counts under the same workload. More members add sockets, TLS handshakes and buffering; they do not guarantee higher throughput.

## Security boundary

TLS is enabled by default. TlsClient verifies the Server certificate for the configured DNS SNI and offers \`http/1.1\`; TlsServer uses the selected SNI, ALPN and Server-local certificate/key paths. This is server-authenticated TLS, not mutual TLS. The Client does not present a client certificate for Server verification.

The Server peer listener also gets the entered IPv4 allowlist. The Manager writes only the TLS certificate/key paths into the config; certificate and private-key file contents stay on the Server host.

Plain TCP provides no encryption or cryptographic peer authentication. Use it only on a trusted/private network with separate access controls. The allowlist is not a replacement for encryption.

## Behavior and limitations

ConnectionStripe carries one ordered, full-duplex byte stream across the configured group. Its framing does not preserve application message or UDP datagram boundaries; this template accepts TCP streams only.

All members of a group must complete setup against the same ConnectionStripeServer instance before the reconstructed application stream is ready. The group is local to that node instance; separate processes and replicas do not share the session table.

Loss of any member aborts that entire group and its application stream. There is no member-level retransmission or automatic replacement. A slower member can delay delivery of later bytes because the reconstructed application stream remains ordered. The group is processed on one worker at each endpoint; adding worker threads does not parallelize one group's reassembly.

Striping may help when individual TCP connections are independently limited and the route has unused aggregate capacity. It cannot exceed a shared physical-link, per-IP aggregate, or destination-service limit. Benchmark with the same application workload and compare against \`connections: 1\`.

This first template intentionally omits Mux, KCP, custom per-member transports, multiple service destinations and dynamic load balancing. The official WaterWall references document additional compositions; they are not silently enabled here.

## Validation and release boundary

The Builder generates both endpoint documents in memory, then calls the shared schema, graph and pair validator. The pair validator checks that the Client's \`connections\` value does not exceed the Server's \`max-connections\`. The graph compiler checks the declared node schemas and layer contracts; the guided template keeps the supported path fixed to TCP or TLS-over-TCP.

Static validation is not evidence that the exact installed WaterWall Core accepts these node types, that certificate files are usable, that the peer is reachable, or that throughput improves. Test both endpoint graphs against the exact installed Core builds on a controlled staging host before use. The Builder only downloads the JSON files; it does not write Core configs, start/stop services, deploy, or change firewall rules.

## Official references

- [ConnectionStripeClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/ConnectionStripeClient)
- [ConnectionStripeServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/ConnectionStripeServer)
- [TlsClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TlsClient)
- [TlsServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TlsServer)
