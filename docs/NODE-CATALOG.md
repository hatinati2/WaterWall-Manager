# WaterWall node catalog

Source: https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/all-nodes
Core: https://github.com/radkesvat/WaterWall
Machine-readable inventory: catalog/waterwall-nodes.json

The official inventory page describes public configurable nodes and notes that custom builds can disable individual node types. Therefore, a catalog entry is not proof that a particular server binary supports it.

## Node families

| Family | Coverage |
|---|---|
| Control/authentication | APIServer, AuthenticationClient/Server, UserController |
| Stream I/O | TCP, TCP+UDP and UDP listeners/connectors, UdpStatelessSocket |
| Proxy protocols | SOCKS5, HTTP Proxy, VLESS, VMess, Trojan, BGP4 |
| Transports/framing | TLS, Reality, HTTP/HTTP2/h2c, WebSocket, QUIC, KCP, UDP-over-TCP |
| Encryption/obfuscation | AEAD Encryption, Obfuscator, FakeTcpHeader |
| Multiplexing/resilience | Mux, KeepAlive, Reverse, HalfDuplex, ConnectionFisher |
| Routing/policy | Router, SniffRouter, Bridge, SoftIpLimiter, SpeedLimit |
| Packet/L3 | TUN, WireGuardDevice, RawSocket, packet/connection/stream bridges, IP manipulation |
| Diagnostics | Logger, Tester, SpeedTest, Ping, PacketCounter/Generator, Disturber |
| Utilities | BlackHole, DomainResolver, StreamFragmenter, JunkDatagramSender |

## Schema policy

For every node, extract and test exact setting keys, JSON types, defaults, required/conditional fields, numeric bounds, accepted input/output models, pair constraints and placement rules from its own official reference.

Until the schema is verified:
- show it as catalogued but not visually configurable;
- permit it only in Expert JSON mode;
- preserve original JSON without lossy rewriting;
- validate against the installed core when that build provides a documented validation mode;
- do not claim it is deployable until the target host capability probe passes.

The graph model must distinguish stream, datagram, packet and control paths. Packet nodes cannot be inserted into a normal TCP chain solely because the UI can display them.
