# Two-endpoint pair validation

The pair validator checks two separate WaterWall config documents together. It is
read-only: it does not generate files, write to either endpoint, or restart a service.

The terms `client` and `server` refer to WaterWall node/protocol roles only. They
are not country, provider, source-geography, or fixed-host labels. Any two
user-selected endpoints can be represented. For config generation and downloadable
artifacts, see [the generic pair config compiler](PAIR-CONFIG-COMPILER.md).

## API

```http
POST /api/validate/pair
Content-Type: application/json
```

Request shape:

```json
{
  "client_config": {
    "name": "client-side",
    "nodes": [
      {
        "name": "encrypt-out",
        "type": "EncryptionClient",
        "settings": {
          "algorithm": "chacha20-poly1305",
          "password": "REPLACE_WITH_THE_SAME_SECRET_ON_BOTH_SIDES"
        },
        "next": "relay"
      },
      {
        "name": "relay",
        "type": "TcpConnector",
        "settings": {
          "address": "198.51.100.20",
          "port": 7591
        }
      }
    ]
  },
  "server_config": {
    "name": "server-side",
    "nodes": [
      {
        "name": "encrypt-in",
        "type": "EncryptionServer",
        "settings": {
          "algorithm": "chacha20-poly1305",
          "password": "REPLACE_WITH_THE_SAME_SECRET_ON_BOTH_SIDES"
        },
        "next": "service"
      },
      {
        "name": "service",
        "type": "TcpConnector",
        "settings": {
          "address": "127.0.0.1",
          "port": 443
        }
      }
    ]
  },
  "pairs": [
    {
      "client_node": "encrypt-out",
      "server_node": "encrypt-in"
    }
  ]
}
```

The example secret is a placeholder. Do not copy real tunnel credentials into
tickets, screenshots, or shared examples.

Each pair must be declared explicitly by node name. The validator does not infer a
pair from array position, node order, or similar-looking names. A client node and a
server node can each appear in at most one pair. Every recognized pairable node in
the submitted client/server documents must be mapped.

## Checks currently implemented

The following client/server node pairs are recognized:

| Client-side node | Server-side node | Pair checks |
|---|---|---|
| `EncryptionClient` | `EncryptionServer` | Shared password/salt/KDF, mode-specific AEAD algorithm, password/salt byte limits, KDF/frame ranges, stream frame compatibility, packet-mode constraints |
| `MuxClient` | `MuxServer` | Keepalive/Pong behavior; per-parent `max-children`; warning for Server aggregate child cap; reliable-stream requirement; client-only rotation settings are not compared |
| `HeaderClient` | `HeaderServer` | WaterWall port-header and PROXY protocol mode compatibility |
| `TlsClient` | `TlsServer` | SNI filter match; client/server ALPN behavior; server TLS min/max range; certificate-verification and file-inspection limitations are explicit warnings |
| `HttpClient` | `HttpServer` | HTTP versions, Host/path/method, WebSocket, HTTP/1.1 split, upgrade token and TLS-node presence semantics |
| `Socks5Client` | `Socks5Server` | Client username/password shape and authenticated-mode requirements; `AuthenticationClient` reference or explicit `no-auth`; TCP/UDP command flags; UDP listener/provider and carrier requirements |
| `VlessClient` | `VlessServer` | Local UUID membership; client TCP/UDP command versus server `connect`/`udp`; `AuthenticationClient` reference in database-auth mode |
| `TrojanClient` | `TrojanServer` | SHA224 password membership against local server credentials; TCP/UDP command versus server `connect`/`udp`; `AuthenticationClient` reference in database-auth mode |

For Encryption, supported stream algorithm aliases are canonicalized before
comparison. Packet mode must agree on both ends. Different `max-frame-size` values
produce a warning rather than a hard error because the docs describe matching as
the normal configuration; a receiver rejects records above its configured limit.

For Header nodes, `src_context->port` (and its documented alias), or a numeric
WaterWall port header, must be consumed by `HeaderServer` in
`dest_context->port` mode. PROXY protocol v1/v2 must be consumed by
`proxy-protocol->source-fields`. Other HeaderClient data modes are reported as
manual-review warnings.

MuxClient and MuxServer use a shared framing protocol, but their tuning settings
are not required to be identical. The transport between them must be a reliable
stream path; this endpoint reports that requirement as a warning because it does
not yet prove the complete transport topology.

For VLESS, the validator canonicalizes dashed and compact UUID forms and checks
that the client UUID exists in the server's local \`uuid\`, \`id\`, \`uuids\`, \`users\`,
or \`clients\` authentication mode. It also checks that the server enables the
command selected by the client: TCP/CONNECT requires \`connect: true\`, UDP
requires \`udp: true\`, and destination-context protocol selection requires both.
In database-auth mode, it verifies that \`auth-client-node-name\` names an
\`AuthenticationClient\` in the server config, but it cannot inspect that
AuthenticationClient's user database; UUID membership is reported as a warning
instead of being claimed as verified.

For Trojan, the validator computes SHA224 for raw client/server passwords
and compares that digest with a precomputed client SHA224 value when supplied.
It accepts the documented local server password/passwords/users/clients forms,
rejects duplicate local password hashes, and never copies a raw password or digest
into a diagnostic. It also checks the client's CONNECT/UDP ASSOCIATE selection
against the server's \`connect\` and \`udp\` flags. In database-auth mode, it checks
that \`auth-client-node-name\` names an \`AuthenticationClient\` in the server
config, but cannot inspect that database's password membership; the result is
reported as a warning.

For SOCKS5, the validator checks the Client's paired username/password aliases,
non-empty UTF-8 values, 255-byte limit, and NUL rejection. An authenticated
\`Socks5Server\` must reference an existing \`AuthenticationClient\` and the Client
must provide credentials; the actual \`username:password\` membership cannot be
read from these two config documents and remains a warning. Alternatively, the
Server must explicitly select \`no-auth: true\`, and the two authentication modes
cannot be combined. Client \`protocol\` is checked against Server \`connect\` and
\`udp\` flags. For destination-context protocol mode, the validator derives the
required command set from known upstream sources: \`TcpListener\` is TCP-only,
\`UdpListener\` is UDP-only, and \`TcpUdpListener\` or \`PacketsToConnection\` can
supply both. Unknown custom sources conservatively require both commands and
produce a warning. Fixed UDP mode also requires a known UDP-capable Client input.

For UDP, the Server must advertise exactly one IPv4 relay address and its
upstream graph must expose both TCP control and a dynamic UDP provider; a
\`TcpListener\` alone is not sufficient, while \`TcpUdpListener\` is the standard
built-in provider. The Server's downstream must also carry UDP datagrams (and
TCP streams when \`connect\` is enabled); \`TcpUdpConnector\` is the documented
dual-protocol connector. A direct \`TcpConnector\` is rejected for UDP output.
A UDP-only \`UdpConnector\` path with \`connect\` disabled is left for manual
verification.

The Client's UDP path needs both the TCP control line and UDP relay line.
A direct \`TcpConnector\` or \`UdpConnector\` cannot carry both; \`TcpUdpConnector\`
is the documented dual-line carrier. Non-standard middle/fan-in carrier paths
are reported for manual confirmation. The Client's \`address\` and \`port\` are
the final SOCKS request destination, not the proxy endpoint; the following
transport selects the proxy endpoint.

For HTTP, the validator checks the Client/Server HTTP-version capabilities,
including the HTTP/1.1-first behavior of Client \`both\` mode, and rejects
incompatible wire-version pairs. It compares Host when the Server configures an
expected Host, request path and method, WebSocket mode/path/origin/subprotocol,
and custom HTTP/1.1 upgrade tokens. Split mode must be selected on both nodes,
uses HTTP/1.1 only, cannot be combined with WebSocket, and compares upload and
download methods/paths, ID and direction metadata, and the optional shared
token without echoing token values. The Client accepts its documented
direct split fields or nested `upload`/`download` objects; the Server uses
its documented direct split fields. Mixing both Client forms or using nested
Client-style objects on the Server is rejected. Header-name matching is
case-insensitive when the corresponding placement is an HTTP header.
Unsupported negotiated WebSocket extensions are reported as a warning.

The HTTP \`scheme\` setting is metadata only. For \`scheme: "https"\`, the
validator checks for a \`TlsClient\` immediately after \`HttpClient\` and a
\`TlsServer\` in the upstream path to \`HttpServer\`; missing or asymmetric TLS
nodes produce a warning. HTTP node validation does not replace checking the
separate \`TlsClient/TlsServer\` pair, TLS trust, or ALPN compatibility.

For the WaterWall `MuxClient/MuxServer` pair, the validator checks the
client's Ping setting against the server's Pong responder setting. If the Client
sends keepalive probes while Server replies are disabled, it warns that
keepalive timeouts and health-based parent replacement are not enforced. It also
compares the per-parent live-child cap: a larger Client cap than Server cap can
lead the Server to reject additional `Open` frames when saturated. The
Server's own `max-children` must not exceed a non-zero
`max-live-children`. The optional Server `max-live-children` is an aggregate
admission ceiling across parents and workers and is reported as a warning
because the Client has no matching global setting. An explicitly configured
`memory-fallback-max-live-children` must be positive and, when the aggregate
cap is non-zero, no greater than it. When omitted, the fallback default comes
from the WaterWall RAM profile; this config-only validator warns rather than
assuming the effective profile default.

The MUX `mode`, connection rotation thresholds, and buffering/retention budgets
are not required to match: these settings control local behavior in different
directions. The MUX nodes use a fixed framed stream protocol; the validator
cannot inspect the exact installed WaterWall binaries or prove that the entire
parent path is an ordered reliable byte stream, so the transport requirement
remains a runtime check. QUIC is supported when its WaterWall pair provides the
reliable stream. UDP application traffic should use the documented
`UdpOverTcpClient/UdpOverTcpServer` framing around the MUX byte-stream portion.

For the WaterWall tunnel `TlsClient/TlsServer` pair, the validator compares
Client SNI with the Server's optional SNI filter (case-insensitive). If the
Server has no SNI filter, it accepts any Client SNI. A mismatch routes to the
Server's configured fallback or rejects the handshake; it does not reach the
mapped Server node as intended.

The Client ALPN list defaults to `h2` and `http/1.1`; the Server selection
list defaults to `http/1.1`. The validator recognizes the deprecated Server
`alpns` string/object form and rejects two simultaneously non-empty Server
ALPN fields. When there is no ALPN overlap, it emits a warning rather than a
TLS error: WaterWall documents that the Server can continue the TLS handshake
without selecting ALPN. ALPN is matched as an exact protocol identifier.

The validator checks that the Server's `min-version` does not exceed
`max-version`, including the documented aliases. `TlsClient` does not expose
min/max TLS settings, so common version support still depends on the exact
installed WaterWall/BoringSSL build.

With `verify: true` (the Client default), WaterWall verifies the Server
certificate using the CA bundle embedded in that WaterWall build. The config
validator cannot inspect the remote certificate chain, SAN, validity, or trust
against that embedded bundle. With `verify: false`, the handshake remains TLS
encrypted but certificate authentication is skipped, so a warning is emitted.
Likewise, `cert-file` and `key-file` are only checked as non-empty configured
paths; the files, permissions, key match, certificate validity and SAN are not
read from either host.

TLS fragment and TLS 1.3 record-shaping settings are not forced to be identical:
they are directional/local behavior, not a shared peer-identity setting. This
pair check is separate from Manager-Agent control-channel TLS and does not
change any Manager-Agent certificate or listener configuration.

The WaterWall `EncryptionClient/EncryptionServer` check validates both
normal stream/datagram mode and complete-IPv4-packet mode. It checks the shared
password, salt (at most 32 UTF-8 bytes), and KDF iteration count (1–1,000,000).
In normal mode, when KDF iterations exceed one, the password is limited to 32
UTF-8 bytes; packet mode follows its separate packet KDF and permits longer
passwords. Normal mode accepts the documented ChaCha20-Poly1305 and AES-256-GCM
aliases; packet mode accepts XChaCha20-Poly1305 only. Numeric algorithm enum
values remain accepted with a warning because their exact mapping depends on the
installed WaterWall build. The `method` field is only a compatibility alias
when `algorithm` is absent.

Normal mode validates `max-frame-size` from 1 through 16,356 bytes. Differing
Client/Server limits are warnings because a receiver rejects records above its
configured maximum. Packet mode rejects `max-frame-size` entirely and checks
the paired XChaCha algorithm. Packet mode is not TLS and operates on complete
IPv4 TCP/UDP packets; this configuration-only check cannot prove the graph
delivers complete supported IPv4 packets or validate actual carrier MTU,
fragmentation, replay, or packet checksums.

## Result and safety boundary

The response includes the graph-validation report for both config files, the
explicit pair checks, errors, warnings, and `runtime_validation_required: true`.
Passwords and other setting values are never copied into validation messages.

Passing this endpoint means only that the graph checks and the implemented pair
checks passed. It does **not** prove that the two installed WaterWall binaries
support the same node/settings versions, that the real network path is reachable,
or that a deployed tunnel will pass traffic. Before deployment, both documents
must be validated against their exact installed WaterWall binaries and tested
without replacing the currently active tunnel.

Official references:
- [EncryptionServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/EncryptionServer)
- [MuxClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/MuxClient)
- [HeaderClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/HeaderClient)
- [HeaderServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/HeaderServer)
- [VlessClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/VlessClient)
- [VlessServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/VlessServer)
- [TrojanClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TrojanClient)
- [TrojanServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TrojanServer)
- [Socks5Client](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/Socks5Client)
- [Socks5Server](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/Socks5Server)
- [TcpUdpListener](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TcpUdpListener)
- [TcpUdpConnector](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TcpUdpConnector)
- [UdpListener](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/UdpListener)
- [TcpListener](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TcpListener)
- [PacketsToConnection](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/PacketsToConnection)
- [HttpClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/HttpClient)
- [HttpServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/HttpServer)
