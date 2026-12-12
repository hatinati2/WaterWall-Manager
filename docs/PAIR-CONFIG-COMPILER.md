# Generic two-endpoint config compiler

The compiler prepares a pair of WaterWall config files for **any two user-selected
endpoints**. It has no country, region, provider, datacenter, or fixed-server
assumptions.

The terms `client` and `server` identify WaterWall protocol roles and node types.
They do not identify a geographic direction. For example, an administrator may
name the two endpoints `edge-a` and `edge-b`; the same compiler works with any
other user-defined IDs.

## What it does today

- Accepts two complete WaterWall config documents (`client_config` and
  `server_config`) plus endpoint IDs/labels.
- Validates both graphs and all explicitly declared client/server node pairs.
- Requires explicit mappings for recognized paired node types present in either
  document. A plain TCP graph with no paired protocol nodes may use an empty
  `pairs` array.
- Makes documented Encryption defaults explicit on both sides.
- Canonicalizes supported Encryption algorithm aliases and the legacy `method`
  key to `algorithm`.
- Returns two normalized JSON artifacts, suggested file names, SHA-256 digests,
  a pair manifest, normalizations, warnings, and validation results.
- Does not mutate the submitted objects, write to disk, connect to either
  endpoint, or deploy/restart WaterWall.

This is a compiler for **two supplied config graphs**, not yet a high-level
wizard that invents an entire topology from a short sentence or automatically
chooses arbitrary WaterWall nodes. The visual drag-and-drop graph editor and
automatic topology generation remain future work.

## API

```http
POST /api/compile/pair
Content-Type: application/json
```

Request shape:

```json
{
  "client_endpoint": {
    "id": "edge-a",
    "label": "My first endpoint"
  },
  "server_endpoint": {
    "id": "edge-b",
    "label": "My second endpoint"
  },
  "client_config": {
    "name": "edge-a-client",
    "config-version": 1,
    "nodes": [
      {
        "name": "listener",
        "type": "TcpListener",
        "settings": {
          "address": "0.0.0.0",
          "port": 8443
        },
        "next": "encrypt-out"
      },
      {
        "name": "encrypt-out",
        "type": "EncryptionClient",
        "settings": {
          "password": "PUT_THE_SAME_SECRET_ON_BOTH_SIDES"
        },
        "next": "relay"
      },
      {
        "name": "relay",
        "type": "TcpConnector",
        "settings": {
          "address": "203.0.113.20",
          "port": 9443
        }
      }
    ]
  },
  "server_config": {
    "name": "edge-b-server",
    "config-version": 1,
    "nodes": [
      {
        "name": "listener",
        "type": "TcpListener",
        "settings": {
          "address": "0.0.0.0",
          "port": 9443
        },
        "next": "encrypt-in"
      },
      {
        "name": "encrypt-in",
        "type": "EncryptionServer",
        "settings": {
          "password": "PUT_THE_SAME_SECRET_ON_BOTH_SIDES"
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

The example IPs are documentation placeholders. The secret is a placeholder too;
replace it with a strong shared secret in your own private request. Endpoint IDs
must be 1-63 lowercase letters/digits/dots/underscores/hyphens and cannot contain
slashes or path traversal. The optional display label is 1-80 characters.

## Output

When validation passes, `compiled` is true and `artifacts.client` and
`artifacts.server` each contain:

- The endpoint ID and display label.
- A generated file name such as `waterwall-client-edge-a.json`.
- A SHA-256 digest of the canonical JSON representation.
- The normalized WaterWall config document itself.

When validation fails, `compiled` is false and `artifacts` is null. The response
contains errors and warnings, but validation messages do not echo password
values. A request may contain no explicit pairs when neither graph includes any
recognized pairable node. Any recognized client/server pair in either graph must
still be mapped explicitly.

## Normalization rules

For each explicitly mapped `EncryptionClient`/`EncryptionServer` pair, the
compiler resolves documented defaults and writes the effective values explicitly
on both sides:

| Setting | Default / normalization |
|---|---|
| `packet-mode` | `false` |
| `salt` | `waterwall-encryption` |
| `kdf-iterations` | `12000` |
| `algorithm` in stream mode | `chacha20-poly1305` |
| `algorithm` in packet mode | `xchacha20-poly1305` |
| `max-frame-size` in stream mode | `16356` |

Known stream aliases such as `chacha20poly1305` are normalized to their canonical
algorithm name. The legacy `method` alias is emitted as `algorithm`. Numeric
algorithm enum values are preserved as supplied and still require validation
against each installed binary.

The pair validator also applies mode-specific WaterWall Encryption limits:
salt is limited to 32 UTF-8 bytes; KDF iterations must be 1–1,000,000; normal-line
passwords using more than one KDF iteration are limited to 32 UTF-8 bytes; and
normal-line `max-frame-size` is limited to 1–16,356 bytes. Packet mode permits
longer passwords, requires XChaCha20-Poly1305, and rejects `max-frame-size`.
When numeric algorithm enums are supplied, their meaning remains build-specific
and is reported as a warning. Different normal-line frame limits are warned
about because a receiver rejects records larger than its configured maximum.

A differing explicit `max-frame-size` remains unchanged on each side and is
reported as a warning; the compiler does not silently overwrite an operator's
choice. Packet mode omits the stream-only frame-size default.

Mux pair validation checks Client Ping and Server Pong keepalive behavior,
compares the per-parent child cap and enforces that the Server's
`max-children` does not exceed non-zero `max-live-children`. It validates
the Server's explicit memory fallback child ceiling and reports profile-derived
defaults as a warning when a non-zero aggregate cap is configured. A lower
Server per-parent cap or aggregate `max-live-children` are also reported as
warnings. Client parent-rotation mode and buffer budgets are local controls,
not peer-equality fields. The complete parent path must still be a reliable
ordered byte stream and needs runtime confirmation.
HeaderClient/HeaderServer checks now recognize every currently documented and
source-confirmed WaterWall mode. Numeric `data` values and
`src_context->port` / `line->src_ctx->port` emit the 2-byte
WaterWall port header and require the Server's `dest_context->port`
reader (or alias). HeaderServer rejects decoded port values below 10, so a
constant Client port below 10 is rejected and a dynamic source port emits a
runtime warning.

The source/destination protocol modes emit one byte (`6` for TCP or
`17` for UDP) and require the Server's
`dest_context->protocol` reader (or alias). This byte selects a
transport; it does not carry datagram lengths and is not UDP framing.

`line-mark` sends exactly 16 raw bytes and requires
`HeaderServer.override = line-mark`. An optional Client `mark`
must be exactly 32 hexadecimal characters; otherwise the input line must
already have an inherited mark at runtime.

The three Client PROXY values require
`HeaderServer.override = proxy-protocol->source-fields` and a valid,
non-wildcard `frontend-ipv4`. The WaterWall Server parser accepts only
PROXY TCP4 source fields; non-IPv4 source contexts can produce UNKNOWN/LOCAL
forms that this parser rejects. The configured frontend IP cannot be proven
to match the public/NAT address from config files. PROXY headers are trusted
metadata, so only use them across a trusted proxy or private transport boundary.
Header mode strings are case-sensitive, matching the WaterWall runtime parser.


VMess pair validation mirrors WaterWall's current `vmessNormalizeId` implementation:
strict dashed/compact UUID values compare by their 16-byte identity, while other
short IDs of 1..30 UTF-8 bytes map with UUIDv5 using the all-zero namespace and
the exact original bytes. Short IDs are not trimmed, case-folded or Unicode
normalized. For example, `waterwall` maps to
`106b9dde-356b-5769-b2f6-7ea4193ec5f7`. Local Server credentials
may combine one top-level `uuid`/`id`/`user-id` with `uuids` and either `users`
or `clients`; duplicates after normalization reject the pair. Database mode
checks the `AuthenticationClient` reference but cannot inspect
its user database, so actual account membership remains a warning.

The Client protocol defaults to TCP; `tcp`/`connect`,
`udp`/`udp-associate`, and dynamic destination-context
protocol values are matched against the Server's `connect` and
`udp` flags (both default to true). VMess body security is
compared independently: Client `aes-128-gcm` is the default;
`auto` can choose AES-GCM or ChaCha20-Poly1305 depending on the
client host/provider; Server `allowed-security` defaults to all
four modes (`aes-128-gcm`, `chacha20-poly1305`,
`none`, `zero`) and explicit entries are
case-sensitive. If only one of the two encrypted choices is allowed, an
`auto` client produces a warning because host-dependent selection
cannot be known from config alone. Cipher availability still requires the exact
installed WaterWall/OpenSSL build.

`security=zero` is raw/unframed and TCP-only; dynamic protocol mode
can still refuse a UDP offer. `packet-encoding=packetaddr` is a
separate authenticated UDP envelope: it is invalid with fixed TCP and requires
Server `udp=true` and `packetaddr=true`. Dynamic
packetaddr keeps ordinary destination encoding on TCP offers and uses packetaddr
on UDP offers. These checks do not compare Client `address` /
`port` with the Server listener: they describe the final proxied
destination. The Client input side is also checked against its known ancestor:
fixed TCP needs a TCP-capable source, fixed UDP needs a UDP-capable source, and
dynamic protocol uses the actual known source transport set (or conservatively
requires both when the source is unknown). The Client's VMess carrier is a byte
stream; a direct UDP-only connector is rejected. On the Server side, direct
outbound connector checks follow the enabled commands: TCP-only uses
`TcpConnector` or `TcpUdpConnector`, UDP-only uses `UdpConnector` or
`TcpUdpConnector`, and dual TCP/UDP requires `TcpUdpConnector`. Non-direct
Server paths are warnings because their end-to-end capabilities cannot be
proven from the immediate next-node type alone.

TLS and WebSocket are separate WaterWall transport nodes; VMess body security
is not a replacement for, or a peer-match for, `TlsClient/TlsServer`.

The VmessClient and VmessServer schemas are now reference-extracted from
Documentation versions 7 and 4 and are available through the node schema API.
Client per-node validation applies exact alias, identity byte-length, protocol,
DNS, body-security and packet-encoding checks; Server validation applies local
identity normalization/uniqueness, local-vs-managed auth shape, command flags,
security allow-list and resource bounds. Cross-config AuthenticationClient
references and actual account membership remain graph/runtime checks. Passing
the schema still does not establish that the exact target binary includes VMess,
can load the required OpenSSL ciphers, or can interoperate at runtime.

Header wire-format compatibility is checked where the validator has documented rules. VLESS pair
validation checks local UUID membership (normalizing dashed/compact forms) and
ensures the client's TCP/UDP command is enabled by the server. With
\`AuthenticationClient\` database mode, it checks the local node reference but
cannot inspect the database's user membership; that remains a warning.
Trojan pair validation compares SHA224 digests derived from raw local passwords
with the client's raw or precomputed digest, checks server command flags, and
validates the \`AuthenticationClient\` reference in database mode. Database
password membership is not visible in the config documents and remains a
warning. HTTP pair validation checks protocol-version overlap, HTTP/1.1 upgrade
tokens, Host/path/method expectations, WebSocket handshake settings, and
HTTP/1.1 split-mode upload/download paths and pairing metadata. The
\`scheme=https\` setting is metadata only and missing/asymmetric TLS nodes
generate a warning. The separate WaterWall \`TlsClient/TlsServer\` pair now
checks SNI filtering, ALPN overlap and server TLS version ordering. It reports
that certificate chain/SAN validation depends on the embedded WaterWall client
CA bundle and actual certificate files, which the config compiler cannot read.
SOCKS5, HTTP and TLS now have protocol-specific checks; Manager-Agent mTLS
remains separate.

Reality pair validation follows the two node references and checks only settings
that WaterWall requires both peers to share. `password` must match exactly;
`algorithm` (or `method` when `algorithm` is absent) is compared
after normalizing the aliases and case accepted by WaterWall; omitted
`salt` defaults to `waterwall-reality` on both peers; omitted
`kdf-iterations` defaults to `12000`. A mismatch is an error, and
diagnostics never echo password or salt values. The validator also checks that
`RealityServer.destination` names an existing node in the server config.

Settings such as `RealityClient.sni`, `verify`,
`RealityServer.sniffing-attempts` and
`tls12-gcm-server-nonce-policy` remain local to their documented roles;
they are not incorrectly compared across peers. This check does not attempt to
re-implement Reality, TLS, or cryptography. Each schema is
`reference-extracted`; compatibility with the actual installed WaterWall
build still requires an exact audited build-capability profile covering every node before activation; a missing or incomplete profile remains unknown and blocks activation.

QUIC pair validation compares only the shared ALPN setting `protocol`.
Both QuicClient and QuicServer default it to `h3`; configured identifiers
must match exactly, including case. SNI, trust/certificate paths, timeouts,
packet sizes and buffer limits are local settings and are not compared
between peers. QUIC's internal TLS 1.3 is not a TlsClient/TlsServer pair.
KCP pair validation checks the session-handshake settings: `fec` must have
the same enabled/disabled value on both peers; when enabled, the effective
`fec-data-shards` and `fec-parity-shards` counts (defaults 10 and 3) must
match. `close-drain-timeout-ms` is negotiated as the smaller peer value,
so different values are valid. KCP windows, update interval, resend/ACK
tuning, send MTU, ping and receive-idle timeouts are local settings and
are not compared between peers.
UdpOverTcpClient/UdpOverTcpServer have no tunnel-specific peer settings.
Their fixed wire format is a 2-byte unsigned big-endian datagram length
followed by the datagram bytes. Pair validation records this fixed framing
contract; it does not invent configurable framing or transport settings.
ConnectionFisherClient/ConnectionFisherServer pairing validates the client-local
`simultaneous-tries-perline` setting (default 2, minimum 1). The Server has no
parsed settings, so no peer setting needs to match. The fixed public five-byte
`FISH?` / `FISH!` probes identify the expected peer but do not authenticate,
encrypt, or integrity-protect traffic. The pair validator warns about the
TCP-capable stream requirement and this security boundary; it cannot prove
that every intermediate node preserves the stream or that a remote peer is
reachable. Raising the candidate count increases concurrent connection load.

KeepAliveClient/KeepAliveServer pairing checks the documented client-local
`ping-interval`, `sensitive-mode` and `tolerance-ms` defaults and bounds.
These settings are not peer-equality fields: the server has no keepalive timer
or matching interval/watchdog configuration. The pair validator warns that the
intermediate path must preserve the five-byte KeepAlive frame headers and
payload bytes exactly over a TCP-capable stream; a config-only pair check cannot
prove every intermediate node preserves that byte stream. This check does not
claim to validate runtime connectivity or watchdog timing.

## Security and deployment boundary

The returned config artifacts contain the full config documents, including
Encryption passwords and other configured credentials. Keep the response and
downloaded files private. Do not paste real secrets into public issues or logs.

This endpoint does not write any file, contact an endpoint, validate a remote
WaterWall binary, or deploy. Before using an artifact, review both documents and
validate each with the exact WaterWall binary installed on its target host.
Runtime capability detection, staged deployment, backups, health checks and
rollback are still required before remote apply is enabled.
