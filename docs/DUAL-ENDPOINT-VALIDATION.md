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

## Pair validation coverage

The accepted client/server type map is kept aligned with the inventory's
paired_node declarations. The following cross-side checks are applied in
addition to validating each endpoint graph:

| Pair | Cross-side rule |
|---|---|
| AuthenticationClient / AuthenticationServer | The client's control-plane name must select exactly one auth-clients entry, and its secret must match that entry. Multiple AuthenticationClient nodes may map to the same AuthenticationServer. Secret values are never included in diagnostics. |
| ReverseClient / ReverseServer | The effective reverse-secret-length (default 640) and optional reverse-secret handshake transformation must match. |
| Ping6Client / Ping6Server | Both peers must use the same immutable mode. In ipv6-in-ipv4 mode, the local/peer IPv6 endpoint identifiers must be mirrored. |
| TesterClient / TesterServer | Both peers must use the same stream/packet mode and deterministic chunk-count. When packet-ipv4 is configured, both sides must describe the same request envelope and share worker-affine-flow. Request and response TTLs are directional, so they are not compared; sender-local pacing and stateless-response controls also remain independent. |
| HalfDuplexClient / HalfDuplexServer | The node types are paired; the server associates transport halves at runtime using the generated 17-byte intro and pair ID. No static settings equality is required. |
| SpeedTestClient / SpeedTestServer | The node types are paired. Per-test mode, direction, duration, payload and pacing are supplied by the client's HELLO; server reporting settings remain local. |

PingClient / PingServer are mapped by type only because each peer selects
its own outbound ICMP type and code. TcpConnector / TcpListener and
TcpUdpConnector / TcpUdpListener mappings are optional: they verify the
declared transport node types when explicitly supplied, but do not compare
endpoint-specific addresses, ports or routing-context values. The remaining
type-only mappings are reported as such instead of claiming an unimplemented
protocol-level comparison.

The Reverse pair check does not validate Bridge adjacency or a SniffRouter
reverse detector. The Ping6 check does not inspect packet-chain placement.
These remain separate graph/topology concerns. All checks are non-mutating
Manager-side config comparisons; they do not execute or integration-test any
WaterWall node or binary.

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

## Security and deployment boundary

The returned config artifacts contain the full config documents, including
Encryption passwords and other configured credentials. Keep the response and
downloaded files private. Do not paste real secrets into public issues or logs.

This endpoint does not write any file, contact an endpoint, validate a remote
WaterWall binary, or deploy. Before using an artifact, review both documents and
validate each with the exact WaterWall binary installed on its target host.
Runtime capability detection, staged deployment, backups, health checks and
rollback are still required before remote apply is enabled.
