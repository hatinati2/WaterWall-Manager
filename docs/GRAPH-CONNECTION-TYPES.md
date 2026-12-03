# WaterWall graph connection types

## Purpose and source of truth

The Tunnel Builder now checks each graph edge against the per-side layer metadata used by WaterWall's own layer solver. The checked-in registry covers all 96 public catalog entries and records the official source path and source kind for every entry.

The implementation snapshot is pinned to:

- WaterWall implementation: commit [`9ed31cd11554fdef73b4198413da3baebc951a83`](https://github.com/radkesvat/WaterWall/commit/9ed31cd11554fdef73b4198413da3baebc951a83)
- Core metadata contract: [`ww/objects/node.h`](https://github.com/radkesvat/WaterWall/blob/9ed31cd11554fdef73b4198413da3baebc951a83/ww/objects/node.h)
- Constraint solver: [`ww/net/node_layer_solver.c`](https://github.com/radkesvat/WaterWall/blob/9ed31cd11554fdef73b4198413da3baebc951a83/ww/net/node_layer_solver.c)
- Layer-changing and packet bridge implementations: the `instance/node.c` and `instance/create.c` files under the corresponding `tunnels/` directories.
- Profile input hints: WaterWall-Docs commit [`1ce8d08171ffc73bb22db2988fb151a757b80e53`](https://github.com/radkesvat/WaterWall-Docs/commit/1ce8d08171ffc73bb22db2988fb151a757b80e53), specifically `HintConnectionIN.mdx` and `HintPacketIN.mdx`.

The runtime source, not a node's name or catalog family label, determines its connection contract. The registry is stored at `catalog/node-layer-contracts.json`.

## Connection model

WaterWall's metadata describes a node's accepted/produced layer and the allowed connection on each side:

- `layer_group`: the node's layer domain.
- `layer_group_prev_node`: what may connect to its previous side.
- `layer_group_next_node`: what may connect to its next side.
- `can_have_prev` and `can_have_next`: whether that side may be linked.

The Manager checks both ends of each directed edge: the source node's `next` contract and the target node's `prev` contract. The same check is applied to Router named targets and PacketSplitStream's `up`/`down` branch references.

The model distinguishes:

| WaterWall layer | Meaning in the Manager |
| --- | --- |
| `kNodeLayer3` | Packet-line / IP packet data |
| `kNodeLayer4Stream` | L4 stream connection |
| `kNodeLayer4Datagram` | L4 datagram connection |
| `kNodeLayer4` | L4 connection that may be stream or datagram |
| `kNodeLayerAnything` | L3 or L4, subject to the node's side constraints |
| `kNodeLayerNone` | No connection is allowed on that side |

An unqualified `kNodeLayer4` is deliberately not narrowed to TCP or UDP. The Manager preserves the source's L4 stream/datagram qualifiers and reports the distinction when it can be resolved.

### Relative side constraints

Some middle nodes declare `kNodeLayerSameAsPrev` / `kNodeLayerSameAsNext`. Their input and output must resolve to the same L3/L4 layer. The validator checks this across both neighboring edges. It does not treat these nodes as conversion bridges.

For `SameAs`, WaterWall's solver applies the relation when both sides exist; chain-head/chain-end legality is evaluated separately. The solver also defines strict `Opposite` relations; the Manager understands the same relation flags and only applies a transition check when both neighboring links are present.

## Bridge guide

A bridge changes the contract across its own two sides. Suggestions below follow the direction of the chain (left to right); they are placement guidance, not a substitute for validating the complete client/server configuration pair.

| Required change | Candidate node(s) | Notes |
| --- | --- | --- |
| L4 stream → L3 packet | `StreamToPackets` | Reads the stream-side packet framing and reconstructs packet-line data. |
| L3 packet → L4 stream | `PacketsToStream` with `settings.protocol: "tcp"`; or `PacketsToConnection` | `PacketsToStream` carries packet boundaries over a stream. `PacketsToConnection` turns packet flows into ordinary TCP/UDP connections. |
| L3 packet → L4 datagram | `PacketsToStream` with `settings.protocol: "udp"`; or `PacketsToConnection` | Choose the PTS protocol to match the next side. PTC exposes connection semantics, not raw packet framing. |
| L4 datagram → L3 packet | `ConnectionToPackets` | Converts datagram/connection input to packet-line output. |
| L4 stream → L4 datagram | `KcpClient`, `QuicClient`, `EnetClient`, `GnsClient`, `UdpOverTcpServer` | These node contracts expose stream on `prev` and datagram on `next`; use the matching peer role/config on the other endpoint. |
| L4 datagram → L4 stream | `KcpServer`, `QuicServer`, `EnetServer`, `GnsServer`, `UdpOverTcpClient` | These expose datagram on `prev` and stream on `next`; verify the matching peer settings and pair. |

#When a source has more than one valid output layer (for example `UdpListener`, which can feed an L3 packet chain or an L4 datagram chain), a mismatch report can show both valid strategies. For a stream-only destination, the datagram route may use a datagram-to-stream transport adapter; the packet route may use `PacketsToConnection` or `PacketsToStream` with `settings.protocol: "tcp"`. The validator intentionally does not choose between these paths without an explicit topology decision.

## Do not confuse these bridges

**`PacketsToStream` and `StreamToPackets`** are the packet-framing pair for carrying IPv4 packets over a normal stream/datagram L4 connection. They preserve packet boundaries using WaterWall's documented IPv4 stream codec. `PacketsToStream.settings.protocol` changes the next-side L4 constraint: `tcp` means stream, `udp` means datagram, and `both` is the default.

**`PacketsToConnection` and `ConnectionToPackets`** bridge IP packets and normal transport connections through the in-process transport stack. They are directional counterparts, not the packet-framing pair. The former accepts packets on `prev` and emits L4 connections on `next`; the latter accepts L4 connections and emits packets on `next`.

**`PacketSplitStream`** is not a layer converter. Its named `up` and `down` branches remain Layer 3 and are checked as packet edges.

## Settings-dependent layer contracts

The registry also records the source files that change node metadata during construction. The validator resolves the following settings before checking an edge:

| Node family | Settings that affect the effective contract |
| --- | --- |
| `EncryptionClient` / `EncryptionServer` | `packet-mode: true` changes the node and both sides to L3. |
| `HeaderClient` | `data: "dest_context->protocol"` or `"line->dest_ctx->protocol"` widens the previous side to generic L4. |
| `HeaderServer` | A numeric `override` uses generic L4 on both sides; a protocol override uses stream on `prev` and generic L4 on `next`; other documented string overrides use stream on both sides. |
| `JunkDatagramSender` | Active generation (nonzero clamped resend count, effective packet maximum after min/max clamping, and nonempty selected-protocol mask) restricts both sides to L3 or L4 datagram while retaining its SameAs relation. |
| `ObfuscatorClient` / `ObfuscatorServer` | `tls_record_header` (or legacy `tls_header`) adds L3 / L4 stream restrictions. |
| `SpeedLimit` | `work-mode: "pause"` restricts the SameAs sides to L3 or L4 stream; `drop` retains the generic base domain. |
| `SpeedTestClient` | `mode: "tcp"` / `"udp"` chooses stream / datagram on `next`. |
| `TesterClient` / `TesterServer` | `packet-mode` changes the node layer to L3; TesterClient also narrows `next` from `dest-context.protocol`; TesterServer cannot have `next` outside packet mode. |
| `Socks5Server` | `connect` / `udp` selects its next-side L4 domain and may narrow `prev` to stream when UDP is disabled. |
| `VlessServer` / `TrojanServer` | `connect` / `udp` selects stream, datagram or generic L4 on `next`. |
| `VmessServer` | `connect`, `udp` and `allowed-security` select the next-side L4 kind. |
| `VmessClient` | The documented security/options matrix selects the previous-side kind. `security: "auto"` is left unknown because its result depends on the crypto provider. |
| `WireGuardServer` | `mode: "packet"` keeps an L3 next side; `mode: "connection"` inserts the documented internal `PacketsToConnection → binding → UserController` pipeline, so its public next side is generic L4. |
| `PacketsToStream` / `UserController` | Their `protocol` / `payload-mode` settings narrow the relevant L4 side(s). |

Every dynamic rule has one or more immutable source paths under the pinned WaterWall commit recorded in `catalog/source-pins.json`. The weekly provenance drift checker tracks these create/settings files as well as each node's base metadata file.

When a dynamic setting is malformed or depends on an external choice that the Manager cannot know (for example VMess `security: "auto"`), the validator reports an unknown/warning result. It does not silently assume compatibility.

## Registered relations between separate branches

The node side metadata is not the entire layer-solver contract. WaterWall also calls
`tunnelchainRegisterLayerRelation` while assembling named branches. The Manager
models the relationships whose two endpoint sides are explicitly named by config:

- **Bridge pairs:** reciprocal `Bridge.settings.pair` nodes must agree on both
  `prev == prev` and `next == next`. The Manager also verifies that the peer
  exists, is another Bridge, and points back to the original node.
- **HalfDuplexClient:** when `settings.upload` and `settings.download` are both
  present, both named branch entries are checked against the node's stream output.
  The two settings replace top-level `next`; the download branch is the primary
  next chain, while the upload branch is linked as a second output.
- **RealityServer:** `settings.destination` is checked against the server's
  previous-side layer relation.
- **TLS / VLESS / VMess / Trojan server fallback:** the first configured fallback
  alias (`fallback-node-name`, `fallback-node`, or `fallback`) is checked against
  the server's previous-side layer relation.
- **HttpProxyServer fallback:** `settings.fallback-node-name` is checked against
  the proxy's previous-side layer relation.

These relations compare the **resolved adjacent edges**, not just the broad
layer masks advertised by the two nodes. For a `prev` relation, the validator
resolves the incoming edge on each node; for a `next` relation, it resolves the
outgoing edge. This catches two individually valid branches that resolve to
different layers. The registered relation itself constrains L3 versus L4; normal
per-edge checks continue to enforce stream/datagram qualifiers. An unqualified
L4 still means stream or datagram. Named fallback/destination branches are also
included in reachability and cycle checks without being treated as an ordinary
`next` field.

**HalfDuplexServer secondary pairing is deliberately reported as unknown.** The
core registers the secondary's previous side against an internal owner tunnel
created by the primary server. That owner is not independently named in JSON.
The Manager validates that `settings.pair` names a primary HalfDuplexServer
(with no `pair` of its own), accepts the secondary's omitted top-level `next`,
and emits a warning rather than guessing that the primary's visible `next`
has the same side contract.

All source paths backing these registered relations are pinned in
`catalog/source-pins.json` and included in upstream drift reporting.

## Runtime-inserted layer adapters

Some nodes insert internal adapters while WaterWall assembles the chain. The
registry preserves the static `node.c` metadata, while the Manager applies
source-backed effective-side overrides when the setting selects a different
pipeline.

In particular, `WireGuardServer` with `settings.mode: "connection"` inserts
`PacketsToConnection`, a user-binding tunnel and `UserController` before the
configured next node. Its effective visible output is therefore Layer 4
connection data, not the Layer 3 packet output used by `mode: "packet"`.
The Manager applies this override only for connection mode. This behavior is
derived from `tunnels/WireGuardServer/instance/chain.c` and
`instance/create.c`, both tracked as dynamic layer-contract sources.

The `PacketsToStream` and `UserController` settings similarly change their
per-side L4 qualifiers during node construction. Their implementation files
are pinned separately from the static node metadata and included in drift
reporting.

## Control nodes

`Control` is a semantic role, not a separate layer group in WaterWall's connection-layer enum. For example, `AuthenticationClient` and `AuthenticationServer` are control-purpose nodes whose implementation contract is still L4 stream. The registry records that semantic role separately and does not invent a fifth transport layer.

`UserController` is a data-path middle node. Its layer remains L4; when `settings.payload-mode` is `stream` or `datagram`, the implementation narrows both sides to that qualifier. `dest_context->protocol` leaves the L4 type generic.

## Validator and UI behavior

- A proven disjoint layer or L4 payload-kind contract is an error.
- A fully compatible edge is shown as compatible.
- A node with no source-pinned contract remains usable but produces an unknown/warning result.
- `HintConnectionIN` and `HintPacketIN` are documented profile placeholders, not runnable input nodes. They are reported as requiring replacement by a concrete input.
- For an L4/L3 or stream/datagram mismatch, the UI names candidate intermediary nodes and, where needed, the `PacketsToStream.settings.protocol` value.
- A relative-layer mismatch through a transparent middle node is reported against that node, with a bridge suggestion when the source metadata gives an unambiguous option.

The Manager does not run WaterWall or claim installed-build support from these source snapshots. A successful graph check remains a documentation/source-level check; validate a complete configuration against the exact installed WaterWall build before deployment. No node runtime or integration test is part of this feature.

## Coverage

Backend unit tests cover L3/L4 bridges, stream/datagram adapters in both directions, dynamic PTS and UserController settings, relative same-layer constraints, control-role separation, profile placeholders and unknown custom nodes. Playwright verifies that the Tunnel Builder displays a concrete `StreamToPackets` recommendation for an incompatible `TcpListener → TunDevice` edge.
