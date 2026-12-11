# Modular Tunnel Builder

## Status

The first implementation is a schema-backed, two-endpoint composer for **linear TCP stream chains**. It lives alongside the existing Quick two-panel tunnel wizard. It does not replace or migrate the existing WWM1 workflow and does not start, register, deploy, or modify a WaterWall Core service.

## What it does

- Reads the checked-in node catalogue and extracted JSON Schemas.
- Lists the documented Client/Server node pairs and marks the composition class of each pair.
- Builds a Client graph from a local TcpListener, the selected Client modules in the order chosen by the operator, and a TcpConnector to the remote Server.
- Builds the matching Server graph with the paired Server modules in reverse order, between its TcpListener and the final local-service TcpConnector.
- Runs the existing graph and Client/Server pair validators, then the existing in-memory config compiler.
- Returns the two config documents for review/download only.
- After a successful compile, the operator can save the complete pair as a draft in this Manager's private tunnel library, choosing whether this Manager owns the Client or Server endpoint. The exact same design and draft name can then be loaded and saved on the opposite Manager with its complementary local role, ready for the separate Multi-Tunnel Deployment prepare workflow.
- Private draft saving stores the full paired design (including shared credentials) in the Manager-owned state database only. It does not write Core config files, register a tunnel, contact a peer Manager, start or stop Core, or change firewall rules.
- Generates in-memory artifacts only. Manual runtime acceptance is deferred until after product implementation and the temporary/permanent product test phases.
- Imports and exports a versioned design JSON file. A design file may contain credentials, so it must be handled as a secret.
- Exports and imports the complete advanced Client/Server design as a copy/paste code. The transfer includes both graphs, endpoint IDs/labels and explicit node-pair mappings, then re-runs graph/schema/pair compilation on the receiving Manager before loading it into the editor.
- The advanced code is a separate format (`WWM-ADVANCED1:`); it does not change or replace the legacy Client-only `WWM1:` format.
- In the Advanced Graph Editor, an explicitly saved design draft can be registered as one local endpoint in this Manager's Core. The Builder recompiles both graphs and pair mappings, then stores only the graph for the Manager's selected local role. Registration, per-tunnel removal and whole-generation rollback require the local Core service to be stopped and never start it automatically.
- The local Core can hold up to 32 registered tunnel graphs with hash-bound manifest entries and up to eight whole-generation rollback snapshots. This local lifecycle does not deploy to or contact the peer Manager; coordinated multi-tunnel deployment remains planned.
- Advanced node settings use recursive schema forms for nested objects, arrays and arrays of objects (including WireGuard peer entries). Optional objects and lists can be added/removed in place; schema ranges, choices and required child fields are shown.
- After pair compilation, the Builder shows per-endpoint connection/layer diagnostics, with Compatible, Incompatible, Ambiguous and Needs review states, edge context, source paths and suggested bridge node types where available.
- Simple `oneOf` alternatives use a type-aware form: enum presets versus pattern-constrained custom strings, numeric scalar versus two-number range, and explicit boolean alternatives. More complex or ambiguous unions retain the JSON editor fallback so no structure is silently rewritten.
- Conditional forms cover MuxClient modes, HeaderClient modes, nested TLS fragment settings, SOCKS5 alternative targets and credential aliases, and HTTP Proxy body-mode/content-length/HEAD constraints. Existing values made invalid by a mode change are preserved and shown with an explicit remove or set action.

## Current linear composer module set

Easy mode currently offers EncryptionClient, HeaderClient, MuxClient, and ObfuscatorClient.

Advanced mode also offers TlsClient and RealityClient. In every case the matching Server node is selected automatically from the source-pinned Client/Server mapping. The Server-side nodes are placed in reverse chain order.

The full catalogue remains visible through the module catalogue API. Pairs marked advanced-graph-only are not inserted into this TCP chain. This includes node pairs whose placement needs a datagram/packet carrier, dedicated endpoints, Router branches, control chains, or multipath structure. Listing a schema is not a claim that a given pair can be composed by this linear builder.

## Runtime support and isolated startup evidence

The catalogue reports extracted reference schemas, not proof that an installed WaterWall executable supports every documented node. Exact-build runtime acceptance remains necessary before a configuration is considered production-ready.

After both graphs pass structural and pair compilation, the Advanced Graph Editor offers a **manual** isolated startup check through `POST /api/runtime/validate-pair`. It runs each submitted graph in a separate, networkless bubblewrap sandbox using this Manager's own installed Core build and reports that build's SHA-256 fingerprint. The action is never run automatically. It does not register configs, write Core files, start/stop the live service, contact the peer Manager, or modify firewall and port settings.

The report's node-type entries only say that a type appeared in a combined graph that reached the startup window. They explicitly remain `independently_validated: false`; they are not per-node tests or general support guarantees. Each run with a stable Core fingerprint is also written to that Manager's private, bounded runtime-evidence history. The history is filtered by exact Core SHA-256, retains sanitized node-type observations only, expires after 90 days and is capped at 500 records. It never stores endpoint configs, credentials, addresses or raw Core output. The check cannot prove peer connectivity, public listener binding, host firewall access, host port availability, TUN/device support or end-to-end data transfer. Run the same check on each Manager to inspect that Manager's local Core build. Structural compilation alone is not runtime evidence, and a passed startup window is not production approval.

## API

- GET /api/builder/modules — schema-backed paired-node catalogue, with composition and runtime-gate metadata.
- POST /api/build/modular — accepts endpoint settings and an ordered array of client_type, client_settings, and server_settings; generates both graphs in memory and compiles them through the shared validator/compiler.
- POST /api/runtime/validate-pair — manually invoked isolated startup validation; accepts client_config and server_config and records sanitized results when a stable Core fingerprint is available.
- GET /api/runtime/evidence — lists recent build-bound observations; accepts an optional `binary_sha256` filter and a bounded limit.

The modular build endpoint does not write files or register configs.


## Schema oneOf alternatives

For unambiguous scalar alternatives, the Advanced Graph Editor provides a type selector rather than a raw JSON editor. This includes preset-versus-pattern string fields such as TLS session cache settings, and numeric-versus-two-bound range fields such as TLS 1.3 record-shaping padding/delay. The editor preserves the selected JSON value shape (string, number, or two-item array); the server's schema and semantic validators remain authoritative. Complex unions that cannot be represented without guessing continue to use the JSON editor.

## Recursive node settings editor

The Advanced Graph Editor renders schema-described nested objects and arrays as structured controls instead of requiring a raw JSON block for every compound value. Arrays of objects expose add/remove item controls and the child fields declared by the node schema. Tuple arrays use their `prefixItems` definitions. Optional compound values remain absent until the user adds them; required object children are initialized with empty schema-shaped values where possible. Ambiguous union values that cannot be represented safely by one unambiguous form remain editable as JSON. Server-side schema, graph and pair validation remains authoritative.


## Next stages

1. Independent per-node validation and a persistent, versioned evidence history keyed by each Manager's exact Core SHA-256 fingerprint. The current combined-graph observations are deliberately not independent support claims.
2. Reviewed deployment integration, with explicit dry-run and rollback gates; the current code-transfer and saved-library operations remain draft-only and must not register or start Core.

These stages must preserve the stable WWM1 flow until the new paths are separately validated.

## Full advanced design transfer

The Advanced Graph Editor exports a complete design through `POST /api/tunnel-bundle/advanced/export` and imports it through `POST /api/tunnel-bundle/advanced/import`.

- The `WWM-ADVANCED1:` code contains the Client graph, Server graph, both endpoint identities/labels and explicit node-pair mappings.
- Export is refused unless the shared compiler confirms both endpoint graphs and the declared pairs.
- Import verifies the prefix, strict Base64URL envelope, duplicate-key-free JSON, format version, timestamp, SHA-256 checksum and bounded design structure, then runs the same graph/schema/pair compiler again.
- Import loads the design into the editor only. It does not save to the private library, write Core files, register a Core config, contact a peer Manager, deploy, or start/stop a service.
- The checksum detects accidental transfer damage; it is not encryption, sender authentication or a digital signature. The code can contain passwords, private keys and shared secrets from both endpoints. Treat the entire code as a secret and send it only through a private channel to the intended recipient.
- The full advanced code format is independent of the legacy Client-only `WWM1:` workflow. Neither format replaces the other.
