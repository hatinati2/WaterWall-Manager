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
- Generates in-memory artifacts only. Manual runtime acceptance is deferred until after product implementation and the temporary/permanent product test phases.
- Imports and exports a versioned design JSON file. A design file may contain credentials, so it must be handled as a secret.
- Exports and imports the complete advanced Client/Server design as a copy/paste code. The transfer includes both graphs, endpoint IDs/labels and explicit node-pair mappings, then re-runs graph/schema/pair compilation on the receiving Manager before loading it into the editor.
- The advanced code is a separate format (`WWM-ADVANCED1:`); it does not change or replace the legacy Client-only `WWM1:` format.

## Current linear composer module set

Easy mode currently offers EncryptionClient, HeaderClient, MuxClient, and ObfuscatorClient.

Advanced mode also offers TlsClient and RealityClient. In every case the matching Server node is selected automatically from the source-pinned Client/Server mapping. The Server-side nodes are placed in reverse chain order.

The full catalogue remains visible through the module catalogue API. Pairs marked advanced-graph-only are not inserted into this TCP chain. This includes node pairs whose placement needs a datagram/packet carrier, dedicated endpoints, Router branches, control chains, or multipath structure. Listing a schema is not a claim that a given pair can be composed by this linear builder.

## Runtime support remains a later release gate

The catalogue reports extracted reference schemas, not proof that an installed WaterWall executable supports every documented node. Runtime acceptance remains necessary before a configuration is considered production-ready, but manual Sandbox execution is intentionally postponed until the product implementation and the temporary/permanent product test phases are complete.

The active Builder UI therefore does not expose a manual Sandbox test button during this implementation phase. The backend runtime validator remains available for the later acceptance phase. A schema/graph/pair compile result is not runtime evidence and must not be presented as production approval.

## API

- GET /api/builder/modules — schema-backed paired-node catalogue, with composition and runtime-gate metadata.
- POST /api/build/modular — accepts endpoint settings and an ordered array of client_type, client_settings, and server_settings; generates both graphs in memory and compiles them through the shared validator/compiler.
- POST /api/runtime/validate-pair — existing isolated startup validation endpoint; accepts client_config and server_config.

The modular build endpoint does not write files or register configs.

## Next stages

1. Versioned per-node capability evidence tied to the exact installed Core build, rather than a global assumption based on documentation.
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
