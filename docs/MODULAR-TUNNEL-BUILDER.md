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
- Can run the existing isolated startup test against the Manager-owned Core binary on the current panel.
- Imports and exports a versioned design JSON file. A design file may contain credentials, so it must be handled as a secret.

## Current linear composer module set

Easy mode currently offers EncryptionClient, HeaderClient, MuxClient, and ObfuscatorClient.

Advanced mode also offers TlsClient and RealityClient. In every case the matching Server node is selected automatically from the source-pinned Client/Server mapping. The Server-side nodes are placed in reverse chain order.

The full catalogue remains visible through the module catalogue API. Pairs marked advanced-graph-only are not inserted into this TCP chain. This includes node pairs whose placement needs a datagram/packet carrier, dedicated endpoints, Router branches, control chains, or multipath structure. Listing a schema is not a claim that a given pair can be composed by this linear builder.

## Runtime support is a separate gate

The catalogue currently reports extracted reference schemas, not proof that the currently installed WaterWall executable contains or supports every documented node. The exact installed build must be probed.

The **Test with this panel's Core** action sends both generated graphs to the existing isolated runtime validator. A passing result means the tested graphs reached the WaterWall startup marker in a fresh networkless sandbox on this Manager's one installed Core build. It does not prove:
- connectivity between the Client and Server VPSs;
- that the other VPS runs the same Core version or supports the same nodes;
- firewall, public reachability, DNS, or host port availability;
- end-to-end application traffic.

Run the test independently on each endpoint before considering a future deployment workflow. The current action is validation only.

## API

- GET /api/builder/modules — schema-backed paired-node catalogue, with composition and runtime-gate metadata.
- POST /api/build/modular — accepts endpoint settings and an ordered array of client_type, client_settings, and server_settings; generates both graphs in memory and compiles them through the shared validator/compiler.
- POST /api/runtime/validate-pair — existing isolated startup validation endpoint; accepts client_config and server_config.

The modular build endpoint does not write files or register configs.

## Next stages

1. A visual/advanced graph editor for all node families, including explicit UDP/datagram/packet carriers, TUN/raw-socket nodes, Router branches and multipath structures.
2. Versioned per-node capability evidence tied to the exact installed Core build, rather than a global assumption based on documentation.
3. Securely transferable two-endpoint design bundles, with clear secret handling and a staged import/validation path.
4. Saved profiles and reviewed deployment integration, with explicit dry-run and rollback gates.

These stages must preserve the stable WWM1 flow until the new paths are separately validated.
