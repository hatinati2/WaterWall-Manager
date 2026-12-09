# Advanced Graph Editor

## Current implementation slice

The Advanced Graph Editor is a two-document authoring workspace for WaterWall \`nodes[]\` graphs. It reads the pinned 96-node catalogue and fetches each node's extracted reference schema on demand.

- Keeps independent Client-role and Server-role graph documents.
- Adds any catalogue node type to either graph.
- Edits known settings through schema-derived controls for strings, numbers, booleans, enums, arrays and objects.
- Supports node reordering, named \`next\` links, node renaming, and automatic updates to known inbound references.
- Provides raw node JSON editing for detailed branch match criteria and any special fields not covered by the visual controls.
- Supports drag-to-connect handles for ordinary `next` edges, Router/SniffRouter route targets, PacketSplitStream `up`/`down` branches and Bridge pairs. HalfDuplex, Reality visitor and protocol fallback references also expose dedicated draggable handles.
- Suggests explicit Client/Server pair mappings from the catalogue's \`paired_node\` metadata; operators can review and edit those mappings.
- Calls the existing in-memory pair compiler, which performs schema, graph, layer-compatibility and declared pair checks before returning two downloadable JSON documents.
- Saves and loads a versioned design bundle. Design files may include credentials and must be treated as secrets.
- Stores multiple independent tunnel drafts in the Manager's private local library, with per-draft name and local endpoint role; list responses omit graph data and credentials.

## Safety boundary

This editor is an authoring and compile-validation tool only. It does not write host Core files, register a Core config, contact a peer Manager, deploy, start, stop or restart a service. Saved library entries are drafts only; they are not active tunnels. The library stores both endpoint graphs in the Manager's owner-only state database. Those graphs may contain passwords or private keys, and Manager state backups are not encrypted.

Manual Sandbox/runtime acceptance is deferred until the remaining product implementation and the temporary/permanent product test phases have finished. The existing backend runtime validator remains in the codebase for that later phase, but its manual buttons are not exposed in the active Builder workflow.

A successful compile means only that the submitted graph structure, extracted schemas, layer contracts and explicitly supplied pair mappings passed the Manager's documented validators. It does not prove that the installed WaterWall binary accepts the graph, nor that the two endpoints can connect or carry application traffic. Do not deploy a config solely on the strength of this compile result.

## Current limitations and next work

- The visual canvas reorders nodes and supports drag-to-connect for ordinary and supported special references. Detailed Router/SniffRouter match criteria and other complex schema structures remain in the schema/raw-JSON editors.
- Rich per-edge compatibility diagnostics for special references remain planned.
- The next UI slice should add visual branch/edge handles, per-family connection controls, and clearer graph-level compatibility diagnostics.
- The editor starts with empty endpoint graphs; it does not guess a protocol topology or invent node settings.
- Full runtime acceptance remains in the deferred validation phase.
