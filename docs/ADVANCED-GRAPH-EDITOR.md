# Advanced Graph Editor

## Current implementation slice

The Advanced Graph Editor is a two-document authoring workspace for WaterWall \`nodes[]\` graphs. It reads the pinned 96-node catalogue and fetches each node's extracted reference schema on demand.

- Keeps independent Client-role and Server-role graph documents.
- Adds any catalogue node type to either graph.
- Edits known settings through schema-derived controls for strings, numbers, booleans, enums, arrays and objects.
- Supports node reordering, named \`next\` links, node renaming, and automatic updates to known inbound references.
- Provides raw node JSON editing for detailed branch match criteria and any special fields not covered by the visual controls.
- Provides named branch handles for Router/SniffRouter routes, PacketSplitStream `up`/`down`, Bridge pairs, HalfDuplex paths, Reality visitor destinations and protocol fallbacks. A handle can be clicked before choosing a destination node, or used as a drag source; detailed route match criteria remain schema/raw-JSON editable.
- Suggests explicit Client/Server pair mappings from the catalogue's \`paired_node\` metadata; operators can review and edit those mappings.
- Calls the existing in-memory pair compiler, which performs schema, graph, layer-compatibility and declared pair checks before returning two downloadable JSON documents.
- Saves and loads a versioned design bundle. Design files may include credentials and must be treated as secrets.
- Stores multiple independent tunnel drafts in the Manager's private local library, with per-draft name and local endpoint role; list responses omit graph data and credentials.

## Safety boundary

This editor is an authoring and compile-validation tool only. It does not write host Core files, register a Core config, contact a peer Manager, deploy, start, stop or restart a service. Saved library entries are drafts only; they are not active tunnels. The library stores both endpoint graphs in the Manager's owner-only state database. Those graphs may contain passwords or private keys, and Manager state backups are not encrypted.

Manual Sandbox/runtime acceptance is deferred until the remaining product implementation and the temporary/permanent product test phases have finished. The existing backend runtime validator remains in the codebase for that later phase, but its manual buttons are not exposed in the active Builder workflow.

A successful compile means only that the submitted graph structure, extracted schemas, layer contracts and explicitly supplied pair mappings passed the Manager's documented validators. It does not prove that the installed WaterWall binary accepts the graph, nor that the two endpoints can connect or carry application traffic. Do not deploy a config solely on the strength of this compile result.

## Current limitations and next work

- The visual canvas reorders nodes and supports ordinary `next` links plus named-branch connection handles. Special handles support click-to-connect and native drag-to-connect; the click path is covered by browser regression tests. Detailed route match criteria and complex schema structures remain in schema/raw-JSON editors.
- The compile report displays each returned Client/Server connection and registered-branch check with Compatible, Incompatible, Ambiguous or Needs review status, involved node types, input/output contracts, relation edges, graph paths and suggested bridge node types where available.
Independent per-node runtime acceptance remains planned; combined-graph startup observations are not individual node support claims.
- The editor starts with empty endpoint graphs; it does not guess a protocol topology or invent node settings.
- Full runtime acceptance remains in the deferred validation phase.
