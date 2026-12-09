import { useEffect, useMemo, useRef, useState, type DragEvent } from "react";
import {
  AlertCircle, ArrowDown, ArrowUp, Cable, CheckCircle2, Download, FileUp, GitBranch,
  Plus, RefreshCw, Save, Trash2, Wrench, XCircle,
} from "lucide-react";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type JsonObject = Record<string, unknown>;
type SchemaField = {
  type?: string;
  description?: string;
  default?: unknown;
  enum?: unknown[];
  oneOf?: SchemaField[];
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  format?: string;
  properties?: Record<string, SchemaField>;
  required?: string[];
  items?: SchemaField;
  "x-waterwall-defaults"?: Record<string, unknown>;
};
type NodeSchema = { properties?: Record<string, SchemaField>; required?: string[] };
type CatalogNode = {
  type: string;
  family: string;
  paired_node?: string | null;
  description: string;
  common_placement: string;
  documentation_url: string;
  schema_status?: string;
  runtime_support?: string;
};
type NodeCatalog = { items: CatalogNode[]; total: number };
type GraphNode = {
  name: string;
  type: string;
  settings: JsonObject;
  next?: string;
  [key: string]: unknown;
};
type GraphConfig = {
  name: string;
  author: string;
  "config-version": number;
  "core-minimum-version": number;
  nodes: GraphNode[];
};
type PairMapping = { client_node: string; server_node: string };
type SavedTunnelSummary = {
  tunnel_id: string;
  name: string;
  local_role: "client" | "server";
  status: "draft";
  client_node_count: number;
  server_node_count: number;
  created_at: number;
  updated_at: number;
};
type SavedTunnelRecord = SavedTunnelSummary & { design: {
  format: "WWM-ADVANCED-GRAPH";
  version: 1;
  endpoints: {
    client: { id: string; label: string };
    server: { id: string; label: string };
  };
  client_config: GraphConfig;
  server_config: GraphConfig;
  pairs: PairMapping[];
} };
type RegisteredCoreTunnel = {
  tunnel_id: string;
  name: string;
  role: "client" | "server";
  node_count: number;
  status: "registered" | "registered-legacy";
};
type RegisteredCoreTunnelList = {
  mode: "empty" | "single" | "multi";
  generation_id?: string;
  items: RegisteredCoreTunnel[];
  total: number;
  previous_generation_available?: boolean;
};
type CompileArtifact = { file_name: string; sha256: string; config: GraphConfig };
type CompileResult = {
  compiled: boolean;
  message: string;
  errors: Array<{ path: string; message: string }>;
  warnings: Array<{ path: string; message: string }>;
  artifacts: { client: CompileArtifact; server: CompileArtifact } | null;
  pair_manifest: Array<{ client_node: string; server_node: string; client_type: string; server_type: string }>;
  validation?: { valid?: boolean; client?: { node_count?: number }; server?: { node_count?: number } };
  runtime_validation_required?: boolean;
};

const emptyGraph = (name: string): GraphConfig => ({
  name,
  author: "waterwall-manager",
  "config-version": 1,
  "core-minimum-version": 0,
  nodes: [],
});

const referenceKeys = new Set([
  "target", "up", "down", "upload", "download", "pair", "destination",
  "fallback-node-name", "fallback-node", "fallback",
]);

function rewriteReferences(value: unknown, oldName: string, newName: string, key = ""): unknown {
  if (typeof value === "string") return referenceKeys.has(key) && value === oldName ? newName : value;
  if (Array.isArray(value)) return value.map((item) => rewriteReferences(item, oldName, newName));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value as JsonObject).map(([childKey, child]) => [
      childKey, rewriteReferences(child, oldName, newName, childKey),
    ]));
  }
  return value;
}

function defaultSettings(schema: NodeSchema | null): JsonObject {
  const section = schema?.properties?.settings;
  const fields = section?.properties ?? {};
  const required = new Set(section?.required ?? []);
  const values: JsonObject = {};
  for (const [name, field] of Object.entries(fields)) {
    const declared = field.default;
    const vendor = field["x-waterwall-defaults"];
    const fallback = vendor?.normal_lines ?? vendor?.default;
    const value = declared !== undefined ? declared : fallback;
    if (value !== undefined) values[name] = value;
    else if (required.has(name)) {
      const fieldType = field.type ?? field.oneOf?.find((item) => item.type)?.type;
      if (fieldType === "string") values[name] = "";
      else if (fieldType === "boolean") values[name] = false;
    }
  }
  return values;
}

function fieldEnum(field: SchemaField): unknown[] {
  if (field.enum) return field.enum;
  return (field.oneOf ?? []).flatMap((item) => item.enum ?? []);
}

function fieldType(field: SchemaField): string {
  return field.type ?? field.oneOf?.find((item) => item.type)?.type ?? "string";
}

function makeNodeName(type: string, nodes: GraphNode[]): string {
  const stem = type.replace(/([a-z0-9])([A-Z])/g, "$1-$2").toLowerCase().replace(/[^a-z0-9]+/g, "-");
  let suffix = 1;
  let candidate = stem;
  const existing = new Set(nodes.map((node) => node.name));
  while (existing.has(candidate)) {
    suffix += 1;
    candidate = stem + "-" + suffix;
  }
  return candidate;
}

function validGraphConfig(value: unknown): value is GraphConfig {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  return typeof item.name === "string" && Array.isArray(item.nodes);
}

function saveText(fileName: string, value: unknown): void {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function JsonValueEditor({
  value, onChange,
}: {
  value: unknown;
  onChange: (value: unknown) => void;
}) {
  const [text, setText] = useState(value === undefined ? "" : JSON.stringify(value, null, 2));
  const [error, setError] = useState("");
  useEffect(() => {
    setText(value === undefined ? "" : JSON.stringify(value, null, 2));
    setError("");
  }, [value]);
  function apply() {
    try {
      onChange(text.trim() === "" ? undefined : JSON.parse(text));
      setError("");
    } catch {
      setError("Enter valid JSON before applying this value.");
    }
  }
  return (
    <div className="advanced-graph-json-value">
      <textarea rows={4} value={text} onChange={(event) => setText(event.target.value)} spellCheck={false} />
      <button type="button" className="advanced-graph-small-button" onClick={apply}>Apply JSON value</button>
      {error && <small className="advanced-graph-error-text">{error}</small>}
    </div>
  );
}

function SchemaFieldEditor({
  name, field, required, value, onChange,
}: {
  name: string;
  field: SchemaField;
  required: boolean;
  value: unknown;
  onChange: (value: unknown) => void;
}) {
  const choices = fieldEnum(field);
  const type = fieldType(field);
  const complex = type === "object" || type === "array" || (!field.type && choices.length === 0);
  const password = /(password|secret|private.?key|token)/i.test(name);
  return (
    <label className="advanced-graph-field">
      <span>{name}{required ? " *" : ""}</span>
      {choices.length > 0 ? (
        <select
          value={value === undefined ? "" : JSON.stringify(value)}
          onChange={(event) => onChange(event.target.value === "" ? undefined : JSON.parse(event.target.value) as unknown)}
        >
          <option value="">Unset</option>
          {choices.map((choice, index) => (
            <option value={JSON.stringify(choice)} key={index}>{String(choice)}</option>
          ))}
        </select>
      ) : type === "boolean" ? (
        <input type="checkbox" checked={value === true} onChange={(event) => onChange(event.target.checked)} />
      ) : type === "integer" || type === "number" ? (
        <input
          type="number"
          value={typeof value === "number" ? String(value) : ""}
          min={field.minimum}
          max={field.maximum}
          step={type === "integer" ? 1 : "any"}
          onChange={(event) => onChange(event.target.value === "" ? undefined : Number(event.target.value))}
        />
      ) : complex ? (
        <JsonValueEditor value={value} onChange={onChange} />
      ) : (
        <input
          type={password ? "password" : "text"}
          value={typeof value === "string" ? value : value === undefined ? "" : String(value)}
          minLength={field.minLength}
          maxLength={field.maxLength}
          onChange={(event) => onChange(event.target.value === "" ? undefined : event.target.value)}
        />
      )}
      {field.description && <small>{field.description}</small>}
      {field.minimum !== undefined || field.maximum !== undefined ? (
        <small>Allowed range: {field.minimum ?? "no minimum"} – {field.maximum ?? "no maximum"}</small>
      ) : null}
    </label>
  );
}

function NodeRawEditor({
  node, onApply,
}: {
  node: GraphNode;
  onApply: (node: GraphNode) => void;
}) {
  const [raw, setRaw] = useState(JSON.stringify(node, null, 2));
  const [error, setError] = useState("");
  useEffect(() => {
    setRaw(JSON.stringify(node, null, 2));
    setError("");
  }, [node]);
  function apply() {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Node must be a JSON object.");
      }
      const candidate = parsed as Record<string, unknown>;
      if (typeof candidate.name !== "string" || !candidate.name.trim()) {
        throw new Error("Node name is required.");
      }
      if (typeof candidate.type !== "string" || !candidate.type.trim()) {
        throw new Error("Node type is required.");
      }
      if (candidate.settings === undefined) candidate.settings = {};
      if (!candidate.settings || typeof candidate.settings !== "object" || Array.isArray(candidate.settings)) {
        throw new Error("Node settings must be a JSON object.");
      }
      onApply(candidate as GraphNode);
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Invalid node JSON.");
    }
  }
  return (
    <details className="advanced-graph-raw-editor">
      <summary>Raw node JSON · advanced references and branches</summary>
      <textarea rows={10} value={raw} onChange={(event) => setRaw(event.target.value)} spellCheck={false} />
      <div className="advanced-graph-inline-actions">
        <button type="button" className="advanced-graph-small-button" onClick={apply}>Apply node JSON</button>
        {error && <small className="advanced-graph-error-text">{error}</small>}
      </div>
    </details>
  );
}


function ReferenceSelect({
  label, value, options, onChange, help,
}: {
  label: string;
  value: unknown;
  options: GraphNode[];
  onChange: (value: string) => void;
  help?: string;
}) {
  return (
    <label className="advanced-graph-field">
      <span>{label}</span>
      <select value={typeof value === "string" ? value : ""} onChange={(event) => onChange(event.target.value)}>
        <option value="">Choose target node</option>
        {options.map((option) => (
          <option value={option.name} key={option.name}>{option.name} · {option.type}</option>
        ))}
      </select>
      {help && <small>{help}</small>}
    </label>
  );
}

function NamedReferenceEditor({
  node, nodes, onChange,
}: {
  node: GraphNode;
  nodes: GraphNode[];
  onChange: (settings: JsonObject) => void;
}) {
  const settings = node.settings;
  const allTargets = nodes.filter((item) => item.name !== node.name);
  const bridgeTargets = nodes.filter((item) => item.type === "Bridge" && item.name !== node.name);
  const update = (patch: JsonObject, remove: string[] = []) => {
    const next = { ...settings };
    for (const key of remove) delete next[key];
    Object.assign(next, patch);
    onChange(next);
  };
  const setReference = (field: string, value: string, aliases: string[] = []) => {
    update(value ? { [field]: value } : {}, value ? aliases : [field, ...aliases]);
  };

  const routeList = node.type === "Router"
    ? (Array.isArray(settings.rules) ? settings.rules : [])
    : node.type === "SniffRouter"
      ? (Array.isArray(settings.routes) ? settings.routes : [])
      : [];
  const routeField = node.type === "Router" ? "rules" : "routes";

  function patchRoute(index: number, patch: JsonObject) {
    const next = [...routeList];
    const current = next[index] && typeof next[index] === "object" && !Array.isArray(next[index])
      ? next[index] as JsonObject : {};
    next[index] = { ...current, ...patch };
    update({ [routeField]: next });
  }

  function deleteRoute(index: number) {
    update({ [routeField]: routeList.filter((_, itemIndex) => itemIndex !== index) });
  }

  function replaceRouteCriteria(index: number, criteria: JsonObject) {
    const next = [...routeList];
    const current = next[index] && typeof next[index] === "object" && !Array.isArray(next[index])
      ? next[index] as JsonObject : {};
    const targetKey = node.type === "Router" ? "target" : (typeof current.next === "string" ? "next" : "target");
    const targetValue = current[targetKey] ?? current.target ?? current.next ?? "";
    next[index] = { ...criteria, [targetKey]: targetValue };
    update({ [routeField]: next });
  }

  if (node.type === "Router" || node.type === "SniffRouter") {
    const isRouter = node.type === "Router";
    return (
      <section className="advanced-graph-reference-editor">
        <div className="advanced-graph-editor-head">
          <div>
            <h4>{isRouter ? "Router branches" : "SniffRouter routes"}</h4>
            <span>Each rule can direct traffic to a different named node</span>
          </div>
          <button type="button" className="advanced-graph-small-button" onClick={() => update({
            [routeField]: [...routeList, isRouter ? { target: "" } : { next: "" }],
          })}><Plus size={13} /> Add {isRouter ? "rule" : "route"}</button>
        </div>
        {routeList.length === 0 && (
          <p className="advanced-graph-hint">No explicit branches yet. The top-level next link remains the default route. Add a rule/route to define a named branch.</p>
        )}
        {routeList.map((raw, index) => {
          const item = raw && typeof raw === "object" && !Array.isArray(raw) ? raw as JsonObject : {};
          const targetField = isRouter ? "target" : (typeof item.next === "string" ? "next" : "target");
          const criteria = Object.fromEntries(Object.entries(item).filter(([key]) => key !== "target" && key !== "next"));
          return (
            <div className="advanced-graph-reference-card" key={node.name + "-" + routeField + "-" + index}>
              <div className="advanced-graph-reference-card-head">
                <strong>{isRouter ? "Rule " + (index + 1) : "Route " + (index + 1)}</strong>
                <button type="button" className="advanced-graph-small-button danger" onClick={() => deleteRoute(index)}><Trash2 size={12} /> Remove</button>
              </div>
              <ReferenceSelect
                label={isRouter ? "Router rule " + (index + 1) + " target" : "SniffRouter route " + (index + 1) + " target"}
                value={item.target ?? item.next}
                options={allTargets}
                onChange={(value) => patchRoute(index, isRouter ? { target: value } : { next: value })}
                help="Choose the node that receives traffic matching this rule."
              />
              <details className="advanced-graph-condition-editor">
                <summary>{isRouter ? "Match conditions JSON" : "Domain and detection JSON"}</summary>
                <p className="advanced-graph-hint">
                  {isRouter
                    ? "Router rules require at least one match condition in addition to target. Conditions are AND-combined within a rule; rules are evaluated in order."
                    : "SniffRouter routes need domains/domain or detection: reverse, in addition to a target."}
                </p>
                <JsonValueEditor
                  value={criteria}
                  onChange={(value) => {
                    const nextCriteria = value && typeof value === "object" && !Array.isArray(value)
                      ? value as JsonObject : {};
                    replaceRouteCriteria(index, nextCriteria);
                  }}
                />
              </details>
            </div>
          );
        })}
        <p className="advanced-graph-hint">Branch destinations are references inside this same endpoint graph. The compiler checks that referenced nodes exist and that documented connection rules are satisfied.</p>
      </section>
    );
  }

  if (node.type === "PacketSplitStream") {
    return (
      <section className="advanced-graph-reference-editor">
        <h4>PacketSplitStream branches</h4>
        <div className="advanced-graph-reference-grid">
          <ReferenceSelect label="Upload / upstream branch (up)" value={settings.up} options={allTargets.filter((item) => item.name !== settings.down)}
            onChange={(value) => setReference("up", value)} />
          <ReferenceSelect label="Return / downstream branch (down)" value={settings.down} options={allTargets.filter((item) => item.name !== settings.up)}
            onChange={(value) => setReference("down", value)} />
        </div>
        <p className="advanced-graph-hint">Both targets must be different nodes, exist in this graph, and must not already be bound by another predecessor. PacketSplitStream has no ordinary next link.</p>
      </section>
    );
  }

  if (node.type === "Bridge") {
    return (
      <section className="advanced-graph-reference-editor">
        <h4>Bridge pair</h4>
        <ReferenceSelect label="Paired Bridge node" value={settings.pair} options={bridgeTargets}
          onChange={(value) => setReference("pair", value)}
          help="Only another Bridge node in this same endpoint config can be selected." />
      </section>
    );
  }

  if (node.type === "HalfDuplexClient") {
    return (
      <section className="advanced-graph-reference-editor">
        <h4>Half-duplex transport branches</h4>
        <div className="advanced-graph-reference-grid">
          <ReferenceSelect label="Upload branch entry" value={settings.upload} options={allTargets}
            onChange={(value) => setReference("upload", value)} />
          <ReferenceSelect label="Download branch entry" value={settings.download} options={allTargets}
            onChange={(value) => setReference("download", value)} />
        </div>
        <p className="advanced-graph-hint">Both named transport paths are required and are independent of the usual next link.</p>
      </section>
    );
  }

  if (node.type === "RealityServer") {
    return (
      <section className="advanced-graph-reference-editor">
        <h4>Reality visitor destination</h4>
        <ReferenceSelect label="Destination visitor target" value={settings.destination} options={allTargets}
          onChange={(value) => setReference("destination", value)}
          help="This is the visitor-target branch; it is separate from the protected next branch." />
      </section>
    );
  }

  const fallbackTypes = new Set(["TlsServer", "VlessServer", "VmessServer", "TrojanServer", "HttpProxyServer"]);
  if (fallbackTypes.has(node.type)) {
    const aliases = ["fallback-node-name", "fallback-node", "fallback"];
    const value = aliases.map((key) => settings[key]).find((item) => typeof item === "string") ?? "";
    return (
      <section className="advanced-graph-reference-editor">
        <h4>Fallback branch</h4>
        <ReferenceSelect label="Optional fallback target" value={value} options={allTargets}
          onChange={(target) => setReference("fallback-node-name", target, aliases.filter((key) => key !== "fallback-node-name"))}
          help="The editor writes the canonical fallback-node-name field and removes legacy aliases so only one fallback selector is set." />
      </section>
    );
  }

  return null;
}

export default function AdvancedGraphEditor({ apiFetch }: { apiFetch: ApiFetch }) {
  const [catalog, setCatalog] = useState<NodeCatalog | null>(null);
  const [catalogError, setCatalogError] = useState("");
  const [loadingCatalog, setLoadingCatalog] = useState(true);
  const [schemaCache, setSchemaCache] = useState<Record<string, NodeSchema>>({});
  const schemaCacheRef = useRef<Record<string, NodeSchema>>({});
  const [loadingSchema, setLoadingSchema] = useState("");
  const [familyFilter, setFamilyFilter] = useState("all");
  const [nodeSearch, setNodeSearch] = useState("");
  const [selectedNodeType, setSelectedNodeType] = useState("TcpListener");
  const [side, setSide] = useState<"client" | "server">("client");
  const [clientGraph, setClientGraph] = useState<GraphConfig>(() => emptyGraph("waterwall-client"));
  const [serverGraph, setServerGraph] = useState<GraphConfig>(() => emptyGraph("waterwall-server"));
  const [selectedNames, setSelectedNames] = useState({ client: "", server: "" });
  const [pairs, setPairs] = useState<PairMapping[]>([]);
  const [clientEndpointId, setClientEndpointId] = useState("client-edge");
  const [clientEndpointLabel, setClientEndpointLabel] = useState("Client endpoint");
  const [serverEndpointId, setServerEndpointId] = useState("server-edge");
  const [serverEndpointLabel, setServerEndpointLabel] = useState("Server endpoint");
  const [compiling, setCompiling] = useState(false);
  const [compileResult, setCompileResult] = useState<CompileResult | null>(null);
  const [compileError, setCompileError] = useState("");
  const [fileError, setFileError] = useState("");
  const [fileMessage, setFileMessage] = useState("");
  const [savedTunnels, setSavedTunnels] = useState<SavedTunnelSummary[]>([]);
  const [savedTunnelId, setSavedTunnelId] = useState("");
  const [savedTunnelName, setSavedTunnelName] = useState("");
  const [savedLocalRole, setSavedLocalRole] = useState<"client" | "server">("client");
  const [loadingTunnelLibrary, setLoadingTunnelLibrary] = useState(false);
  const [savingTunnelDraft, setSavingTunnelDraft] = useState(false);
  const [tunnelLibraryError, setTunnelLibraryError] = useState("");
  const [tunnelLibraryMessage, setTunnelLibraryMessage] = useState("");
  const [registeredCoreTunnels, setRegisteredCoreTunnels] = useState<RegisteredCoreTunnel[]>([]);
  const [coreTunnelMode, setCoreTunnelMode] = useState<"empty" | "single" | "multi">("empty");
  const [corePreviousGenerationAvailable, setCorePreviousGenerationAvailable] = useState(false);
  const [loadingCoreTunnels, setLoadingCoreTunnels] = useState(false);
  const [coreTunnelAction, setCoreTunnelAction] = useState("");
  const [coreTunnelError, setCoreTunnelError] = useState("");
  const [coreTunnelMessage, setCoreTunnelMessage] = useState("");
  const draggedIndex = useRef<number | null>(null);
  const [connectionSource, setConnectionSource] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoadingCatalog(true);
    apiFetch("/api/catalog/nodes?page_size=100")
      .then(async (response) => {
        const payload = await response.json() as NodeCatalog & { detail?: string };
        if (!response.ok) throw new Error(payload.detail ?? "WaterWall node catalogue could not be loaded.");
        if (active) {
          setCatalog(payload);
          setCatalogError("");
        }
      })
      .catch((error: unknown) => {
        if (active) setCatalogError(error instanceof Error ? error.message : "Node catalogue unavailable.");
      })
      .finally(() => { if (active) setLoadingCatalog(false); });
    return () => { active = false; };
  }, [apiFetch]);

  useEffect(() => {
    let active = true;
    setLoadingTunnelLibrary(true);
    apiFetch("/api/tunnels")
      .then(async (response) => {
        const payload = await response.json() as { items?: SavedTunnelSummary[]; detail?: string };
        if (!response.ok) throw new Error(payload.detail ?? "Saved tunnel library could not be loaded.");
        if (active) {
          setSavedTunnels(Array.isArray(payload.items) ? payload.items : []);
          setTunnelLibraryError("");
        }
      })
      .catch((error: unknown) => {
        if (active) setTunnelLibraryError(error instanceof Error ? error.message : "Saved tunnel library is unavailable.");
      })
      .finally(() => { if (active) setLoadingTunnelLibrary(false); });
    return () => { active = false; };
  }, [apiFetch]);

  useEffect(() => {
    let active = true;
    setLoadingCoreTunnels(true);
    apiFetch("/api/core/tunnels")
      .then(async (response) => {
        const payload = await response.json() as RegisteredCoreTunnelList & { detail?: string };
        if (!response.ok) throw new Error(payload.detail ?? "Manager-owned Core tunnel list is unavailable.");
        if (active) {
          setRegisteredCoreTunnels(Array.isArray(payload.items) ? payload.items : []);
          setCoreTunnelMode(payload.mode);
          setCorePreviousGenerationAvailable(payload.previous_generation_available === true);
          setCoreTunnelError("");
        }
      })
      .catch((error: unknown) => {
        if (active) setCoreTunnelError(error instanceof Error ? error.message : "Manager-owned Core tunnel list is unavailable.");
      })
      .finally(() => { if (active) setLoadingCoreTunnels(false); });
    return () => { active = false; };
  }, [apiFetch]);

  const catalogueItems = catalog?.items ?? [];
  const catalogueByType = useMemo(
    () => Object.fromEntries(catalogueItems.map((item) => [item.type, item])) as Record<string, CatalogNode>,
    [catalogueItems],
  );
  const families = useMemo(
    () => [...new Set(catalogueItems.map((item) => item.family))].sort(),
    [catalogueItems],
  );
  const visibleNodes = useMemo(() => catalogueItems.filter((item) => {
    const matchesFamily = familyFilter === "all" || item.family === familyFilter;
    const needle = nodeSearch.trim().toLowerCase();
    const matchesSearch = !needle || [item.type, item.family, item.description, item.common_placement]
      .join(" ").toLowerCase().includes(needle);
    return matchesFamily && matchesSearch;
  }), [catalogueItems, familyFilter, nodeSearch]);

  const activeGraph = side === "client" ? clientGraph : serverGraph;
  const selectedNodeName = selectedNames[side];
  const selectedNode = activeGraph.nodes.find((node) => node.name === selectedNodeName) ?? null;
  const selectedSchema = selectedNode ? schemaCache[selectedNode.type] ?? null : null;
  const settingsSchema = selectedSchema?.properties?.settings;
  const settingsFields = settingsSchema?.properties ?? {};
  const requiredSettings = settingsSchema?.required ?? [];

  async function ensureSchema(nodeType: string): Promise<NodeSchema | null> {
    if (schemaCacheRef.current[nodeType]) return schemaCacheRef.current[nodeType];
    setLoadingSchema(nodeType);
    try {
      const response = await apiFetch("/api/catalog/schemas/" + encodeURIComponent(nodeType));
      if (!response.ok) return null;
      const schema = await response.json() as NodeSchema;
      schemaCacheRef.current[nodeType] = schema;
      setSchemaCache((current) => ({ ...current, [nodeType]: schema }));
      return schema;
    } catch {
      return null;
    } finally {
      setLoadingSchema("");
    }
  }

  function setGraph(next: GraphConfig) {
    if (side === "client") setClientGraph(next);
    else setServerGraph(next);
    setCompileResult(null);
  }

  async function addNode() {
    if (!selectedNodeType) return;
    const schema = await ensureSchema(selectedNodeType);
    const current = side === "client" ? clientGraph : serverGraph;
    const node: GraphNode = {
      name: makeNodeName(selectedNodeType, current.nodes),
      type: selectedNodeType,
      settings: defaultSettings(schema),
    };
    setGraph({ ...current, nodes: [...current.nodes, node] });
    setSelectedNames((previous) => ({ ...previous, [side]: node.name }));
  }

  function updateSelectedNode(patch: Partial<GraphNode>) {
    if (!selectedNode) return;
    const previousName = selectedNode.name;
    const replacement = { ...selectedNode, ...patch };
    const nextNodes = activeGraph.nodes.map((node) => node.name === previousName ? replacement : node);
    if (replacement.name !== previousName) {
      for (let index = 0; index < nextNodes.length; index += 1) {
        const node = nextNodes[index];
        const copy: GraphNode = { ...node };
        if (copy.next === previousName) copy.next = replacement.name;
        copy.settings = rewriteReferences(copy.settings, previousName, replacement.name) as JsonObject;
        nextNodes[index] = copy;
      }
      setPairs((current) => current.map((pair) => ({
        ...pair,
        [side === "client" ? "client_node" : "server_node"]:
          pair[side === "client" ? "client_node" : "server_node"] === previousName
            ? replacement.name
            : pair[side === "client" ? "client_node" : "server_node"],
      })));
      setSelectedNames((previous) => ({ ...previous, [side]: replacement.name }));
    }
    setGraph({ ...activeGraph, nodes: nextNodes });
  }

  function removeNode(nodeName: string) {
    const nextNodes = activeGraph.nodes
      .filter((node) => node.name !== nodeName)
      .map((node) => {
        const copy: GraphNode = { ...node };
        if (copy.next === nodeName) delete copy.next;
        copy.settings = rewriteReferences(copy.settings, nodeName, "__missing_reference__") as JsonObject;
        return copy;
      });
    setGraph({ ...activeGraph, nodes: nextNodes });
    setPairs((current) => current.filter((pair) => (
      side === "client" ? pair.client_node !== nodeName : pair.server_node !== nodeName
    )));
    if (selectedNodeName === nodeName) {
      setSelectedNames((previous) => ({ ...previous, [side]: nextNodes[0]?.name ?? "" }));
    }
  }

  function moveNode(from: number, to: number) {
    if (from === to || to < 0 || to >= activeGraph.nodes.length) return;
    const nodes = [...activeGraph.nodes];
    const [item] = nodes.splice(from, 1);
    nodes.splice(to, 0, item);
    setGraph({ ...activeGraph, nodes });
  }

  function startDrag(event: DragEvent<HTMLDivElement>, index: number) {
    draggedIndex.current = index;
    event.dataTransfer.effectAllowed = "move";
    event.dataTransfer.setData("text/plain", String(index));
  }

  function startConnectionDrag(event: DragEvent<HTMLButtonElement>, sourceName: string) {
    event.stopPropagation();
    draggedIndex.current = null;
    setConnectionSource(sourceName);
    event.dataTransfer.effectAllowed = "link";
    event.dataTransfer.setData("application/x-waterwall-node-link", sourceName);
  }

  function connectNode(sourceName: string, targetName: string) {
    if (sourceName === targetName) return;
    if (!activeGraph.nodes.some((node) => node.name === sourceName) ||
        !activeGraph.nodes.some((node) => node.name === targetName)) return;
    const nodes = activeGraph.nodes.map((node) => (
      node.name === sourceName ? { ...node, next: targetName } : node
    ));
    setGraph({ ...activeGraph, nodes });
    setSelectedNames((current) => ({ ...current, [side]: sourceName }));
  }

  function dropNode(event: DragEvent<HTMLDivElement>, index: number) {
    event.preventDefault();
    const linkSource = event.dataTransfer.getData("application/x-waterwall-node-link");
    if (linkSource) {
      event.stopPropagation();
      connectNode(linkSource, activeGraph.nodes[index]?.name ?? "");
      setConnectionSource(null);
      draggedIndex.current = null;
      return;
    }
    const rawIndex = event.dataTransfer.getData("text/plain");
    const parsedIndex = rawIndex.trim() === "" ? Number.NaN : Number(rawIndex);
    const from = draggedIndex.current ?? parsedIndex;
    draggedIndex.current = null;
    if (Number.isInteger(from)) moveNode(from, index);
  }

  function suggestPairs() {
    const available = [...serverGraph.nodes];
    const used = new Set<string>();
    const suggestions: PairMapping[] = [];
    for (const clientNode of clientGraph.nodes) {
      const counterpart = catalogueByType[clientNode.type]?.paired_node;
      if (!counterpart) continue;
      const match = available.find((node) => node.type === counterpart && !used.has(node.name));
      if (match) {
        suggestions.push({ client_node: clientNode.name, server_node: match.name });
        used.add(match.name);
      }
    }
    setPairs(suggestions);
    setCompileResult(null);
  }

  function addPair() {
    const clientName = clientGraph.nodes.find((node) => !pairs.some((pair) => pair.client_node === node.name))?.name ?? "";
    const serverName = serverGraph.nodes.find((node) => !pairs.some((pair) => pair.server_node === node.name))?.name ?? "";
    setPairs((current) => [...current, { client_node: clientName, server_node: serverName }]);
    setCompileResult(null);
  }

  function changePair(index: number, field: keyof PairMapping, value: string) {
    setPairs((current) => current.map((pair, itemIndex) => itemIndex === index ? { ...pair, [field]: value } : pair));
    setCompileResult(null);
  }

  async function compilePair() {
    setCompiling(true);
    setCompileError("");
    setCompileResult(null);
    const payload = {
      client_endpoint: { id: clientEndpointId, label: clientEndpointLabel },
      server_endpoint: { id: serverEndpointId, label: serverEndpointLabel },
      client_config: clientGraph,
      server_config: serverGraph,
      pairs: pairs.filter((pair) => pair.client_node && pair.server_node),
    };
    try {
      const response = await apiFetch("/api/compile/pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const result = await response.json() as CompileResult & { detail?: string };
      if (!response.ok) throw new Error(result.detail ?? "The graph compiler is unavailable.");
      setCompileResult(result);
      if (!result.compiled) setCompileError(result.errors?.[0]?.message ?? result.message ?? "The graphs did not pass validation.");
    } catch (error) {
      setCompileError(error instanceof Error ? error.message : "Could not compile the endpoint graphs.");
    } finally {
      setCompiling(false);
    }
  }

  function exportDesign() {
    saveText("waterwall-advanced-graph-design.json", {
      format: "WWM-ADVANCED-GRAPH",
      version: 1,
      endpoints: {
        client: { id: clientEndpointId, label: clientEndpointLabel },
        server: { id: serverEndpointId, label: serverEndpointLabel },
      },
      client_config: clientGraph,
      server_config: serverGraph,
      pairs,
    });
    setFileMessage("Design exported. The file may contain passwords, keys or other credentials; keep it private.");
    setFileError("");
  }

  async function importDesign(file: File | undefined) {
    if (!file) return;
    setFileError("");
    setFileMessage("");
    try {
      const parsed = JSON.parse(await file.text()) as Record<string, unknown>;
      if (parsed.format !== "WWM-ADVANCED-GRAPH" || parsed.version !== 1) {
        throw new Error("Unsupported advanced graph design format.");
      }
      if (!validGraphConfig(parsed.client_config) || !validGraphConfig(parsed.server_config)) {
        throw new Error("Both Client and Server graph documents must contain a name and a nodes array.");
      }
      const endpoints = parsed.endpoints as Record<string, unknown> | undefined;
      const clientEndpoint = endpoints?.client as Record<string, unknown> | undefined;
      const serverEndpoint = endpoints?.server as Record<string, unknown> | undefined;
      if (clientEndpoint && typeof clientEndpoint.id === "string") setClientEndpointId(clientEndpoint.id);
      if (clientEndpoint && typeof clientEndpoint.label === "string") setClientEndpointLabel(clientEndpoint.label);
      if (serverEndpoint && typeof serverEndpoint.id === "string") setServerEndpointId(serverEndpoint.id);
      if (serverEndpoint && typeof serverEndpoint.label === "string") setServerEndpointLabel(serverEndpoint.label);
      setClientGraph(parsed.client_config);
      setServerGraph(parsed.server_config);
      setSavedTunnelId("");
      setSavedTunnelName("");
      setPairs(Array.isArray(parsed.pairs) ? parsed.pairs.filter((item): item is PairMapping => (
        !!item && typeof item === "object" &&
        typeof (item as PairMapping).client_node === "string" &&
        typeof (item as PairMapping).server_node === "string"
      )) : []);
      setSelectedNames({
        client: parsed.client_config.nodes[0]?.name ?? "",
        server: parsed.server_config.nodes[0]?.name ?? "",
      });
      for (const node of [...parsed.client_config.nodes, ...parsed.server_config.nodes]) {
        if (node && typeof node.type === "string") void ensureSchema(node.type);
      }
      setCompileResult(null);
      setFileMessage("Design loaded. Review both endpoint graphs and compile them before using the exported configs.");
    } catch (error) {
      setFileError(error instanceof Error ? error.message : "Could not read the design file.");
    }
  }


  function currentDesign() {
    return {
      format: "WWM-ADVANCED-GRAPH" as const,
      version: 1 as const,
      endpoints: {
        client: { id: clientEndpointId, label: clientEndpointLabel },
        server: { id: serverEndpointId, label: serverEndpointLabel },
      },
      client_config: clientGraph,
      server_config: serverGraph,
      pairs,
    };
  }

  function applyDesignToEditor(design: SavedTunnelRecord["design"]) {
    setClientEndpointId(design.endpoints.client.id);
    setClientEndpointLabel(design.endpoints.client.label);
    setServerEndpointId(design.endpoints.server.id);
    setServerEndpointLabel(design.endpoints.server.label);
    setClientGraph(design.client_config);
    setServerGraph(design.server_config);
    setPairs(design.pairs);
    setSelectedNames({
      client: design.client_config.nodes[0]?.name ?? "",
      server: design.server_config.nodes[0]?.name ?? "",
    });
    for (const node of [...design.client_config.nodes, ...design.server_config.nodes]) {
      if (node && typeof node.type === "string") void ensureSchema(node.type);
    }
    setCompileResult(null);
    setCompileError("");
  }

  async function refreshSavedTunnelLibrary() {
    setLoadingTunnelLibrary(true);
    setTunnelLibraryError("");
    try {
      const response = await apiFetch("/api/tunnels");
      const payload = await response.json() as { items?: SavedTunnelSummary[]; detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "Saved tunnel library could not be refreshed.");
      setSavedTunnels(Array.isArray(payload.items) ? payload.items : []);
    } catch (error) {
      setTunnelLibraryError(error instanceof Error ? error.message : "Saved tunnel library is unavailable.");
    } finally {
      setLoadingTunnelLibrary(false);
    }
  }

  async function refreshCoreTunnels() {
    setLoadingCoreTunnels(true);
    setCoreTunnelError("");
    try {
      const response = await apiFetch("/api/core/tunnels");
      const payload = await response.json() as RegisteredCoreTunnelList & { detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "Manager-owned Core tunnel list is unavailable.");
      setRegisteredCoreTunnels(Array.isArray(payload.items) ? payload.items : []);
      setCoreTunnelMode(payload.mode);
      setCorePreviousGenerationAvailable(payload.previous_generation_available === true);
    } catch (error) {
      setCoreTunnelError(error instanceof Error ? error.message : "Manager-owned Core tunnel list is unavailable.");
    } finally {
      setLoadingCoreTunnels(false);
    }
  }

  async function registerSelectedDraftOnCore() {
    if (!savedTunnelId || coreTunnelAction) return;
    if (!window.confirm("Register only this saved draft in this Manager's local WaterWall Core config? The Core must be stopped. This does not start the service or change any other host.")) return;
    setCoreTunnelError("");
    setCoreTunnelMessage("");
    setCoreTunnelAction("register");
    try {
      const response = await apiFetch("/api/core/tunnels/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ draft_id: savedTunnelId }),
      });
      const payload = await response.json() as { registered?: boolean; message?: string; detail?: string };
      if (!response.ok || payload.registered !== true) throw new Error(
        typeof payload.detail === "string" ? payload.detail : "The selected draft could not be registered on this Core."
      );
      setCoreTunnelMessage(payload.message ?? "The selected tunnel was registered. The Core remains stopped.");
      await refreshCoreTunnels();
    } catch (error) {
      setCoreTunnelError(error instanceof Error ? error.message : "The selected draft could not be registered on this Core.");
    } finally {
      setCoreTunnelAction("");
    }
  }

  async function removeRegisteredCoreTunnel(tunnelId: string) {
    if (coreTunnelAction) return;
    if (!window.confirm("Remove only this tunnel from this Manager's local Core generation? Other registered tunnels are preserved. The Core must be stopped.")) return;
    setCoreTunnelError("");
    setCoreTunnelMessage("");
    setCoreTunnelAction(tunnelId);
    try {
      const response = await apiFetch("/api/core/tunnels/" + encodeURIComponent(tunnelId), { method: "DELETE" });
      const payload = await response.json() as { message?: string; detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "The selected Core tunnel could not be removed.");
      setCoreTunnelMessage(payload.message ?? "Only the selected tunnel was removed. Core remains stopped.");
      await refreshCoreTunnels();
    } catch (error) {
      setCoreTunnelError(error instanceof Error ? error.message : "The selected Core tunnel could not be removed.");
    } finally {
      setCoreTunnelAction("");
    }
  }

  async function rollbackCoreTunnelGeneration() {
    if (!corePreviousGenerationAvailable || coreTunnelAction) return;
    if (!window.confirm("Restore the previous complete Core tunnel generation? This replaces the current local tunnel list with the previous generation. Core must be stopped; no service will be started.")) return;
    setCoreTunnelError("");
    setCoreTunnelMessage("");
    setCoreTunnelAction("rollback");
    try {
      const response = await apiFetch("/api/core/tunnels/rollback", { method: "POST" });
      const payload = await response.json() as { message?: string; detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "The previous Core tunnel generation could not be restored.");
      setCoreTunnelMessage(payload.message ?? "The previous complete Core tunnel generation was restored. Core remains stopped.");
      await refreshCoreTunnels();
    } catch (error) {
      setCoreTunnelError(error instanceof Error ? error.message : "The previous Core tunnel generation could not be restored.");
    } finally {
      setCoreTunnelAction("");
    }
  }

  async function saveNewTunnelDraft() {
    setTunnelLibraryError("");
    setTunnelLibraryMessage("");
    setSavingTunnelDraft(true);
    try {
      const response = await apiFetch("/api/tunnels", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: savedTunnelName,
          local_role: savedLocalRole,
          design: currentDesign(),
        }),
      });
      const payload = await response.json() as { tunnel?: SavedTunnelRecord; detail?: string };
      if (!response.ok || !payload.tunnel) throw new Error(payload.detail ?? "Tunnel draft could not be saved.");
      setSavedTunnelId(payload.tunnel.tunnel_id);
      setSavedTunnelName(payload.tunnel.name);
      setSavedLocalRole(payload.tunnel.local_role);
      setTunnelLibraryMessage("New tunnel draft saved in this Manager's private library. It is not registered or running.");
      await refreshSavedTunnelLibrary();
    } catch (error) {
      setTunnelLibraryError(error instanceof Error ? error.message : "Tunnel draft could not be saved.");
    } finally {
      setSavingTunnelDraft(false);
    }
  }

  async function saveSelectedTunnelDraft() {
    if (!savedTunnelId) return;
    setTunnelLibraryError("");
    setTunnelLibraryMessage("");
    setSavingTunnelDraft(true);
    try {
      const response = await apiFetch("/api/tunnels/" + encodeURIComponent(savedTunnelId), {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: savedTunnelName,
          local_role: savedLocalRole,
          design: currentDesign(),
        }),
      });
      const payload = await response.json() as { tunnel?: SavedTunnelRecord; detail?: string };
      if (!response.ok || !payload.tunnel) throw new Error(payload.detail ?? "Tunnel draft could not be updated.");
      setTunnelLibraryMessage("Selected tunnel draft updated. No Core configuration or service was changed.");
      await refreshSavedTunnelLibrary();
    } catch (error) {
      setTunnelLibraryError(error instanceof Error ? error.message : "Tunnel draft could not be updated.");
    } finally {
      setSavingTunnelDraft(false);
    }
  }

  async function loadSavedTunnelDraft(tunnelId: string) {
    if (!tunnelId) {
      setSavedTunnelId("");
      return;
    }
    setTunnelLibraryError("");
    setTunnelLibraryMessage("");
    setLoadingTunnelLibrary(true);
    try {
      const response = await apiFetch("/api/tunnels/" + encodeURIComponent(tunnelId));
      const payload = await response.json() as SavedTunnelRecord & { detail?: string };
      if (!response.ok || !payload.design) throw new Error(payload.detail ?? "Saved tunnel draft could not be loaded.");
      applyDesignToEditor(payload.design);
      setSavedTunnelId(payload.tunnel_id);
      setSavedTunnelName(payload.name);
      setSavedLocalRole(payload.local_role);
      setTunnelLibraryMessage("Saved draft loaded into the editor. It has not been registered or started.");
    } catch (error) {
      setTunnelLibraryError(error instanceof Error ? error.message : "Saved tunnel draft could not be loaded.");
    } finally {
      setLoadingTunnelLibrary(false);
    }
  }

  async function deleteSelectedTunnelDraft() {
    if (!savedTunnelId) return;
    if (!window.confirm("Delete only this saved draft from the Manager library? This does not change any active Core config or running service.")) return;
    const deletingId = savedTunnelId;
    setTunnelLibraryError("");
    setTunnelLibraryMessage("");
    setLoadingTunnelLibrary(true);
    try {
      const response = await apiFetch("/api/tunnels/" + encodeURIComponent(deletingId), { method: "DELETE" });
      const payload = await response.json() as { detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "Saved tunnel draft could not be deleted.");
      setSavedTunnelId("");
      setSavedTunnelName("");
      setTunnelLibraryMessage("Saved draft deleted. Core configuration and service state were not changed.");
      await refreshSavedTunnelLibrary();
    } catch (error) {
      setTunnelLibraryError(error instanceof Error ? error.message : "Saved tunnel draft could not be deleted.");
    } finally {
      setLoadingTunnelLibrary(false);
    }
  }

  const activeDefinition = selectedNode ? catalogueByType[selectedNode.type] : undefined;
  const groupedOptions = families.map((family) => ({
    family,
    items: visibleNodes.filter((item) => item.family === family),
  })).filter((group) => group.items.length > 0);

  return (
    <section className="advanced-graph-builder">
      <div className="advanced-graph-heading">
        <div>
          <div className="advanced-graph-eyebrow">ADVANCED · FULL NODE GRAPH</div>
          <h2>Advanced Graph Editor</h2>
          <p>Compose independent Client and Server node graphs using the documented 96-node catalogue.</p>
        </div>
        <div className="advanced-graph-count"><strong>{catalog?.total ?? "—"}</strong><span>catalogued nodes</span></div>
      </div>

      <div className="advanced-graph-note">
        <GitBranch size={19} />
        <p><strong>Full graph, no guessed topology.</strong> Add the required nodes, connect them by name, and use raw node JSON for Router branches, PacketSplitStream paths, Bridge pairs and other special references. Validation and compilation are in-memory only. Sandbox testing is deferred; a successful compile is not runtime or production approval.</p>
      </div>

      {loadingCatalog && <div className="advanced-graph-empty">Loading the WaterWall node catalogue…</div>}
      {catalogError && <div className="advanced-graph-error"><XCircle size={16} />{catalogError}</div>}

      {catalog && (
        <>
          <div className="advanced-graph-endpoints">
            <div className="advanced-graph-panel">
              <h3>Client endpoint</h3>
              <label>ID<input value={clientEndpointId} onChange={(event) => setClientEndpointId(event.target.value)} /></label>
              <label>Display name<input value={clientEndpointLabel} onChange={(event) => setClientEndpointLabel(event.target.value)} /></label>
            </div>
            <div className="advanced-graph-panel">
              <h3>Server endpoint</h3>
              <label>ID<input value={serverEndpointId} onChange={(event) => setServerEndpointId(event.target.value)} /></label>
              <label>Display name<input value={serverEndpointLabel} onChange={(event) => setServerEndpointLabel(event.target.value)} /></label>
            </div>
          </div>

          <section className="advanced-graph-library">
            <div className="advanced-graph-section-title">
              <div>
                <h3>Saved tunnel library</h3>
                <p>Keep multiple independent tunnel drafts on this Manager and switch between them without replacing the current editor until you load one.</p>
              </div>
              <button type="button" className="advanced-graph-small-button" onClick={() => void refreshSavedTunnelLibrary()} disabled={loadingTunnelLibrary}>
                <RefreshCw size={13} className={loadingTunnelLibrary ? "spin" : ""} /> Refresh
              </button>
            </div>
            <div className="advanced-graph-library-controls">
              <label>Load saved draft
                <select
                  aria-label="Load saved tunnel draft"
                  value={savedTunnelId}
                  onChange={(event) => void loadSavedTunnelDraft(event.target.value)}
                  disabled={loadingTunnelLibrary}
                >
                  <option value="">Current unsaved editor</option>
                  {savedTunnels.map((item) => (
                    <option value={item.tunnel_id} key={item.tunnel_id}>
                      {item.name} · local {item.local_role.toUpperCase()} · {item.client_node_count + item.server_node_count} nodes
                    </option>
                  ))}
                </select>
              </label>
              <label>Draft name
                <input aria-label="Saved tunnel name" value={savedTunnelName} onChange={(event) => setSavedTunnelName(event.target.value)} maxLength={80} placeholder="e.g. Telegram relay" />
              </label>
              <label>Local endpoint role
                <select aria-label="Saved tunnel local role" value={savedLocalRole} onChange={(event) => setSavedLocalRole(event.target.value as "client" | "server")}>
                  <option value="client">Client</option>
                  <option value="server">Server</option>
                </select>
              </label>
            </div>
            <div className="advanced-graph-actions">
              <button type="button" className="advanced-graph-primary" onClick={() => void saveNewTunnelDraft()} disabled={savingTunnelDraft || loadingTunnelLibrary}>
                <Save size={14} /> {savingTunnelDraft ? "Saving…" : "Save as new draft"}
              </button>
              <button type="button" className="advanced-graph-secondary" onClick={() => void saveSelectedTunnelDraft()} disabled={!savedTunnelId || savingTunnelDraft || loadingTunnelLibrary}>
                <Save size={14} /> Save changes
              </button>
              <button type="button" className="advanced-graph-small-button danger" onClick={() => void deleteSelectedTunnelDraft()} disabled={!savedTunnelId || loadingTunnelLibrary}>
                <Trash2 size={13} /> Delete selected draft
              </button>
            </div>
            {tunnelLibraryError && <div className="advanced-graph-error"><XCircle size={15} />{tunnelLibraryError}</div>}
            {tunnelLibraryMessage && <div className="advanced-graph-message" role="status">{tunnelLibraryMessage}</div>}
            <div className="advanced-graph-core">
              <div className="advanced-graph-section-title">
                <div>
                  <h3>Registered on this Core</h3>
                  <p>Register the selected saved draft on this host only. The Core must be stopped; registration does not start it.</p>
                </div>
                <div className="advanced-graph-core-meta">
                  <span>{coreTunnelMode.toUpperCase()}</span>
                  <span>{registeredCoreTunnels.length} registered</span>
                </div>
              </div>
              <div className="advanced-graph-actions">
                <button type="button" className="advanced-graph-primary" onClick={() => void registerSelectedDraftOnCore()} disabled={!savedTunnelId || savingTunnelDraft || loadingCoreTunnels || !!coreTunnelAction}>
                  <CheckCircle2 size={14} /> {coreTunnelAction === "register" ? "Registering…" : "Register selected draft on this Core"}
                </button>
                <button type="button" className="advanced-graph-secondary" onClick={() => void refreshCoreTunnels()} disabled={loadingCoreTunnels || !!coreTunnelAction}>
                  <RefreshCw size={13} className={loadingCoreTunnels ? "spin" : ""} /> Refresh Core list
                </button>
                <button type="button" className="advanced-graph-small-button danger" onClick={() => void rollbackCoreTunnelGeneration()} disabled={!corePreviousGenerationAvailable || loadingCoreTunnels || !!coreTunnelAction}>
                  <RefreshCw size={13} /> {coreTunnelAction === "rollback" ? "Restoring…" : "Rollback previous generation"}
                </button>
              </div>
              {coreTunnelError && <div className="advanced-graph-error"><XCircle size={15} />{coreTunnelError}</div>}
              {coreTunnelMessage && <div className="advanced-graph-message" role="status">{coreTunnelMessage}</div>}
              {registeredCoreTunnels.length === 0 ? (
                <div className="advanced-graph-library-empty">No registered tunnels are listed on this Core. Saved drafts remain separate until explicitly registered.</div>
              ) : (
                <div className="advanced-graph-registered-list">
                  {registeredCoreTunnels.map((item) => (
                    <div className="advanced-graph-registered-row" key={item.tunnel_id}>
                      <div>
                        <strong>{item.name}</strong>
                        <span>{item.role.toUpperCase()} endpoint · {item.node_count} nodes · {item.status === "registered-legacy" ? "migrated legacy config" : "registered"}</span>
                        <code>{item.tunnel_id}</code>
                      </div>
                      <button
                        type="button"
                        className="advanced-graph-small-button danger"
                        onClick={() => void removeRegisteredCoreTunnel(item.tunnel_id)}
                        disabled={!!coreTunnelAction || loadingCoreTunnels}
                      >{coreTunnelAction === item.tunnel_id ? "Removing…" : "Remove"}</button>
                    </div>
                  ))}
                </div>
              )}
              <p className="advanced-graph-security-note">Adding, updating, removing or rolling back a registered tunnel requires this Core to be stopped. The control affects only this Manager's local Core generation; it does not deploy to or contact a peer Manager. Starting the service is a separate explicit action.</p>
            </div>
            <p className="advanced-graph-security-note">Up to 100 drafts are stored here (4 MiB each, 32 MiB total). Saved drafts include both endpoint graphs and may contain shared passwords or private keys. They are stored in this Manager's owner-only state database; Manager backups are not encrypted. These controls manage drafts only and do not register, deploy, start or stop WaterWall Core.</p>
          </section>

          <div className="advanced-graph-side-tabs" role="tablist" aria-label="Choose endpoint graph">
            <button type="button" role="tab" aria-selected={side === "client"} className={side === "client" ? "active" : ""} onClick={() => setSide("client")}>Client graph <span>{clientGraph.nodes.length}</span></button>
            <button type="button" role="tab" aria-selected={side === "server"} className={side === "server" ? "active" : ""} onClick={() => setSide("server")}>Server graph <span>{serverGraph.nodes.length}</span></button>
          </div>

          <div className="advanced-graph-workspace">
            <aside className="advanced-graph-palette">
              <h3>Node palette</h3>
              <p>Choose any documented node type. Placement compatibility is checked by the graph validator.</p>
              <label>Search nodes<input value={nodeSearch} onChange={(event) => setNodeSearch(event.target.value)} placeholder="Search type or description" /></label>
              <label>Node family
                <select value={familyFilter} onChange={(event) => setFamilyFilter(event.target.value)}>
                  <option value="all">All families</option>
                  {families.map((family) => <option value={family} key={family}>{family}</option>)}
                </select>
              </label>
              <label>Add node
                <select value={selectedNodeType} onChange={(event) => setSelectedNodeType(event.target.value)}>
                  {groupedOptions.map((group) => (
                    <optgroup label={group.family} key={group.family}>
                      {group.items.map((item) => <option value={item.type} key={item.type}>{item.type}</option>)}
                    </optgroup>
                  ))}
                </select>
              </label>
              <button type="button" className="advanced-graph-primary" onClick={() => void addNode()} disabled={!visibleNodes.length || !!loadingSchema}>
                <Plus size={15} /> {loadingSchema ? "Loading schema…" : "Add to " + (side === "client" ? "Client" : "Server")}
              </button>
              <small>Node schemas are loaded on demand. A node without an extracted field schema remains editable through raw JSON and is still checked by graph-level rules.</small>
            </aside>

            <div className="advanced-graph-canvas">
              <div className="advanced-graph-canvas-head">
                <div><h3>{side === "client" ? "Client" : "Server"} graph</h3><span>{connectionSource ? "Drop the Link handle on a destination node to set this node's next link." : "Drag cards to reorder; drag a Link handle onto another node to connect its next edge."}</span></div>
                <span>{activeGraph.nodes.length} nodes</span>
              </div>

              {activeGraph.nodes.length === 0 ? (
                <div className="advanced-graph-empty">
                  <GitBranch size={24} />
                  <strong>This graph is empty</strong>
                  <span>Add nodes from the palette to start building. A valid WaterWall graph needs appropriate heads, connections and terminal nodes for its selected topology.</span>
                </div>
              ) : (
                <div className="advanced-graph-node-list">
                  {activeGraph.nodes.map((node, index) => {
                    const definition = catalogueByType[node.type];
                    const isSelected = selectedNodeName === node.name;
                    return (
                      <div
                        className={"advanced-graph-node-card" + (isSelected ? " selected" : "") + (connectionSource && connectionSource !== node.name ? " link-drop-target" : "")}
                        key={node.name + "-" + index}
                        draggable
                        onDragStart={(event) => startDrag(event, index)}
                        onDragOver={(event) => {
                          event.preventDefault();
                          event.dataTransfer.dropEffect = connectionSource ? "link" : "move";
                        }}
                        onDrop={(event) => dropNode(event, index)}
                        onClick={() => setSelectedNames((current) => ({ ...current, [side]: node.name }))}
                      >
                        <div className="advanced-graph-node-index">{index + 1}</div>
                        <div className="advanced-graph-node-main">
                          <strong>{node.name}</strong>
                          <span>{node.type} · {definition?.family ?? "unknown family"}</span>
                          <small>{definition?.common_placement ?? "Not present in the current inventory"}</small>
                        </div>
                        <div className="advanced-graph-node-controls">
                          <button
                            type="button"
                            className="advanced-graph-node-link-handle"
                            draggable
                            aria-label={"Drag connection from " + node.name}
                            title="Drag this handle onto another node to connect its next link"
                            onClick={(event) => event.stopPropagation()}
                            onDragStart={(event) => startConnectionDrag(event, node.name)}
                            onDragEnd={() => setConnectionSource(null)}
                          ><Cable size={13} /><span>Link</span></button>
                          <button type="button" aria-label={"Move " + node.name + " up"} disabled={index === 0} onClick={(event) => { event.stopPropagation(); moveNode(index, index - 1); }}><ArrowUp size={14} /></button>
                          <button type="button" aria-label={"Move " + node.name + " down"} disabled={index === activeGraph.nodes.length - 1} onClick={(event) => { event.stopPropagation(); moveNode(index, index + 1); }}><ArrowDown size={14} /></button>
                          <button type="button" aria-label={"Remove " + node.name} onClick={(event) => { event.stopPropagation(); removeNode(node.name); }}><Trash2 size={14} /></button>
                        </div>
                        <div className="advanced-graph-node-edge">
                          <span>next</span><b>{typeof node.next === "string" && node.next ? node.next : "—"}</b>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
              {selectedNode && (
                <div className="advanced-graph-node-editor">
                  <div className="advanced-graph-editor-head">
                    <div><h3>Edit node</h3><span>{selectedNode.type}</span></div>
                    {activeDefinition?.documentation_url && <a href={activeDefinition.documentation_url} target="_blank" rel="noreferrer">Official reference ↗</a>}
                  </div>
                  <label className="advanced-graph-field">Node name
                    <input value={selectedNode.name} onChange={(event) => updateSelectedNode({ name: event.target.value })} />
                  </label>
                  <label className="advanced-graph-field">Node type
                    <select value={selectedNode.type} onChange={(event) => {
                      const nextType = event.target.value;
                      void ensureSchema(nextType);
                      updateSelectedNode({ type: nextType });
                    }}>
                      {catalogueItems.map((item) => <option value={item.type} key={item.type}>{item.type}</option>)}
                    </select>
                  </label>
                  <label className="advanced-graph-field">Next node
                    <select value={typeof selectedNode.next === "string" ? selectedNode.next : ""} onChange={(event) => {
                      const next = event.target.value;
                      const patch: Partial<GraphNode> = {};
                      if (next) patch.next = next;
                      else patch.next = undefined;
                      updateSelectedNode(patch);
                    }}>
                      <option value="">No ordinary next link</option>
                      {activeGraph.nodes.filter((node) => node.name !== selectedNode.name).map((node) => (
                        <option value={node.name} key={node.name}>{node.name} · {node.type}</option>
                      ))}
                    </select>
                  </label>
                  <div className="advanced-graph-settings">
                    <h4>Schema-backed settings</h4>
                    {Object.keys(settingsFields).length > 0 ? (
                      <div className="advanced-graph-fields-grid">
                        {Object.entries(settingsFields).map(([name, field]) => (
                          <SchemaFieldEditor
                            key={name}
                            name={name}
                            field={field}
                            required={requiredSettings.includes(name)}
                            value={selectedNode.settings[name]}
                            onChange={(value) => {
                              const settings = { ...selectedNode.settings };
                              if (value === undefined) delete settings[name];
                              else settings[name] = value;
                              updateSelectedNode({ settings });
                            }}
                          />
                        ))}
                      </div>
                    ) : (
                      <p className="advanced-graph-hint">No extracted settings schema is available for this node. Use raw node JSON to edit its settings.</p>
                    )}
                    {selectedSchema && <p className="advanced-graph-hint">Reference schema loaded. Final field and graph validation runs on the Manager API.</p>}
                  </div>
                  <NamedReferenceEditor
                    node={selectedNode}
                    nodes={activeGraph.nodes}
                    onChange={(settings) => updateSelectedNode({ settings })}
                  />
                  <NodeRawEditor node={selectedNode} onApply={(replacement) => {
                    const oldName = selectedNode.name;
                    const nextNodes = activeGraph.nodes.map((node) => node.name === oldName ? replacement : node);
                    if (replacement.name !== oldName) {
                      for (let index = 0; index < nextNodes.length; index += 1) {
                        const node = nextNodes[index];
                        const copy: GraphNode = { ...node };
                        if (copy.next === oldName) copy.next = replacement.name;
                        copy.settings = rewriteReferences(copy.settings, oldName, replacement.name) as JsonObject;
                        nextNodes[index] = copy;
                      }
                      setSelectedNames((current) => ({ ...current, [side]: replacement.name }));
                    }
                    setGraph({ ...activeGraph, nodes: nextNodes });
                    void ensureSchema(replacement.type);
                  }} />
                </div>
              )}
            </div>
          </div>

          <div className="advanced-graph-pairs">
            <div className="advanced-graph-section-title">
              <div><h3>Client / Server node-pair mappings</h3><p>Optional explicit mappings enable cross-endpoint protocol and shared-setting checks.</p></div>
              <div>
                <button type="button" className="advanced-graph-small-button" onClick={suggestPairs}>Suggest from catalogue</button>
                <button type="button" className="advanced-graph-small-button" onClick={addPair} disabled={!clientGraph.nodes.length || !serverGraph.nodes.length}><Plus size={13} /> Add mapping</button>
              </div>
            </div>
            {pairs.length === 0 ? (
              <div className="advanced-graph-hint">No explicit pair mappings. Graph and node schemas will still be checked; paired protocol checks require mappings.</div>
            ) : pairs.map((pair, index) => (
              <div className="advanced-graph-pair-row" key={index}>
                <label>Client node
                  <select value={pair.client_node} onChange={(event) => changePair(index, "client_node", event.target.value)}>
                    <option value="">Choose Client node</option>
                    {clientGraph.nodes.map((node) => <option value={node.name} key={node.name}>{node.name} · {node.type}</option>)}
                  </select>
                </label>
                <span>↔</span>
                <label>Server node
                  <select value={pair.server_node} onChange={(event) => changePair(index, "server_node", event.target.value)}>
                    <option value="">Choose Server node</option>
                    {serverGraph.nodes.map((node) => <option value={node.name} key={node.name}>{node.name} · {node.type}</option>)}
                  </select>
                </label>
                <button type="button" aria-label="Remove pair mapping" onClick={() => setPairs((current) => current.filter((_, itemIndex) => itemIndex !== index))}><Trash2 size={14} /></button>
              </div>
            ))}
          </div>

          <div className="advanced-graph-actions">
            <button type="button" className="advanced-graph-primary" onClick={() => void compilePair()} disabled={compiling || !clientGraph.nodes.length || !serverGraph.nodes.length}>
              <Wrench size={15} /> {compiling ? "Validating and compiling…" : "Validate and compile both graphs"}
            </button>
            <button type="button" className="advanced-graph-secondary" onClick={exportDesign}><Save size={15} /> Save design</button>
            <label className="advanced-graph-upload"><FileUp size={15} /> Load design
              <input type="file" accept=".json,application/json" onChange={(event) => void importDesign(event.target.files?.[0])} />
            </label>
          </div>
          {(fileError || compileError) && <div className="advanced-graph-error"><XCircle size={16} />{fileError || compileError}</div>}
          {fileMessage && <div className="advanced-graph-message" role="status">{fileMessage}</div>}
          {compileResult && (
            <div className="advanced-graph-result">
              <div className={"advanced-graph-result-state " + (compileResult.compiled ? "success" : "failed")}>
                {compileResult.compiled ? <CheckCircle2 size={18} /> : <AlertCircle size={18} />}
                <strong>{compileResult.compiled ? "Both graphs passed structural and pair validation" : "Graph validation needs correction"}</strong>
              </div>
              <p>{compileResult.message}</p>
              {compileResult.errors?.length > 0 && <div className="advanced-graph-issues">
                <h4>Errors</h4>
                {compileResult.errors.map((item, index) => <div key={item.path + "-" + index}><code>{item.path}</code><span>{item.message}</span></div>)}
              </div>}
              {compileResult.warnings?.length > 0 && <div className="advanced-graph-issues warning">
                <h4>Compatibility notes</h4>
                {compileResult.warnings.map((item, index) => <div key={item.path + "-" + index}><code>{item.path}</code><span>{item.message}</span></div>)}
              </div>}
              {compileResult.compiled && compileResult.artifacts && (
                <div className="advanced-graph-actions">
                  <button type="button" className="advanced-graph-secondary" onClick={() => saveText(compileResult.artifacts!.client.file_name, compileResult.artifacts!.client.config)}><Download size={15} /> Download Client config</button>
                  <button type="button" className="advanced-graph-secondary" onClick={() => saveText(compileResult.artifacts!.server.file_name, compileResult.artifacts!.server.config)}><Download size={15} /> Download Server config</button>
                </div>
              )}
              <p className="advanced-graph-deferred-note">This result confirms documented schema, graph and declared pair checks only. Runtime testing is deliberately deferred. Do not treat generated files as production-ready until the later temporary, permanent and runtime validation phases are completed.</p>
            </div>
          )}
          <p className="advanced-graph-security-note">Design and config downloads may contain credentials, private keys or shared secrets. Keep them private. This editor does not write files on the server, connect to the peer Manager, deploy configs or restart any Core service.</p>
        </>
      )}
    </section>
  );
}
