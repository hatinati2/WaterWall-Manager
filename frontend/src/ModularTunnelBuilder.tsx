import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle, ArrowDown, ArrowUp, CheckCircle2, Download, FileUp,
  Plus, Save, ShieldCheck, Trash2, XCircle,
} from "lucide-react";
import TemplateEndpointTransferPanel from "./TemplateEndpointTransferPanel";
import type { RemoteExitGeneratedConfigs } from "./remoteExitDraft";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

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
  properties?: Record<string, SchemaField>;
  required?: string[];
  "x-waterwall-defaults"?: Record<string, unknown>;
};
type NodeSchema = {
  properties?: Record<string, SchemaField>;
  required?: string[];
  "x-waterwall"?: { runtime_support?: string; schema_status?: string; notes?: string[] };
};
type ModuleDefinition = {
  client_type: string;
  server_type: string;
  family: string;
  description: string;
  common_placement: string;
  documentation_url: string;
  client_schema: NodeSchema;
  server_schema: NodeSchema;
  client_schema_status: string;
  server_schema_status: string;
  runtime_support: string;
  composition: "easy-tcp-stream" | "advanced-tcp-stream" | "advanced-graph-only";
  composition_message: string;
};
type ModuleCatalog = {
  catalog_documentation_version: number;
  catalog_node_count: number;
  module_pair_count: number;
  easy_module_count: number;
  advanced_stream_module_count: number;
  items: ModuleDefinition[];
  runtime_validation_required: boolean;
  scope: string;
};
type SelectedModule = {
  id: string;
  client_type: string;
  client_settings: JsonObject;
  server_settings: JsonObject;
};
type BuildIssue = { path: string; message: string };
type BuildResult = {
  built: boolean;
  compiled: boolean;
  modular: boolean;
  message: string;
  errors: BuildIssue[];
  warnings: BuildIssue[];
  pair_manifest: Array<{
    client_node: string; server_node: string; client_type: string; server_type: string;
  }>;
  artifacts: {
    client: { file_name: string; config: JsonObject };
    server: { file_name: string; config: JsonObject };
  } | null;
  topology?: { client_flow: string[]; server_flow: string[] };
};
const initialClient = {
  listen_address: "127.0.0.1", listen_port: 1080, remote_address: "", remote_port: 9443,
};
const initialServer = {
  listen_address: "0.0.0.0", listen_port: 9443, destination_address: "127.0.0.1", destination_port: 443,
};

function settingsSchema(schema: NodeSchema): { fields: Record<string, SchemaField>; required: string[] } {
  const section = schema.properties?.settings;
  return { fields: section?.properties ?? {}, required: section?.required ?? [] };
}
function schemaDefault(field: SchemaField): unknown {
  if (field.default !== undefined) return field.default;
  const defaults = field["x-waterwall-defaults"];
  if (defaults?.normal_lines !== undefined) return defaults.normal_lines;
  if (defaults?.default !== undefined) return defaults.default;
  return undefined;
}
function initialSettings(schema: NodeSchema): JsonObject {
  const { fields, required } = settingsSchema(schema);
  const values: JsonObject = {};
  for (const [name, field] of Object.entries(fields)) {
    const value = schemaDefault(field);
    if (value !== undefined) values[name] = value;
    else if (required.includes(name) && field.type === "string") values[name] = "";
  }
  return values;
}
function conditionalRequired(schema: NodeSchema, settings: JsonObject): string[] {
  const result = new Set(settingsSchema(schema).required);
  const section = schema.properties?.settings as (SchemaField & { allOf?: Array<{
    if?: { properties?: Record<string, { const?: unknown }> };
    then?: { required?: string[] };
  }> }) | undefined;
  for (const rule of section?.allOf ?? []) {
    const conditions = rule.if?.properties ?? {};
    const matches = Object.entries(conditions).every(([name, condition]) => (
      condition.const === undefined || settings[name] === condition.const
    ));
    if (matches) for (const field of rule.then?.required ?? []) result.add(field);
  }
  return [...result];
}
function enumValues(field: SchemaField): unknown[] {
  if (field.enum) return field.enum;
  const values: unknown[] = [];
  for (const option of field.oneOf ?? []) if (option.enum) values.push(...option.enum);
  const seen = new Set<string>();
  return values.filter((item) => {
    const key = JSON.stringify(item);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
function fieldKind(field: SchemaField): string {
  if (field.type) return field.type;
  return field.oneOf?.find((item) => item.type)?.type ?? "string";
}
function compactSettings(settings: JsonObject): JsonObject {
  return Object.fromEntries(Object.entries(settings).filter(([, value]) => value !== "" && value !== undefined));
}
function downloadText(fileName: string, contents: string): void {
  const blob = new Blob([contents], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
function safeJson(value: unknown): string { return JSON.stringify(value, null, 2); }

function ModuleSettings({
  definition, side, settings, onChange, expert,
}: {
  definition: NodeSchema;
  side: "client" | "server";
  settings: JsonObject;
  onChange: (name: string, value: unknown) => void;
  expert: boolean;
}) {
  const [raw, setRaw] = useState(safeJson(settings));
  const [rawError, setRawError] = useState("");
  useEffect(() => {
    setRaw(safeJson(settings));
    setRawError("");
  }, [settings]);

  if (expert) {
    return (
      <div className="modular-raw-field">
        <label>{side === "client" ? "Client" : "Server"} settings JSON</label>
        <textarea rows={8} spellCheck={false} value={raw} onChange={(event) => {
          setRaw(event.target.value);
          try {
            const parsed = JSON.parse(event.target.value) as unknown;
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
              throw new Error("Settings must be a JSON object.");
            }
            setRawError("");
            const object = parsed as JsonObject;
            for (const key of Object.keys(settings)) if (!(key in object)) onChange(key, undefined);
            for (const [key, value] of Object.entries(object)) onChange(key, value);
          } catch (error) {
            setRawError(error instanceof Error ? error.message : "Invalid JSON");
          }
        }} />
        {rawError && <small className="modular-field-error">{rawError}</small>}
      </div>
    );
  }

  const { fields } = settingsSchema(definition);
  const required = conditionalRequired(definition, settings);
  const visibleFields = Object.entries(fields).filter(([name]) => expert || required.includes(name));
  return (
    <div className="modular-schema-fields">
      {visibleFields.map(([name, field]) => {
        const value = settings[name] ?? schemaDefault(field);
        const options = enumValues(field);
        const kind = fieldKind(field);
        const isRequired = required.includes(name);
        const label = name.replaceAll("-", " ");
        if (options.length > 0) {
          return (
            <label className="modular-field" key={name}>
              <span>{label}{isRequired ? " *" : ""}</span>
              <select value={value === undefined ? "" : String(value)} onChange={(event) => {
                const picked = options.find((option) => String(option) === event.target.value);
                onChange(name, picked);
              }}>
                <option value="">Select…</option>
                {options.map((option) => <option value={String(option)} key={String(option)}>{String(option)}</option>)}
              </select>
              {field.description && <small>{field.description}</small>}
            </label>
          );
        }
        if (kind === "boolean") {
          return (
            <label className="modular-check-field" key={name}>
              <input type="checkbox" checked={Boolean(value ?? false)} onChange={(event) => onChange(name, event.target.checked)} />
              <span>{label}{isRequired ? " *" : ""}</span>
              {field.description && <small>{field.description}</small>}
            </label>
          );
        }
        if (kind === "object" || kind === "array") {
          return (
            <label className="modular-field modular-field-wide" key={name}>
              <span>{label}{isRequired ? " *" : ""} (JSON)</span>
              <textarea rows={4} spellCheck={false} value={value === undefined ? "" : safeJson(value)}
                placeholder={kind === "array" ? "[]" : "{}"}
                onChange={(event) => {
                  try { onChange(name, JSON.parse(event.target.value) as unknown); }
                  catch { onChange(name, event.target.value); }
                }} />
              {field.description && <small>{field.description}</small>}
            </label>
          );
        }
        const numeric = kind === "integer" || kind === "number";
        return (
          <label className="modular-field" key={name}>
            <span>{label}{isRequired ? " *" : ""}</span>
            <input type={numeric ? "number" : (name.includes("password") || name.includes("secret") ? "password" : "text")}
              value={value === undefined ? "" : String(value)}
              min={field.minimum} max={field.maximum} minLength={field.minLength} maxLength={field.maxLength}
              onChange={(event) => onChange(name, numeric ? (event.target.value === "" ? "" : Number(event.target.value)) : event.target.value)}
              placeholder={field.default === undefined ? (isRequired ? "Required" : "Optional") : String(field.default)} />
            {field.description && <small>{field.description}</small>}
          </label>
        );
      })}
      <p className="modular-required-note">{expert ? "* Required fields are marked. Optional schema fields are available here for expert tuning." : "* Only required protocol fields are shown. Optional tuning keeps its validated defaults; switch to Expert settings to change it."}</p>
    </div>
  );
}

export default function ModularTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [mode, setMode] = useState<"easy" | "advanced">("easy");
  const [catalog, setCatalog] = useState<ModuleCatalog | null>(null);
  const [catalogError, setCatalogError] = useState("");
  const [loadingCatalog, setLoadingCatalog] = useState(true);
  const [selectedType, setSelectedType] = useState("EncryptionClient");
  const [modules, setModules] = useState<SelectedModule[]>([]);
  const [client, setClient] = useState(initialClient);
  const [server, setServer] = useState(initialServer);
  const [clientEndpointId, setClientEndpointId] = useState("edge-a");
  const [clientEndpointLabel, setClientEndpointLabel] = useState("Client edge");
  const [serverEndpointId, setServerEndpointId] = useState("edge-b");
  const [serverEndpointLabel, setServerEndpointLabel] = useState("Server edge");
  const [building, setBuilding] = useState(false);
  const [buildError, setBuildError] = useState("");
  const [result, setResult] = useState<BuildResult | null>(null);
  const [profileError, setProfileError] = useState("");
  const [draftName, setDraftName] = useState("telegram-proxy");
  const [draftRole, setDraftRole] = useState<"client" | "server">("client");
  const [savingDraft, setSavingDraft] = useState(false);
  const [draftError, setDraftError] = useState("");
  const [draftMessage, setDraftMessage] = useState("");

  function invalidateBuild() {
    setResult(null);
    setDraftError("");
    setDraftMessage("");
  }

  useEffect(() => {
    let active = true;
    setLoadingCatalog(true);
    apiFetch("/api/builder/modules")
      .then(async (response) => {
        const payload = await response.json() as ModuleCatalog & { detail?: string };
        if (!response.ok) throw new Error(payload.detail ?? "Module catalogue could not be loaded.");
        if (active) {
          setCatalog(payload);
          setCatalogError("");
          const first = payload.items.find((item) => item.composition === "easy-tcp-stream");
          if (first) setSelectedType(first.client_type);
        }
      })
      .catch((error: unknown) => {
        if (active) setCatalogError(error instanceof Error ? error.message : "Module catalogue unavailable");
      })
      .finally(() => { if (active) setLoadingCatalog(false); });
    return () => { active = false; };
  }, [apiFetch]);

  const options = useMemo(
    () => catalog?.items.filter((item) => item.composition !== "advanced-graph-only") ?? [],
    [catalog],
  );

  const selectedDefinitions = useMemo(
    () => modules.map((item) => ({
      selected: item,
      definition: catalog?.items.find((option) => option.client_type === item.client_type),
    })),
    [catalog, modules],
  );

  function generateSharedEncryptionPassword(moduleId: string) {
    if (!window.crypto || typeof window.crypto.getRandomValues !== "function") {
      setBuildError("Secure random generation is unavailable in this browser. Open the Manager over HTTPS and retry.");
      return;
    }
    const bytes = window.crypto.getRandomValues(new Uint8Array(16));
    const password = Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
    setModules((current) => current.map((item) => item.id === moduleId ? {
      ...item,
      client_settings: { ...item.client_settings, password },
      server_settings: { ...item.server_settings, password },
    } : item));
    invalidateBuild();
    setBuildError("");
  }

  function addModule() {
    const definition = options.find((item) => item.client_type === selectedType);
    if (!definition) return;
    if (modules.length >= 16) {
      setBuildError("A linear chain can contain at most 16 modules in this version.");
      return;
    }
    setModules((current) => [...current, {
      id: String(Date.now()) + "-" + current.length,
      client_type: definition.client_type,
      client_settings: initialSettings(definition.client_schema),
      server_settings: initialSettings(definition.server_schema),
    }]);
    invalidateBuild();
    setBuildError("");
  }
  function removeModule(id: string) {
    setModules((current) => current.filter((item) => item.id !== id));
    invalidateBuild();
  }
  function moveModule(index: number, direction: -1 | 1) {
    setModules((current) => {
      const next = [...current];
      const target = index + direction;
      if (target < 0 || target >= next.length) return current;
      [next[index], next[target]] = [next[target], next[index]];
      return next;
    });
    invalidateBuild();
  }
  function changeModuleSetting(id: string, side: "client" | "server", name: string, value: unknown) {
    setModules((current) => current.map((item) => item.id === id ? {
      ...item,
      [side === "client" ? "client_settings" : "server_settings"]: {
        ...(side === "client" ? item.client_settings : item.server_settings),
        [name]: value,
      },
    } : item));
    invalidateBuild();
  }
  function buildRequest() {
    return {
      client_endpoint: { id: clientEndpointId, label: clientEndpointLabel },
      server_endpoint: { id: serverEndpointId, label: serverEndpointLabel },
      client, server,
      modules: modules.map((item) => ({
        client_type: item.client_type,
        client_settings: compactSettings(item.client_settings),
        server_settings: compactSettings(item.server_settings),
      })),
    };
  }
  async function build() {
    setBuilding(true);
    setBuildError("");
    invalidateBuild();
    try {
      const response = await apiFetch("/api/build/modular", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildRequest()),
      });
      const payload = await response.json() as BuildResult & { detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "Modular builder request failed.");
      setResult(payload);
      if (!payload.built) setBuildError(payload.errors?.[0]?.message ?? payload.message ?? "The two graphs did not pass validation.");
    } catch (error) {
      setBuildError(error instanceof Error ? error.message : "Modular build failed.");
    } finally { setBuilding(false); }
  }
  async function saveCompiledDraft() {
    if (!result?.built || !result.artifacts || savingDraft) return;
    const name = draftName.trim();
    if (!name || name.length > 80) {
      setDraftError("Enter a draft name between 1 and 80 characters.");
      setDraftMessage("");
      return;
    }
    const design = {
      format: "WWM-ADVANCED-GRAPH",
      version: 1,
      endpoints: {
        client: { id: clientEndpointId, label: clientEndpointLabel },
        server: { id: serverEndpointId, label: serverEndpointLabel },
      },
      client_config: result.artifacts.client.config,
      server_config: result.artifacts.server.config,
      pairs: result.pair_manifest.map((pair) => ({
        client_node: pair.client_node,
        server_node: pair.server_node,
      })),
    };
    setSavingDraft(true);
    setDraftError("");
    setDraftMessage("");
    try {
      const response = await apiFetch("/api/tunnels", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, local_role: draftRole, design }),
      });
      const payload = await response.json() as {
        saved?: boolean;
        tunnel?: {
          tunnel_id?: string;
          name?: string;
          local_role?: string;
          status?: string;
        };
        detail?: string;
      };
      if (
        !response.ok
        || payload.saved !== true
        || payload.tunnel?.status !== "draft"
        || payload.tunnel.local_role !== draftRole
        || !payload.tunnel.tunnel_id
      ) {
        throw new Error(payload.detail ?? "The compiled design could not be saved to this Manager's private draft library.");
      }
      let fingerprint = "";
      try {
        const listResponse = await apiFetch("/api/tunnels");
        const listing = await listResponse.json() as {
          items?: Array<{ tunnel_id?: string; design_sha256?: string }>;
        };
        const matchingDraft = listResponse.ok
          ? listing.items?.find((item) => item.tunnel_id === payload.tunnel?.tunnel_id)
          : undefined;
        if (/^[0-9a-f]{64}$/.test(matchingDraft?.design_sha256 ?? "")) {
          fingerprint = matchingDraft!.design_sha256!;
        }
      } catch {
        // The draft is already saved; a later library refresh can show its fingerprint.
      }
      setDraftMessage(
        `Draft saved for ${draftRole.toUpperCase()} role.${fingerprint ? ` Design fingerprint: ${fingerprint}.` : " Refresh the saved tunnel library to view its design fingerprint."} No Core configuration or service was changed.`
      );
    } catch (error) {
      setDraftError(error instanceof Error ? error.message : "The private tunnel draft could not be saved.");
    } finally {
      setSavingDraft(false);
    }
  }

  function saveProfile() {
    const profile = {
      format: "WWM-MODULAR-PROFILE", version: 1, mode,
      client_endpoint: { id: clientEndpointId, label: clientEndpointLabel },
      server_endpoint: { id: serverEndpointId, label: serverEndpointLabel },
      client, server, modules,
    };
    downloadText("waterwall-modular-profile.json", safeJson(profile));
  }
  async function importProfile(file: File | undefined) {
    if (!file) return;
    setProfileError("");
    try {
      const data = JSON.parse(await file.text()) as Record<string, unknown>;
      if (data.format !== "WWM-MODULAR-PROFILE" || data.version !== 1) {
        throw new Error("This file is not a supported WaterWall modular profile.");
      }
      const importedModules = data.modules;
      if (!Array.isArray(importedModules) || importedModules.length > 16) {
        throw new Error("The profile contains an invalid module list.");
      }
      const valid = importedModules.every((item) => (
        item && typeof item === "object"
        && typeof (item as SelectedModule).client_type === "string"
        && (item as SelectedModule).client_settings !== null
        && typeof (item as SelectedModule).client_settings === "object"
        && !Array.isArray((item as SelectedModule).client_settings)
        && (item as SelectedModule).server_settings !== null
        && typeof (item as SelectedModule).server_settings === "object"
        && !Array.isArray((item as SelectedModule).server_settings)
      ));
      if (!valid) throw new Error("One or more module entries are invalid.");
      setMode(data.mode === "advanced" ? "advanced" : "easy");
      invalidateBuild();
      const ce = data.client_endpoint as { id?: string; label?: string } | undefined;
      const se = data.server_endpoint as { id?: string; label?: string } | undefined;
      if (ce?.id) setClientEndpointId(ce.id);
      if (ce?.label) setClientEndpointLabel(ce.label);
      if (se?.id) setServerEndpointId(se.id);
      if (se?.label) setServerEndpointLabel(se.label);
      if (data.client && typeof data.client === "object") setClient(data.client as typeof initialClient);
      if (data.server && typeof data.server === "object") setServer(data.server as typeof initialServer);
      setModules(importedModules as SelectedModule[]);
      setResult(null);
      } catch (error) {
      setProfileError(error instanceof Error ? error.message : "Could not import profile.");
    }
  }

  const generatedForTransfer = useMemo<RemoteExitGeneratedConfigs | null>(() => {
    if (!result?.built || !result.artifacts) return null;
    return {
      client: result.artifacts.client.config as unknown as RemoteExitGeneratedConfigs["client"],
      server: result.artifacts.server.config as unknown as RemoteExitGeneratedConfigs["server"],
      pairs: result.pair_manifest.map((pair) => ({
        client_node: pair.client_node,
        server_node: pair.server_node,
      })),
    };
  }, [result]);

  const graphOnly = catalog?.items.filter((item) => item.composition === "advanced-graph-only") ?? [];

  return (
    <section className="modular-builder">
      <div className="modular-heading">
        <div>
          <div className="modular-eyebrow">GUIDED · MULTI-PROTOCOL STREAM BUILDER</div>
          <h2>Guided tunnel builder</h2>
          <p>Choose a supported stream protocol or layer. Its matching Server-side module is selected automatically.</p>
        </div>
        <div className="modular-mode-switch" role="group" aria-label="Builder mode">
          <button type="button" className={mode === "easy" ? "active" : ""} onClick={() => setMode("easy")}>Guided settings</button>
          <button type="button" className={mode === "advanced" ? "active" : ""} onClick={() => setMode("advanced")}>Expert settings</button>
        </div>
      </div>

      <div className="modular-scope-note">
        <ShieldCheck size={18} />
        <p><strong>More than one tunnel type.</strong> Guided settings include all stream pairs that this composer can safely assemble. UDP/datagram, WireGuard/TUN, proxy-protocol and branch/multipath layouts remain available in the full graph editor under Advanced tools; they are never forced into a TCP chain. Before live deployment, each endpoint must pass the applicable checks for its own installed Core build; schema validation alone is not proof of runtime support.</p>
      </div>

      {loadingCatalog && <div className="modular-empty">Loading WaterWall module schemas…</div>}
      {catalogError && <div className="modular-error"><XCircle size={16} />{catalogError}</div>}

      {catalog && <>
        <div className="modular-stats">
          <div><strong>{catalog.catalog_node_count}</strong><span>documented node types</span></div>
          <div><strong>{catalog.module_pair_count}</strong><span>schema-backed pairs</span></div>
          <div><strong>{catalog.easy_module_count + catalog.advanced_stream_module_count}</strong><span>Guided stream pairs</span></div>
          <div><strong>{catalog.module_pair_count - catalog.easy_module_count - catalog.advanced_stream_module_count}</strong><span>Other graph layouts</span></div>
        </div>

        <div className="modular-endpoints">
          <div className="modular-card">
            <h3>Client endpoint</h3>
            <div className="modular-grid-fields">
              {mode === "advanced" && <>
                <label className="modular-field"><span>Name / ID</span><input value={clientEndpointId} onChange={(event) => { setClientEndpointId(event.target.value); invalidateBuild(); }} /></label>
                <label className="modular-field"><span>Display label</span><input value={clientEndpointLabel} onChange={(event) => { setClientEndpointLabel(event.target.value); invalidateBuild(); }} /></label>
                <label className="modular-field"><span>Local listener address</span><input value={client.listen_address} onChange={(event) => { setClient({ ...client, listen_address: event.target.value }); invalidateBuild(); }} /></label>
                <label className="modular-field"><span>Local listener port</span><input type="number" min="1" max="65535" value={client.listen_port} onChange={(event) => { setClient({ ...client, listen_port: Number(event.target.value) }); invalidateBuild(); }} /></label>
              </>}
              <label className="modular-field"><span>Server public address</span><input value={client.remote_address} onChange={(event) => { setClient({ ...client, remote_address: event.target.value }); invalidateBuild(); }} placeholder="Server IP or domain" /></label>
              <label className="modular-field"><span>Server port</span><input type="number" min="1" max="65535" value={client.remote_port} onChange={(event) => {
                const port = Number(event.target.value);
                setClient({ ...client, remote_port: port });
                if (mode === "easy") setServer((current) => ({ ...current, listen_port: port }));
                invalidateBuild();
              }} /></label>
            </div>
          </div>
          <div className="modular-card">
            <h3>Server endpoint</h3>
            <div className="modular-grid-fields">
              {mode === "advanced" && <>
                <label className="modular-field"><span>Name / ID</span><input value={serverEndpointId} onChange={(event) => { setServerEndpointId(event.target.value); invalidateBuild(); }} /></label>
                <label className="modular-field"><span>Display label</span><input value={serverEndpointLabel} onChange={(event) => { setServerEndpointLabel(event.target.value); invalidateBuild(); }} /></label>
                <label className="modular-field"><span>Listener bind address</span><input value={server.listen_address} onChange={(event) => { setServer({ ...server, listen_address: event.target.value }); invalidateBuild(); }} /></label>
                <label className="modular-field"><span>Listener port</span><input type="number" min="1" max="65535" value={server.listen_port} onChange={(event) => { setServer({ ...server, listen_port: Number(event.target.value) }); invalidateBuild(); }} /></label>
              </>}
              <label className="modular-field"><span>Local service address on this Server</span><input value={server.destination_address} onChange={(event) => { setServer({ ...server, destination_address: event.target.value }); invalidateBuild(); }} /></label>
              <label className="modular-field"><span>Local service port</span><input type="number" min="1" max="65535" value={server.destination_port} onChange={(event) => { setServer({ ...server, destination_port: Number(event.target.value) }); invalidateBuild(); }} /></label>
            </div>
            <p className="modular-hint">{mode === "easy" ? "The Server listener uses the same port selected above. The default local bind is 127.0.0.1:1080 on the Client and 0.0.0.0 on the Server." : "The Client's Server port must equal the Server listener port. This composer does not change firewall rules or start either Core."}</p>
          </div>
        </div>

        <div className="modular-stack">
          <div className="modular-stack-heading">
            <div><h3>Choose tunnel layers</h3><p>Add only the layers you need. The matching Server side is assembled automatically in the correct reverse order.</p></div>
            <div className="modular-add-control">
              <select value={selectedType} onChange={(event) => setSelectedType(event.target.value)}>
                {options.map((item) => <option value={item.client_type} key={item.client_type}>{item.client_type} ↔ {item.server_type}</option>)}
              </select>
              <button type="button" className="modular-primary" onClick={addModule}><Plus size={15} /> Add module</button>
            </div>
          </div>
          {modules.length === 0 && <div className="modular-empty">No extra layer selected. The builder will create a direct TCP stream path. You can add Encryption, Mux, Header, Obfuscator, TLS or Reality when your design needs them.</div>}
          {selectedDefinitions.map(({ selected, definition }, index) => {
            if (!definition) return null;
            return (
              <article className="modular-module-card" key={selected.id}>
                <div className="modular-module-head">
                  <div className="modular-order">{index + 1}</div>
                  <div><strong>{selected.client_type}</strong><span>↔ {definition.server_type} · {definition.family}</span></div>
                  <div className="modular-module-actions">
                    {(selected.client_type === "EncryptionClient" || selected.client_type === "RealityClient") && (
                      <button
                        type="button"
                        className="modular-password-generate"
                        onClick={() => generateSharedEncryptionPassword(selected.id)}
                        title="Generate one strong random password and set it on both matching protocol nodes"
                      >
                        Generate shared password
                      </button>
                    )}
                    <button type="button" aria-label="Move module up" disabled={index === 0} onClick={() => moveModule(index, -1)}><ArrowUp size={15} /></button>
                    <button type="button" aria-label="Move module down" disabled={index === modules.length - 1} onClick={() => moveModule(index, 1)}><ArrowDown size={15} /></button>
                    <button type="button" aria-label="Remove module" onClick={() => removeModule(selected.id)}><Trash2 size={15} /></button>
                  </div>
                </div>
                <p className="modular-module-description">{definition.description}</p>
                <div className="modular-peer-grid">
                  <div className="modular-peer-panel">
                    <h4>Client: {selected.client_type}</h4>
                    <ModuleSettings definition={definition.client_schema} side="client" settings={selected.client_settings}
                      expert={mode === "advanced"} onChange={(name, value) => changeModuleSetting(selected.id, "client", name, value)} />
                  </div>
                  <div className="modular-peer-panel">
                    <h4>Server: {definition.server_type}</h4>
                    <ModuleSettings definition={definition.server_schema} side="server" settings={selected.server_settings}
                      expert={mode === "advanced"} onChange={(name, value) => changeModuleSetting(selected.id, "server", name, value)} />
                  </div>
                </div>
                {mode === "advanced" && <div className="modular-schema-note">
                  <a href={definition.documentation_url} target="_blank" rel="noreferrer">Official node reference</a>
                  <span>Schema: {definition.client_schema_status} · Installed Core support: shown after build validation</span>
                </div>}
              </article>
            );
          })}
        </div>

        <details className="modular-advanced-catalog">
          <summary>Other tunnel protocols and graph layouts ({graphOnly.length})</summary>
          <p>These protocol pairs are not missing. They need a topology designed for their transport or graph shape, so they are opened in the full graph editor under Advanced tools rather than inserted into this linear stream composer.</p>
          <div className="modular-other-pairs">
            {graphOnly.map((item) => <div key={item.client_type}>
              <strong>{item.client_type} ↔ {item.server_type}</strong><span>{item.family}</span><small>{item.composition_message}</small>
            </div>)}
          </div>
        </details>

        <div className="modular-actions">
          <button type="button" className="modular-primary" onClick={() => void build()} disabled={building || loadingCatalog}>
            <ShieldCheck size={16} /> {building ? "Validating and compiling…" : "Build and validate both configs"}
          </button>
          <button type="button" className="modular-secondary" onClick={saveProfile}><Save size={15} /> Save design</button>
          <label className="modular-upload"><FileUp size={15} /> Load design
            <input type="file" accept=".json,application/json" onChange={(event) => void importProfile(event.target.files?.[0])} />
          </label>
        </div>
        {profileError && <div className="modular-error"><XCircle size={16} />{profileError}</div>}
        <p className="modular-security-note">Saved design files can contain passwords, keys, certificate paths and other credentials. Keep them private and do not attach them to public issues or chats.</p>

        {buildError && <div className="modular-error"><XCircle size={16} />{buildError}</div>}
        {result && <div className="modular-result">
          <InstalledCoreCapabilityNotice validation={result} />
          <div className={"modular-result-state " + (result.built ? "success" : "failed")}>
            {result.built ? <CheckCircle2 size={18} /> : <AlertTriangle size={18} />}
            <strong>{result.built ? "Both endpoint configs compiled" : "Build needs correction"}</strong>
          </div>
          <p>{result.message}</p>
          {result.topology && <div className="modular-flow-grid">
            <div><h4>Client flow</h4><code>{result.topology.client_flow.join(" → ")}</code></div>
            <div><h4>Server flow</h4><code>{result.topology.server_flow.join(" → ")}</code></div>
          </div>}
          {result.errors?.length > 0 && <div className="modular-issues">
            <h4>Validation errors</h4>
            {result.errors.map((item, index) => <div key={item.path + "-" + index}><code>{item.path}</code><span>{item.message}</span></div>)}
          </div>}
          {result.warnings?.length > 0 && <div className="modular-issues warning">
            <h4>Important warnings</h4>
            {result.warnings.map((item, index) => <div key={item.path + "-" + index}><code>{item.path}</code><span>{item.message}</span></div>)}
          </div>}
          {result.built && result.artifacts && <section className="modular-save-draft">
            <h4>Save this pair to the private tunnel library</h4>
            <p>Use the exact same draft name and generated design on both Managers. Choose CLIENT on the Iran Manager and SERVER on the Germany Manager. This stores a private draft only; it does not write Core configuration or start/stop any service.</p>
            <div className="modular-grid-fields">
              <label className="modular-field">
                <span>Shared draft name</span>
                <input value={draftName} maxLength={80} onChange={(event) => { setDraftName(event.target.value); setDraftError(""); setDraftMessage(""); }} />
              </label>
              <label className="modular-field">
                <span>This Manager's local endpoint role</span>
                <select value={draftRole} onChange={(event) => { setDraftRole(event.target.value as "client" | "server"); setDraftError(""); setDraftMessage(""); }}>
                  <option value="client">CLIENT endpoint (Iran)</option>
                  <option value="server">SERVER endpoint (Germany)</option>
                </select>
              </label>
            </div>
            <div className="modular-actions">
              <button type="button" className="modular-primary" onClick={() => void saveCompiledDraft()} disabled={savingDraft || !draftName.trim()}>
                {savingDraft ? "Saving private draft…" : "Save as private draft"}
              </button>
            </div>
            {draftError && <div className="modular-error"><XCircle size={16} />{draftError}</div>}
            {draftMessage && <div className="modular-message" role="status">{draftMessage}</div>}
          </section>}
          {result.built && result.artifacts && <div className="modular-result-actions">
            <button type="button" className="modular-secondary" onClick={() => downloadText(result.artifacts!.client.file_name, safeJson(result.artifacts!.client.config))}><Download size={15} /> Download Client config</button>
            <button type="button" className="modular-secondary" onClick={() => downloadText(result.artifacts!.server.file_name, safeJson(result.artifacts!.server.config))}><Download size={15} /> Download Server config</button>
          </div>}
        </div>}

        <TemplateEndpointTransferPanel
          apiFetch={apiFetch}
          templateName={draftName}
          generated={generatedForTransfer}
          valid={Boolean(result?.built && result.artifacts)}
        />

        {mode === "advanced" && <details className="modular-runtime-deferred"><summary>Runtime validation and acceptance notes</summary><p>The exact-build isolated startup validator and its procedures remain preserved for engineering use. They are not part of the beginner connection flow. The archived procedures are available at <a href="https://github.com/hatinati2/WaterWall-Manager/tree/main/archive/deferred-runtime-validation-2026-12-11" target="_blank" rel="noreferrer">the runtime-validation archive</a>.</p></details>}
      </>}
    </section>
  );
}
