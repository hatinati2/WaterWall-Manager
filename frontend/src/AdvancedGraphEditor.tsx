import { useEffect, useId, useMemo, useRef, useState, type DragEvent } from "react";
import {
  AlertCircle, ArrowDown, ArrowUp, Cable, CheckCircle2, Download, FileUp, GitBranch,
  Plus, RefreshCw, Save, Trash2, Wrench, XCircle,
} from "lucide-react";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type JsonObject = Record<string, unknown>;
type SchemaValueCondition = {
  const?: unknown;
  enum?: unknown[];
};
type SchemaLogic = {
  required?: string[];
  properties?: Record<string, SchemaValueCondition>;
  allOf?: SchemaLogic[];
  anyOf?: SchemaLogic[];
  oneOf?: SchemaLogic[];
  not?: SchemaLogic;
  if?: SchemaLogic;
  then?: SchemaLogic;
  else?: SchemaLogic;
};
type SchemaCondition = SchemaLogic;
type SchemaConditionalBranch = SchemaLogic;
type SchemaConditionalRule = SchemaLogic;
type SchemaField = {
  type?: string;
  title?: string;
  description?: string;
  default?: unknown;
  const?: unknown;
  enum?: unknown[];
  oneOf?: SchemaField[];
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  uniqueItems?: boolean;
  pattern?: string;
  format?: string;
  deprecated?: boolean;
  properties?: Record<string, SchemaField>;
  required?: string[];
  items?: SchemaField;
  prefixItems?: SchemaField[];
  allOf?: SchemaConditionalRule[];
  additionalProperties?: boolean | SchemaField;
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
type GraphConnection = {
  sourceName: string;
  kind: "next" | "route" | "setting";
  label: string;
  index?: number;
  field?: string;
  targetField?: "target" | "next";
};

function parseGraphConnection(value: string): GraphConnection | null {
  try {
    const parsed: unknown = JSON.parse(value);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const candidate = parsed as Record<string, unknown>;
    if (
      typeof candidate.sourceName !== "string" ||
      !candidate.sourceName ||
      typeof candidate.label !== "string" ||
      !candidate.label ||
      !["next", "route", "setting"].includes(String(candidate.kind))
    ) return null;
    if (candidate.kind === "route") {
      if (
        !Number.isInteger(candidate.index) ||
        (candidate.targetField !== "target" && candidate.targetField !== "next")
      ) return null;
    }
    if (candidate.kind === "setting" && typeof candidate.field !== "string") return null;
    return candidate as GraphConnection;
  } catch {
    return null;
  }
}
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
type OutboundPeerProfile = {
  profile_id: string;
  remote_manager_id: string;
  remote_agent_id: string;
  remote_role: "client" | "server";
  host: string;
  port: number;
  server_hostname: string;
};
type ClientTransferResult = {
  transferred: boolean;
  transfer_id: string;
  remote_manager_id: string;
  name: string;
  local_role: "server";
  remote_role: "client";
  service_state: "stopped";
  started: false;
  message: string;
};
type ImportedEndpointDraftSummary = {
  endpoint_id: string;
  name: string;
  local_role: "client";
  status: "draft";
  node_count: number;
  source_code_sha256: string;
  created_at: number;
};
type ImportedEndpointDraftRecord = ImportedEndpointDraftSummary & { config: GraphConfig };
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
type GraphConnectionCheck = {
  status?: string;
  kind?: string;
  from_node?: string;
  to_node?: string;
  from_type?: string;
  to_type?: string;
  through_node?: string;
  through_type?: string;
  left_edge?: string;
  right_edge?: string;
  left_side?: string;
  right_side?: string;
  relation?: string;
  reason?: string;
  message?: string;
  paths?: string[];
  from_output?: string;
  to_input?: string;
  recommended_bridges?: string[];
};
type GraphValidationSummary = {
  node_count?: number;
  connections_checked?: number;
  connection_checks?: GraphConnectionCheck[];
};
type EndpointGraphValidation = GraphValidationSummary | null;
type PairValidationSummary = {
  valid?: boolean;
  pair_count?: number;
  client?: { node_count?: number };
  server?: { node_count?: number };
  client_graph?: EndpointGraphValidation;
  server_graph?: EndpointGraphValidation;
};
type CompileResult = {
  compiled: boolean;
  message: string;
  errors: Array<{ path: string; message: string }>;
  warnings: Array<{ path: string; message: string }>;
  artifacts: { client: CompileArtifact; server: CompileArtifact } | null;
  pair_manifest: Array<{ client_node: string; server_node: string; client_type: string; server_type: string }>;
  validation?: PairValidationSummary;
  capability_report?: Record<string, unknown>;
  activation_allowed?: boolean;
  operational_validation_performed?: boolean;
};

function ConnectionDiagnostics({
  title, validation,
}: {
  title: string;
  validation?: EndpointGraphValidation;
}) {
  if (!validation) {
    return (
      <section className="advanced-graph-connection-diagnostics" aria-label={`${title} graph connection diagnostics`}>
        <h4>{title} graph connections</h4>
        <p>Graph-level connection diagnostics were not returned. This is not confirmation of compatibility.</p>
      </section>
    );
  }

  const checks = Array.isArray(validation.connection_checks) ? validation.connection_checks : [];
  const checked = typeof validation.connections_checked === "number"
    ? validation.connections_checked
    : checks.length;
  const compatible = checks.filter((check) => check.status === "compatible").length;
  const incompatible = checks.filter((check) => check.status === "incompatible").length;
  const review = checks.length - compatible - incompatible;

  function statusLabel(status?: string) {
    if (status === "compatible") return "Compatible";
    if (status === "incompatible") return "Incompatible";
    if (status === "ambiguous") return "Ambiguous";
    return "Needs review";
  }

  function nodeLabel(name?: string, type?: string) {
    if (!name) return "";
    return type ? `${name} (${type})` : name;
  }

  return (
    <section className="advanced-graph-connection-diagnostics" aria-label={`${title} graph connection diagnostics`}>
      <div className="advanced-graph-connection-diagnostics-heading">
        <h4>{title} graph connections</h4>
        <span>{checked} checked · {compatible} compatible · {incompatible} incompatible · {review} need review</span>
      </div>
      {checks.length === 0 ? (
        <p className="advanced-graph-connection-empty">No connection checks were returned for this graph. This is not a compatibility guarantee.</p>
      ) : (
        <div className="advanced-graph-connection-list">
          {checks.map((check, index) => {
            const statusClass = ["compatible", "incompatible", "ambiguous"].includes(check.status ?? "")
              ? check.status!
              : "unknown";
            const nodeChain = [
              nodeLabel(check.from_node, check.from_type),
              nodeLabel(check.through_node, check.through_type),
              nodeLabel(check.to_node, check.to_type),
            ].filter(Boolean).join(" → ");
            const relationEdges = [check.left_edge, check.right_edge].filter(Boolean);
            const kindLabel = check.kind === "relative-layer-relation"
              ? "Relative layer relation"
              : check.kind === "registered-layer-relation"
                ? (check.reason ? `Registered relation · ${check.reason}` : "Registered layer relation")
                : "Direct connection";
            return (
              <article className={`advanced-graph-connection-check ${statusClass}`} key={`${check.from_node ?? "edge"}-${check.to_node ?? "target"}-${index}`}>
                <div className="advanced-graph-connection-check-heading">
                  <span className={`advanced-graph-connection-status ${statusClass}`}>{statusLabel(check.status)}</span>
                  <span className="advanced-graph-connection-kind">{kindLabel}</span>
                </div>
                {nodeChain && <strong className="advanced-graph-connection-chain">{nodeChain}</strong>}
                {relationEdges.length > 0 && (
                  <div className="advanced-graph-connection-relation">
                    {relationEdges.map((edge, edgeIndex) => <code key={edgeIndex}>{edge}</code>)}
                    {check.relation && <small>Required relation: {check.relation}</small>}
                  </div>
                )}
                {(check.from_output || check.to_input) && (
                  <div className="advanced-graph-connection-contracts">
                    {check.from_output && <span><b>Output</b> {check.from_output}</span>}
                    {check.to_input && <span><b>Input</b> {check.to_input}</span>}
                  </div>
                )}
                <p>{check.message || "The validator did not provide a detail message for this connection."}</p>
                {Array.isArray(check.paths) && check.paths.length > 0 && (
                  <div className="advanced-graph-connection-paths">
                    {check.paths.map((path) => <code key={path}>{path}</code>)}
                  </div>
                )}
                {Array.isArray(check.recommended_bridges) && check.recommended_bridges.length > 0 && (
                  <div className="advanced-graph-connection-bridges">
                    <b>Suggested bridge nodes</b>
                    <span>{check.recommended_bridges.join(" · ")}</span>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}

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

function schemaInitialValue(field: SchemaField, depth = 0): unknown {
  if (depth > 8) return undefined;
  if (Object.prototype.hasOwnProperty.call(field, "const")) {
    try { return JSON.parse(JSON.stringify(field.const)) as unknown; }
    catch { return undefined; }
  }
  if (field.default !== undefined) {
    try { return JSON.parse(JSON.stringify(field.default)) as unknown; }
    catch { return undefined; }
  }
  const type = field.type ?? field.oneOf?.find((item) => item.type)?.type;
  if (type === "object") return seedRequiredObject(field, depth + 1);
  if (type === "array") return [];
  if (type === "string") return "";
  if (type === "boolean") return false;
  return undefined;
}

function seedRequiredObject(field: SchemaField, depth = 0): JsonObject {
  if (depth > 8) return {};
  const result: JsonObject = {};
  for (const name of field.required ?? []) {
    const child = field.properties?.[name];
    if (!child) continue;
    const value = schemaInitialValue(child, depth + 1);
    if (value !== undefined) result[name] = value;
  }
  return result;
}

function schemaArrayItemValue(field: SchemaField): unknown {
  const value = schemaInitialValue(field);
  if (value !== undefined) return value;
  const type = field.type ?? field.oneOf?.find((item) => item.type)?.type;
  if (type === "integer" || type === "number") return field.minimum ?? 0;
  if (type === "object") return {};
  return "";
}

function defaultSettings(schema: NodeSchema | null): JsonObject {
  const section = schema?.properties?.settings;
  const fields = section?.properties ?? {};
  const required = new Set(section?.required ?? []);
  const values: JsonObject = {};
  for (const [name, field] of Object.entries(fields)) {
    const vendor = field["x-waterwall-defaults"];
    const value = field.default !== undefined ? field.default : vendor?.normal_lines ?? vendor?.default;
    if (value !== undefined) {
      try { values[name] = JSON.parse(JSON.stringify(value)) as unknown; }
      catch { /* Invalid catalogue defaults remain absent and are reported by validation. */ }
    } else if (required.has(name)) {
      const initial = schemaInitialValue(field);
      if (initial !== undefined) values[name] = initial;
    }
  }
  return values;
}

function fieldEnum(field: SchemaField): unknown[] {
  if (field.enum) return field.enum;
  const alternatives = field.oneOf ?? [];
  if (alternatives.length > 0 && alternatives.every((item) => (
    Array.isArray(item.enum) || item.const !== undefined
  ))) return alternatives.flatMap((item) => item.enum ?? [item.const]);
  if (field.const !== undefined) return [field.const];
  return [];
}

function fieldSuggestions(field: SchemaField): unknown[] {
  if (field.enum) return field.enum;
  return (field.oneOf ?? []).flatMap((item) => item.enum ?? (item.const !== undefined ? [item.const] : []));
}


type SchemaValueConstraint = {
  const?: unknown;
  enum?: unknown[];
  reason: string;
};
type ConditionalAlternativeGroup = {
  alternatives: string[][];
};
type ConditionalFieldState = {
  required: Set<string>;
  prohibitedReasons: Map<string, string>;
  requiredReasons: Map<string, string>;
  valueConstraints: Map<string, SchemaValueConstraint>;
  alternativeGroups: ConditionalAlternativeGroup[];
};

function schemaConditionMatches(
  condition: SchemaLogic,
  value: JsonObject,
  depth = 0,
): boolean {
  if (depth > 12) return false;
  for (const requiredName of condition.required ?? []) {
    if (value[requiredName] === undefined) return false;
  }
  for (const [name, rule] of Object.entries(condition.properties ?? {})) {
    const actual = value[name];
    if (actual === undefined) continue;
    if (Object.prototype.hasOwnProperty.call(rule, "const") && !Object.is(actual, rule.const)) {
      return false;
    }
    if (rule.enum && !rule.enum.some((candidate) => Object.is(candidate, actual))) {
      return false;
    }
  }
  if (condition.allOf && !condition.allOf.every((item) => schemaConditionMatches(item, value, depth + 1))) {
    return false;
  }
  if (condition.anyOf && !condition.anyOf.some((item) => schemaConditionMatches(item, value, depth + 1))) {
    return false;
  }
  if (condition.oneOf) {
    const matches = condition.oneOf.filter((item) => schemaConditionMatches(item, value, depth + 1)).length;
    if (matches !== 1) return false;
  }
  if (condition.not && schemaConditionMatches(condition.not, value, depth + 1)) {
    return false;
  }
  if (condition.if) {
    const branch = schemaConditionMatches(condition.if, value, depth + 1)
      ? condition.then
      : condition.else;
    if (branch && !schemaConditionMatches(branch, value, depth + 1)) return false;
  }
  return true;
}

function schemaConditionDescription(condition: SchemaLogic): string {
  const parts: string[] = [];
  const described = new Set<string>();
  for (const [name, rule] of Object.entries(condition.properties ?? {})) {
    if (Object.prototype.hasOwnProperty.call(rule, "const")) {
      parts.push(`${name} = ${String(rule.const)}`);
      described.add(name);
    } else if (rule.enum?.length) {
      parts.push(`${name} is ${rule.enum.map(String).join(" or ")}`);
      described.add(name);
    }
  }
  for (const name of condition.required ?? []) {
    if (!described.has(name)) parts.push(`${name} is set`);
  }
  return parts.length ? parts.join(" and ") : "the selected settings";
}

function conditionalFieldState(
  schema: SchemaField | undefined,
  value: JsonObject,
  includeRootValueConstraints = false,
): ConditionalFieldState {
  const required = new Set(schema?.required ?? []);
  const prohibitedReasons = new Map<string, string>();
  const requiredReasons = new Map<string, string>();
  const valueConstraints = new Map<string, SchemaValueConstraint>();
  const alternativeGroups: ConditionalAlternativeGroup[] = [];

  function addProhibited(fields: string[], reason: string) {
    for (const name of fields) {
      const previous = prohibitedReasons.get(name);
      prohibitedReasons.set(name, previous ? `${previous}; ${reason}` : reason);
    }
  }

  function addRequired(fields: string[], reason: string) {
    for (const name of fields) {
      required.add(name);
      const previous = requiredReasons.get(name);
      requiredReasons.set(name, previous ? `${previous}; ${reason}` : reason);
    }
  }

  function simpleRequiredAlternatives(logic: SchemaLogic): string[][] | null {
    const alternatives = logic.anyOf ?? [];
    if (!alternatives.length || !alternatives.every((item) => (
      item.required?.length === 1
      && Object.keys(item).every((key) => key === "required")
    ))) return null;
    return alternatives.map((item) => item.required!);
  }

  function applySchemaRule(
    rule: SchemaLogic | undefined,
    inheritedReason = "",
    depth = 0,
    activeConditionalBranch = false,
  ) {
    if (!rule || depth > 12) return;
    if (rule.required?.length) addRequired(rule.required, inheritedReason || "the selected schema branch");

    for (const [name, constraint] of Object.entries(rule.properties ?? {})) {
      if (constraint.const !== undefined || constraint.enum?.length) {
        valueConstraints.set(name, { ...constraint, reason: inheritedReason || "the selected schema branch" });
      }
    }

    for (const child of rule.allOf ?? []) {
      applySchemaRule(child, inheritedReason, depth + 1, activeConditionalBranch);
    }

    if (rule.if) {
      const matches = schemaConditionMatches(rule.if, value);
      const reason = schemaConditionDescription(rule.if);
      // A not.required inside an active if/then/else branch is a field-level
      // exclusion rule, as in the existing Header/TLS/HTTP Proxy schemas.
      applySchemaRule(matches ? rule.then : rule.else, reason, depth + 1, true);
    }

    if (rule.not?.required?.length) {
      const allExcludedFieldsArePresent = rule.not.required.every((name) => (
        value[name] !== undefined && value[name] !== null && value[name] !== ""
      ));
      if (activeConditionalBranch || allExcludedFieldsArePresent) {
        addProhibited(
          rule.not.required,
          inheritedReason || `Only one of ${rule.not.required.join(" and ")} may be set at a time`,
        );
      }
    }

    const excludedAlternatives = rule.not ? simpleRequiredAlternatives(rule.not) : null;
    if (excludedAlternatives) {
      addProhibited(
        excludedAlternatives.flat(),
        inheritedReason || "these fields are excluded by the active schema condition",
      );
    }

    const alternatives = rule.anyOf?.map((item) => item.required ?? []) ?? [];
    if (alternatives.length > 1 && alternatives.every((fields) => fields.length > 0)) {
      alternativeGroups.push({ alternatives });
    }
  }

  // A selected oneOf object branch can declare its discriminator with root-level
  // const/enum constraints (for example resolve: true/false). Apply these only
  // when the caller is rendering a selected union branch; ordinary object forms
  // retain their established field behavior.
  if (includeRootValueConstraints) {
    for (const [name, constraint] of Object.entries(schema?.properties ?? {})) {
      if (constraint.const !== undefined || constraint.enum?.length) {
        valueConstraints.set(name, { ...constraint, reason: "the selected schema branch" });
      }
    }
  }

  for (const rule of schema?.allOf ?? []) applySchemaRule(rule);

  // Required wins if a source schema accidentally describes the same field in both sets.
  for (const name of required) prohibitedReasons.delete(name);
  return { required, prohibitedReasons, requiredReasons, valueConstraints, alternativeGroups };
}

function ConditionalAlternativeGuidance({
  groups, value,
}: {
  groups: ConditionalAlternativeGroup[];
  value: JsonObject;
}) {
  if (!groups.length) return null;
  return (
    <div className="advanced-graph-conditional-alternative-list">
      {groups.map((group, index) => {
        const satisfied = group.alternatives.find((fields) => fields.every((name) => (
          value[name] !== undefined && value[name] !== null && value[name] !== ""
        )));
        const choices = group.alternatives.map((fields) => fields.join(" + ")).join(" OR ");
        return (
          <div className="advanced-graph-conditional-alternative" role="note" key={index}>
            <strong>Provide one of: {choices}</strong>
            <small>{satisfied ? `Satisfied by: ${satisfied.join(" + ")}.` : "No alternative is selected yet."}</small>
          </div>
        );
      })}
    </div>
  );
}

function fieldType(field: SchemaField): string {
  return field.type ?? field.oneOf?.find((item) => item.type)?.type
    ?? (field.properties ? "object" : field.items || field.prefixItems ? "array" : "string");
}

function isSensitiveSettingName(name: string): boolean {
  return /(?:^pass$|password|secret|private.?key|pre.?shared.?key|token)/i.test(name);
}

type SimpleOneOfKind = "string" | "integer" | "number" | "boolean" | "numeric-range";

function simpleOneOfKind(option: SchemaField): SimpleOneOfKind | null {
  const type = option.type;
  if (type === "string" || type === "integer" || type === "number" || type === "boolean") return type;
  if (
    type === "array"
    && option.prefixItems?.length === 2
    && option.prefixItems.every((item) => item.type === "integer" || item.type === "number")
  ) return "numeric-range";
  return null;
}

function simpleOneOfVariants(field: SchemaField): SchemaField[] | null {
  const variants = field.oneOf ?? [];
  if (variants.length < 2 || !variants.every((item) => simpleOneOfKind(item) !== null)) return null;
  const kinds = variants.map((item) => simpleOneOfKind(item));
  const distinctKinds = new Set(kinds);
  const hasPresetAndPattern = variants.some((item) => Boolean(item.enum?.length))
    && variants.some((item) => Boolean(item.pattern));
  if (distinctKinds.size > 1 || hasPresetAndPattern) return variants;
  return null;
}

function objectOneOfVariants(field: SchemaField): SchemaField[] | null {
  const variants = field.oneOf ?? [];
  if (variants.length < 2) return null;
  return variants.every((variant) => (
    (variant.type === "object" || Boolean(variant.properties))
    && Boolean(variant.properties)
  )) ? variants : null;
}

function objectOneOfVariantMatch(variant: SchemaField, value: JsonObject): boolean | null {
  const properties = variant.properties ?? {};
  for (const name of variant.required ?? []) {
    if (value[name] === undefined) return false;
  }

  let discriminators = 0;
  for (const [name, field] of Object.entries(properties)) {
    const hasConst = Object.prototype.hasOwnProperty.call(field, "const");
    const hasEnum = Boolean(field.enum?.length);
    if (!hasConst && !hasEnum) continue;
    discriminators += 1;
    const actual = value[name];
    if (actual === undefined) {
      if ((variant.required ?? []).includes(name)) return false;
      continue;
    }
    if (hasConst && !Object.is(actual, field.const)) return false;
    if (hasEnum && !field.enum!.some((candidate) => Object.is(candidate, actual))) return false;
  }
  return discriminators > 0 ? true : null;
}

function inferObjectOneOfIndex(variants: SchemaField[], value: unknown): number | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const objectValue = value as JsonObject;
  const matches = variants.flatMap((variant, index) => (
    objectOneOfVariantMatch(variant, objectValue) === true ? [index] : []
  ));
  return matches.length === 1 ? matches[0] : null;
}

function oneOfObjectVariantLabel(variant: SchemaField, index: number): string {
  const properties = variant.properties ?? {};
  for (const [name, field] of Object.entries(properties)) {
    if (Object.prototype.hasOwnProperty.call(field, "const")) {
      return `${name}: ${String(field.const)}`;
    }
    if (field.enum?.length && (variant.required ?? []).includes(name)) {
      return `${name}: ${field.enum.map(String).join(" / ")}`;
    }
  }
  const description = variant.title ?? variant.description;
  return description ? description.split(/[.!?]/, 1)[0].slice(0, 100) : `Option ${index + 1}`;
}

function seedOneOfObjectVariant(variant: SchemaField, depth = 0): JsonObject {
  if (depth > 8) return {};
  const result: JsonObject = {};
  const required = new Set(variant.required ?? []);
  for (const [name, field] of Object.entries(variant.properties ?? {})) {
    if (!required.has(name) && field.default === undefined
      && !Object.prototype.hasOwnProperty.call(field, "const")) continue;
    const value = schemaInitialValue(field, depth + 1);
    if (value !== undefined) result[name] = value;
  }
  return result;
}

function inferOneOfIndex(variants: SchemaField[], value: unknown): number {
  if (Array.isArray(value)) {
    const index = variants.findIndex((item) => simpleOneOfKind(item) === "numeric-range");
    if (index >= 0) return index;
  }
  if (typeof value === "number") {
    const preferred = Number.isInteger(value) ? "integer" : "number";
    const index = variants.findIndex((item) => simpleOneOfKind(item) === preferred);
    if (index >= 0) return index;
  }
  if (typeof value === "boolean") {
    const index = variants.findIndex((item) => simpleOneOfKind(item) === "boolean");
    if (index >= 0) return index;
  }
  if (typeof value === "string") {
    const enumIndex = variants.findIndex((item) => simpleOneOfKind(item) === "string" && item.enum?.includes(value));
    if (enumIndex >= 0) return enumIndex;
    const patternIndex = variants.findIndex((item) => simpleOneOfKind(item) === "string" && Boolean(item.pattern));
    if (patternIndex >= 0) return patternIndex;
  }
  return 0;
}

function oneOfVariantLabel(option: SchemaField): string {
  const kind = simpleOneOfKind(option);
  if (kind === "numeric-range") return "Two-number range";
  if (kind === "string" && option.enum?.length) return "Preset value";
  if (kind === "string" && option.pattern) return "Custom value";
  if (kind === "integer") return "Integer";
  if (kind === "number") return "Number";
  if (kind === "boolean") return "True / false";
  return "Text";
}

function OneOfObjectSchemaFieldEditor({
  name, field, required, value, onChange, variants,
}: {
  name: string;
  field: SchemaField;
  required: boolean;
  value: unknown;
  onChange: (value: unknown) => void;
  variants: SchemaField[];
}) {
  const [selectedIndex, setSelectedIndex] = useState(() => inferObjectOneOfIndex(variants, value) ?? 0);
  const manualSelection = useRef(false);
  const selected = variants[selectedIndex] ?? variants[0];
  const properties = selected.properties ?? {};
  const isObject = value !== undefined && value !== null && typeof value === "object" && !Array.isArray(value);
  const objectValue: JsonObject = isObject ? value as JsonObject : {};
  const nestedState = conditionalFieldState(selected, objectValue, true);
  const additionalNames = Object.keys(objectValue).filter((key) => !Object.prototype.hasOwnProperty.call(properties, key));
  const disallowAdditional = selected.additionalProperties === false;

  useEffect(() => {
    if (manualSelection.current) {
      if (objectOneOfVariantMatch(selected, objectValue) === true) manualSelection.current = false;
      return;
    }
    const inferred = inferObjectOneOfIndex(variants, value);
    if (inferred !== null) setSelectedIndex(inferred);
  }, [value, variants, selectedIndex]);

  function updateProperty(propertyName: string, nextValue: unknown) {
    const next = { ...objectValue };
    if (nextValue === undefined) delete next[propertyName];
    else next[propertyName] = nextValue;
    onChange(next);
  }

  function removeAdditionalProperty(propertyName: string) {
    const next = { ...objectValue };
    delete next[propertyName];
    onChange(next);
  }

  return (
    <div className="advanced-graph-schema-union" role="group" aria-label={name + " object alternatives"}>
      <div className="advanced-graph-schema-group-heading">
        <div>
          <span>{name}{required ? " *" : ""}</span>
          {field.description && <small>{field.description}</small>}
        </div>
        {isObject && !required && (
          <button type="button" className="advanced-graph-small-button" onClick={() => onChange(undefined)}>
            Remove object
          </button>
        )}
      </div>
      <label className="advanced-graph-field">
        <span>Object form</span>
        <select
          aria-label={name + " format"}
          value={String(selectedIndex)}
          onChange={(event) => {
            manualSelection.current = true;
            setSelectedIndex(Number(event.target.value));
          }}
        >
          {variants.map((variant, index) => (
            <option value={String(index)} key={index}>{oneOfObjectVariantLabel(variant, index)}</option>
          ))}
        </select>
      </label>
      {!isObject && !required ? (
        <button
          type="button"
          className="advanced-graph-small-button"
          aria-label={"Add object " + name}
          onClick={() => onChange(seedOneOfObjectVariant(selected))}
        >
          <Plus size={12} /> Add object
        </button>
      ) : (
        <>
          <div className="advanced-graph-schema-nested-grid">
            {Object.entries(properties).map(([childName, childField]) => (
              <ConditionalSchemaFieldEditor
                key={childName}
                name={childName}
                field={childField}
                required={nestedState.required.has(childName)}
                requiredReason={nestedState.requiredReasons.get(childName)}
                prohibitedReason={nestedState.prohibitedReasons.get(childName)}
                valueConstraint={nestedState.valueConstraints.get(childName)}
                value={objectValue[childName]}
                depth={1}
                onChange={(nextValue) => updateProperty(childName, nextValue)}
              />
            ))}
          </div>
          {additionalNames.length > 0 && disallowAdditional && (
            <div className="advanced-graph-schema-conflicts">
              {additionalNames.map((propertyName) => (
                <div className="advanced-graph-conditional-conflict" role="alert" key={propertyName}>
                  <div>
                    <strong>{propertyName} is not allowed in the selected {name} form</strong>
                    <small>The existing value is preserved until you explicitly remove it.</small>
                  </div>
                  <button
                    type="button"
                    className="advanced-graph-small-button"
                    aria-label={"Remove conflicting " + propertyName}
                    onClick={() => removeAdditionalProperty(propertyName)}
                  >Remove conflicting value</button>
                </div>
              ))}
            </div>
          )}
          {additionalNames.length > 0 && !disallowAdditional && (
            <div className="advanced-graph-schema-group">
              <strong>Additional existing values</strong>
              <small>These values are outside the visible fields of this variant and remain preserved.</small>
              <JsonValueEditor
                value={Object.fromEntries(additionalNames.map((propertyName) => [propertyName, objectValue[propertyName]]))}
                onChange={(nextExtras) => {
                  if (!nextExtras || typeof nextExtras !== "object" || Array.isArray(nextExtras)) return;
                  const next = { ...objectValue };
                  for (const propertyName of additionalNames) delete next[propertyName];
                  Object.assign(next, nextExtras as JsonObject);
                  onChange(next);
                }}
              />
            </div>
          )}
        </>
      )}
      {field.deprecated && <small className="advanced-graph-schema-deprecated">Deprecated field</small>}
    </div>
  );
}

function OneOfSchemaFieldEditor({
  name, field, required, value, onChange, variants,
}: {
  name: string;
  field: SchemaField;
  required: boolean;
  value: unknown;
  onChange: (value: unknown) => void;
  variants: SchemaField[];
}) {
  const [selectedIndex, setSelectedIndex] = useState(() => inferOneOfIndex(variants, value));
  const preserveSelectedIndexOnClear = useRef(false);
  useEffect(() => {
    if (preserveSelectedIndexOnClear.current) {
      preserveSelectedIndexOnClear.current = false;
      return;
    }
    setSelectedIndex(inferOneOfIndex(variants, value));
  }, [value, variants]);

  const selected = variants[selectedIndex] ?? variants[0];
  const kind = simpleOneOfKind(selected);
  const currentRange = Array.isArray(value) ? value : [];
  const enumValues = selected.enum ?? (selected.const === undefined ? [] : [selected.const]);

  function updateRangePart(index: number, raw: string) {
    const next: unknown[] = [currentRange[0] ?? null, currentRange[1] ?? null];
    next[index] = raw === "" ? null : Number(raw);
    onChange(next);
  }

  return (
    <div className="advanced-graph-schema-union" role="group" aria-label={name + " value alternatives"}>
      <div className="advanced-graph-schema-group-heading">
        <div>
          <span>{name}{required ? " *" : ""}</span>
          {field.description && <small>{field.description}</small>}
        </div>
      </div>
      <label className="advanced-graph-field">
        <span>Value form</span>
        <select
          aria-label={name + " format"}
          value={String(selectedIndex)}
          onChange={(event) => {
            const nextIndex = Number(event.target.value);
            setSelectedIndex(nextIndex);
            if (value !== undefined) preserveSelectedIndexOnClear.current = true;
            onChange(undefined);
          }}
        >
          {variants.map((option, index) => (
            <option value={String(index)} key={index}>{oneOfVariantLabel(option)}</option>
          ))}
        </select>
      </label>
      {kind === "numeric-range" ? (
        <div className="advanced-graph-schema-range">
          {selected.prefixItems?.slice(0, 2).map((part, index) => (
            <label className="advanced-graph-field" key={index}>
              <span>{index === 0 ? "Range start" : "Range end"}</span>
              <input
                type="number"
                aria-label={name + (index === 0 ? " range start" : " range end")}
                min={part.minimum}
                max={part.maximum}
                step={part.type === "integer" ? 1 : "any"}
                value={typeof currentRange[index] === "number" ? String(currentRange[index]) : ""}
                onChange={(event) => updateRangePart(index, event.target.value)}
              />
              {(part.minimum !== undefined || part.maximum !== undefined) && (
                <small>Allowed range: {part.minimum ?? "no minimum"} – {part.maximum ?? "no maximum"}</small>
              )}
            </label>
          ))}
        </div>
      ) : kind === "string" && enumValues.length > 0 ? (
        <label className="advanced-graph-field">
          <span>Preset</span>
          <select
            aria-label={name + " preset"}
            value={typeof value === "string" && enumValues.includes(value) ? JSON.stringify(value) : ""}
            onChange={(event) => onChange(event.target.value === "" ? undefined : JSON.parse(event.target.value) as unknown)}
          >
            <option value="">Choose preset</option>
            {enumValues.map((choice, index) => (
              <option value={JSON.stringify(choice)} key={index}>{String(choice)}</option>
            ))}
          </select>
        </label>
      ) : kind === "string" ? (
        <label className="advanced-graph-field">
          <span>Custom value</span>
          <input
            type={isSensitiveSettingName(name) ? "password" : "text"}
            aria-label={name + " custom value"}
            pattern={selected.pattern}
            minLength={selected.minLength}
            maxLength={selected.maxLength}
            value={typeof value === "string" && !variants.some((option) => option.enum?.includes(value)) ? value : ""}
            onChange={(event) => onChange(event.target.value === "" ? undefined : event.target.value)}
          />
          {selected.pattern && <small>Expected format: {selected.pattern}</small>}
        </label>
      ) : kind === "integer" || kind === "number" ? (
        <label className="advanced-graph-field">
          <span>{kind === "integer" ? "Integer value" : "Number value"}</span>
          <input
            type="number"
            aria-label={name + " numeric value"}
            min={selected.minimum}
            max={selected.maximum}
            step={kind === "integer" ? 1 : "any"}
            value={typeof value === "number" ? String(value) : ""}
            onChange={(event) => onChange(event.target.value === "" ? undefined : Number(event.target.value))}
          />
          {(selected.minimum !== undefined || selected.maximum !== undefined) && (
            <small>Allowed range: {selected.minimum ?? "no minimum"} – {selected.maximum ?? "no maximum"}</small>
          )}
        </label>
      ) : (
        <label className="advanced-graph-check-field">
          <input type="checkbox" checked={value === true} onChange={(event) => onChange(event.target.checked)} />
          <span>Enabled</span>
        </label>
      )}
      {field.deprecated && <small className="advanced-graph-schema-deprecated">Deprecated field</small>}
    </div>
  );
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
  name, field, required, value, onChange, depth = 0,
}: {
  name: string;
  field: SchemaField;
  required: boolean;
  value: unknown;
  onChange: (value: unknown) => void;
  depth?: number;
}) {
  const inputId = useId();
  const choices = fieldEnum(field);
  const suggestions = fieldSuggestions(field);
  const type = fieldType(field);
  const unionTypes = [...new Set((field.oneOf ?? []).map((option) => option.type).filter((item): item is string => Boolean(item)))];
  const mixedUnion = unionTypes.length > 1;
  const enumOnly = Boolean(field.enum) || Boolean(
    field.oneOf?.length && field.oneOf.every((item) => Array.isArray(item.enum) || item.const !== undefined)
  ) || field.const !== undefined;
  const password = isSensitiveSettingName(name);
  const tooDeep = depth >= 8;
  const objectVariants = objectOneOfVariants(field);
  const oneOfVariants = simpleOneOfVariants(field);

  if (!tooDeep && objectVariants) {
    return (
      <OneOfObjectSchemaFieldEditor
        name={name}
        field={field}
        required={required}
        value={value}
        onChange={onChange}
        variants={objectVariants}
      />
    );
  }

  if (!tooDeep && oneOfVariants) {
    return (
      <OneOfSchemaFieldEditor
        name={name}
        field={field}
        required={required}
        value={value}
        onChange={onChange}
        variants={oneOfVariants}
      />
    );
  }

  if (!tooDeep && !mixedUnion && type === "object" && field.properties) {
    const present = value !== undefined && value !== null;
    const objectValue = present && typeof value === "object" && !Array.isArray(value) ? value as JsonObject : {};
    const nestedState = conditionalFieldState(field, objectValue);
    return (
      <div className="advanced-graph-schema-group" role="group" aria-label={name + " object"}>
        <div className="advanced-graph-schema-group-heading">
          <div>
            <span>{name}{required ? " *" : ""}</span>
            {field.description && <small>{field.description}</small>}
          </div>
          {present && !required && (
            <button type="button" className="advanced-graph-small-button" onClick={() => onChange(undefined)}>
              Remove object
            </button>
          )}
        </div>
        {!present && !required ? (
          <button type="button" className="advanced-graph-small-button" aria-label={"Add object " + name}
            onClick={() => onChange(seedRequiredObject(field))}>
            <Plus size={12} /> Add object
          </button>
        ) : (
          <>
            <ConditionalAlternativeGuidance groups={nestedState.alternativeGroups} value={objectValue} />
            <div className="advanced-graph-schema-nested-grid">
            {Object.entries(field.properties).map(([childName, childField]) => (
              <ConditionalSchemaFieldEditor
                key={childName}
                name={childName}
                field={childField}
                required={nestedState.required.has(childName)}
                requiredReason={nestedState.requiredReasons.get(childName)}
                prohibitedReason={nestedState.prohibitedReasons.get(childName)}
                valueConstraint={nestedState.valueConstraints.get(childName)}
                value={objectValue[childName]}
                depth={depth + 1}
                onChange={(childValue) => {
                  const next: JsonObject = { ...seedRequiredObject(field, depth + 1), ...objectValue };
                  if (childValue === undefined) delete next[childName];
                  else next[childName] = childValue;
                  onChange(Object.keys(next).length > 0 || required ? next : undefined);
                }}
              />
            ))}
            </div>
          </>
        )}
        {field.deprecated && <small className="advanced-graph-schema-deprecated">Deprecated field</small>}
      </div>
    );
  }

  if (!tooDeep && !mixedUnion && type === "array" && (field.items || field.prefixItems?.length)) {
    const present = Array.isArray(value);
    const items = present ? value as unknown[] : [];
    const minimumItems = field.minItems ?? 0;
    const tupleLimit = field.prefixItems && !field.items ? field.prefixItems.length : undefined;
    const maximumItems = field.maxItems ?? tupleLimit;
    const canAdd = maximumItems === undefined || items.length < maximumItems;
    if (!present && !required && minimumItems === 0) {
      return (
        <div className="advanced-graph-schema-list" role="group" aria-label={name + " items"}>
          <div className="advanced-graph-schema-group-heading">
            <div><span>{name}</span>{field.description && <small>{field.description}</small>}</div>
          </div>
          <button type="button" className="advanced-graph-small-button" aria-label={"Add list " + name}
            onClick={() => onChange([])}>
            <Plus size={12} /> Add list
          </button>
          {field.deprecated && <small className="advanced-graph-schema-deprecated">Deprecated field</small>}
        </div>
      );
    }
    return (
      <div className="advanced-graph-schema-list" role="group" aria-label={name + " items"}>
        <div className="advanced-graph-schema-group-heading">
          <div>
            <span>{name}{required || minimumItems > 0 ? " *" : ""}</span>
            {field.description && <small>{field.description}</small>}
            {(minimumItems > 0 || maximumItems !== undefined || field.uniqueItems) && (
              <small>
                {minimumItems > 0 ? "At least " + minimumItems : "Optional"}
                {maximumItems !== undefined ? " · up to " + maximumItems : ""}
                {field.uniqueItems ? " · unique values" : ""}
              </small>
            )}
          </div>
        </div>
        {items.map((item, index) => {
          const itemSchema = field.prefixItems?.[index] ?? field.items;
          return (
            <div className="advanced-graph-schema-list-item" role="group" aria-label={name + " item " + (index + 1)} key={index}>
              {itemSchema ? (
                <SchemaFieldEditor
                  name={name + " item " + (index + 1)}
                  field={itemSchema}
                  required
                  value={item}
                  depth={depth + 1}
                  onChange={(nextItem) => {
                    const next = [...items];
                    next[index] = nextItem;
                    onChange(next);
                  }}
                />
              ) : (
                <JsonValueEditor value={item} onChange={(nextItem) => {
                  const next = [...items];
                  next[index] = nextItem;
                  onChange(next);
                }} />
              )}
              <button type="button" className="advanced-graph-small-button"
                aria-label={"Remove item " + (index + 1) + " from " + name}
                onClick={() => onChange(items.filter((_, itemIndex) => itemIndex !== index))}>
                <Trash2 size={12} /> Remove
              </button>
            </div>
          );
        })}
        <button type="button" className="advanced-graph-small-button"
          aria-label={"Add item to " + name} disabled={!canAdd}
          onClick={() => {
            const itemSchema = field.prefixItems?.[items.length] ?? field.items;
            if (itemSchema) onChange([...items, schemaArrayItemValue(itemSchema)]);
          }}>
          <Plus size={12} /> Add item
        </button>
        {field.deprecated && <small className="advanced-graph-schema-deprecated">Deprecated field</small>}
      </div>
    );
  }

  const unsupportedUnion = mixedUnion || ((field.oneOf?.length ?? 0) > 1 && type !== "string" && !enumOnly);
  const needsJson = tooDeep || unsupportedUnion || type === "object" || type === "array";
  return (
    <label className="advanced-graph-field">
      <span>{name}{required ? " *" : ""}</span>
      {enumOnly && choices.length > 0 ? (
        <select value={value === undefined ? "" : JSON.stringify(value)}
          onChange={(event) => onChange(event.target.value === "" ? undefined : JSON.parse(event.target.value) as unknown)}>
          <option value="">Unset</option>
          {choices.map((choice, index) => <option value={JSON.stringify(choice)} key={index}>{String(choice)}</option>)}
        </select>
      ) : type === "boolean" && !unsupportedUnion ? (
        <input type="checkbox" checked={value === true} onChange={(event) => onChange(event.target.checked)} />
      ) : (type === "integer" || type === "number") && !unsupportedUnion ? (
        <input type="number" value={typeof value === "number" ? String(value) : ""}
          min={field.minimum} max={field.maximum} step={type === "integer" ? 1 : "any"}
          onChange={(event) => onChange(event.target.value === "" ? undefined : Number(event.target.value))} />
      ) : needsJson ? (
        <JsonValueEditor value={value} onChange={onChange} />
      ) : (
        <>
          <input id={inputId} type={password ? "password" : "text"}
            list={suggestions.length > 0 ? inputId + "-suggestions" : undefined}
            value={typeof value === "string" ? value : value === undefined ? "" : String(value)}
            minLength={field.minLength} maxLength={field.maxLength}
            onChange={(event) => onChange(event.target.value === "" ? undefined : event.target.value)} />
          {suggestions.length > 0 && !enumOnly && (
            <datalist id={inputId + "-suggestions"}>
              {suggestions.map((choice, index) => <option value={String(choice)} key={index} />)}
            </datalist>
          )}
        </>
      )}
      {field.description && <small>{field.description}</small>}
      {field.minimum !== undefined || field.maximum !== undefined ? (
        <small>Allowed range: {field.minimum ?? "no minimum"} – {field.maximum ?? "no maximum"}</small>
      ) : null}
      {field.pattern && <small>Expected format: {field.pattern}</small>}
      {field.deprecated && <small className="advanced-graph-schema-deprecated">Deprecated field</small>}
    </label>
  );
}

function ConditionalSchemaFieldEditor({
  name, field, required, requiredReason, prohibitedReason, valueConstraint, value, depth = 0, onChange,
}: {
  name: string;
  field: SchemaField;
  required: boolean;
  requiredReason?: string;
  prohibitedReason?: string;
  valueConstraint?: SchemaValueConstraint;
  value: unknown;
  depth?: number;
  onChange: (value: unknown) => void;
}) {
  if (prohibitedReason && !required) {
    if (value === undefined || value === null) return null;
    return (
      <div className="advanced-graph-conditional-conflict" role="alert">
        <div>
          <strong>{name} is not allowed for the selected settings</strong>
          <small>Condition: {prohibitedReason}. The existing value is preserved until you remove it.</small>
        </div>
        <button
          type="button"
          className="advanced-graph-small-button"
          aria-label={`Remove conflicting ${name}`}
          onClick={() => onChange(undefined)}
        >Remove conflicting value</button>
      </div>
    );
  }

  const allowedConstraintValues = valueConstraint
    ? (valueConstraint.const !== undefined ? [valueConstraint.const] : valueConstraint.enum ?? [])
    : [];
  const violatesValueConstraint = valueConstraint
    && allowedConstraintValues.length > 0
    && value !== undefined
    && value !== null
    && !allowedConstraintValues.some((candidate) => Object.is(candidate, value));
  if (violatesValueConstraint) {
    const replacement = allowedConstraintValues[0];
    return (
      <div className="advanced-graph-conditional-conflict" role="alert">
        <div>
          <strong>{name} must be {String(replacement)} for the selected settings</strong>
          <small>Condition: {valueConstraint.reason}. The existing value is preserved until you change it explicitly.</small>
        </div>
        <button
          type="button"
          className="advanced-graph-small-button"
          aria-label={`Set ${name} to ${String(replacement)}`}
          onClick={() => onChange(replacement)}
        >Set value to {String(replacement)}</button>
      </div>
    );
  }

  const constrainedField: SchemaField = valueConstraint
    ? {
      ...field,
      const: valueConstraint.const,
      enum: allowedConstraintValues.length ? allowedConstraintValues : field.enum,
      oneOf: undefined,
    }
    : field;

  return (
    <div className="advanced-graph-conditional-field">
      <SchemaFieldEditor
        name={name}
        field={constrainedField}
        required={required}
        value={value}
        depth={depth}
        onChange={onChange}
      />
      {requiredReason && (
        <small className="advanced-graph-conditional-reason">Required when {requiredReason}.</small>
      )}
    </div>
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

function ConnectionHandle({
  connection, onStart, onEnd, onSelect,
}: {
  connection: GraphConnection;
  onStart: (event: DragEvent<HTMLButtonElement>, connection: GraphConnection) => void;
  onEnd: () => void;
  onSelect: (connection: GraphConnection) => void;
}) {
  return (
    <button
      type="button"
      className="advanced-graph-branch-link-handle"
      draggable
      aria-label={`Connect branch from ${connection.sourceName} ${connection.label}`}
      title={`Click to choose a destination, or drag this ${connection.label} onto a node`}
      onClick={(event) => {
        event.stopPropagation();
        onSelect(connection);
      }}
      onDragStart={(event) => onStart(event, connection)}
      // Keep the connection selected after an unsuccessful native drop so the
      // operator can finish it by clicking the destination node.
      onDragEnd={() => {}}
    ><Cable size={12} /><span>Connect</span></button>
  );
}

function NamedReferenceEditor({
  node, nodes, onChange, onStartConnection, onEndConnection, onSelectConnection,
}: {
  node: GraphNode;
  nodes: GraphNode[];
  onChange: (settings: JsonObject) => void;
  onStartConnection: (event: DragEvent<HTMLButtonElement>, connection: GraphConnection) => void;
  onEndConnection: () => void;
  onSelectConnection: (connection: GraphConnection) => void;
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
                onChange={(value) => patchRoute(index, isRouter ? { target: value } : { [targetField]: value })}
                help="Choose the node that receives traffic matching this rule."
              />
              <ConnectionHandle
                connection={{
                  sourceName: node.name,
                  kind: "route",
                  index,
                  targetField,
                  label: (isRouter ? "Router rule " : "SniffRouter route ") + (index + 1),
                }}
                onStart={onStartConnection}
                onEnd={onEndConnection}
                onSelect={onSelectConnection}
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
          <div className="advanced-graph-branch-field">
            <ReferenceSelect label="Upload / upstream branch (up)" value={settings.up} options={allTargets.filter((item) => item.name !== settings.down)}
              onChange={(value) => setReference("up", value)} />
            <ConnectionHandle connection={{ sourceName: node.name, kind: "setting", field: "up", label: "PacketSplitStream upload (up)" }}
              onStart={onStartConnection} onEnd={onEndConnection} onSelect={onSelectConnection} />
          </div>
          <div className="advanced-graph-branch-field">
            <ReferenceSelect label="Return / downstream branch (down)" value={settings.down} options={allTargets.filter((item) => item.name !== settings.up)}
              onChange={(value) => setReference("down", value)} />
            <ConnectionHandle connection={{ sourceName: node.name, kind: "setting", field: "down", label: "PacketSplitStream return (down)" }}
              onStart={onStartConnection} onEnd={onEndConnection} onSelect={onSelectConnection} />
          </div>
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
        <ConnectionHandle connection={{ sourceName: node.name, kind: "setting", field: "pair", label: "Bridge pair" }}
          onStart={onStartConnection} onEnd={onEndConnection} onSelect={onSelectConnection} />
      </section>
    );
  }

  if (node.type === "HalfDuplexClient") {
    return (
      <section className="advanced-graph-reference-editor">
        <h4>Half-duplex transport branches</h4>
        <div className="advanced-graph-reference-grid">
          <div className="advanced-graph-branch-field">
            <ReferenceSelect label="Upload branch entry" value={settings.upload} options={allTargets}
              onChange={(value) => setReference("upload", value)} />
            <ConnectionHandle connection={{ sourceName: node.name, kind: "setting", field: "upload", label: "HalfDuplex upload branch" }}
              onStart={onStartConnection} onEnd={onEndConnection} onSelect={onSelectConnection} />
          </div>
          <div className="advanced-graph-branch-field">
            <ReferenceSelect label="Download branch entry" value={settings.download} options={allTargets}
              onChange={(value) => setReference("download", value)} />
            <ConnectionHandle connection={{ sourceName: node.name, kind: "setting", field: "download", label: "HalfDuplex download branch" }}
              onStart={onStartConnection} onEnd={onEndConnection} onSelect={onSelectConnection} />
          </div>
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
        <ConnectionHandle connection={{ sourceName: node.name, kind: "setting", field: "destination", label: "Reality visitor destination" }}
          onStart={onStartConnection} onEnd={onEndConnection} onSelect={onSelectConnection} />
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
        <ConnectionHandle connection={{ sourceName: node.name, kind: "setting", field: "fallback-node-name", label: "protocol fallback branch" }}
          onStart={onStartConnection} onEnd={onEndConnection} onSelect={onSelectConnection} />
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
  const [transferCode, setTransferCode] = useState("");
  const [transferBusy, setTransferBusy] = useState(false);
  const [transferError, setTransferError] = useState("");
  const [transferMessage, setTransferMessage] = useState("");
  const [savedTunnels, setSavedTunnels] = useState<SavedTunnelSummary[]>([]);
  const [savedTunnelId, setSavedTunnelId] = useState("");
  const [savedTunnelName, setSavedTunnelName] = useState("");
  const [savedLocalRole, setSavedLocalRole] = useState<"client" | "server">("client");
  const [loadingTunnelLibrary, setLoadingTunnelLibrary] = useState(false);
  const [savingTunnelDraft, setSavingTunnelDraft] = useState(false);
  const [tunnelLibraryError, setTunnelLibraryError] = useState("");
  const [tunnelLibraryMessage, setTunnelLibraryMessage] = useState("");
  const [templateEndpointCode, setTemplateEndpointCode] = useState("");
  const [templateEndpointImportCode, setTemplateEndpointImportCode] = useState("");
  const [templateEndpointBusy, setTemplateEndpointBusy] = useState(false);
  const [templateEndpointError, setTemplateEndpointError] = useState("");
  const [templateEndpointMessage, setTemplateEndpointMessage] = useState("");
  const [importedEndpointDrafts, setImportedEndpointDrafts] = useState<ImportedEndpointDraftSummary[]>([]);
  const [selectedImportedEndpointId, setSelectedImportedEndpointId] = useState("");
  const [loadingImportedEndpoints, setLoadingImportedEndpoints] = useState(false);
  const [outboundPeerProfiles, setOutboundPeerProfiles] = useState<OutboundPeerProfile[]>([]);
  const [outboundPeerProfilesLoading, setOutboundPeerProfilesLoading] = useState(false);
  const [outboundPeerProfilesError, setOutboundPeerProfilesError] = useState("");
  const [clientTransferProfileId, setClientTransferProfileId] = useState("");
  const [clientTransferListenAddress, setClientTransferListenAddress] = useState("127.0.0.1");
  const [clientTransferListenPort, setClientTransferListenPort] = useState("");
  const [clientTransferBusy, setClientTransferBusy] = useState(false);
  const [clientTransferError, setClientTransferError] = useState("");
  const [clientTransferMessage, setClientTransferMessage] = useState("");
  const [registeredCoreTunnels, setRegisteredCoreTunnels] = useState<RegisteredCoreTunnel[]>([]);
  const [coreTunnelMode, setCoreTunnelMode] = useState<"empty" | "single" | "multi">("empty");
  const [corePreviousGenerationAvailable, setCorePreviousGenerationAvailable] = useState(false);
  const [loadingCoreTunnels, setLoadingCoreTunnels] = useState(false);
  const [coreTunnelAction, setCoreTunnelAction] = useState("");
  const [coreTunnelError, setCoreTunnelError] = useState("");
  const [coreTunnelMessage, setCoreTunnelMessage] = useState("");
  const [editingCoreTunnelId, setEditingCoreTunnelId] = useState("");
  const [editingCoreTunnelName, setEditingCoreTunnelName] = useState("");
  const [editingCoreTunnelRole, setEditingCoreTunnelRole] = useState<"client" | "server">("client");
  const [editingCoreTunnelConfig, setEditingCoreTunnelConfig] = useState("");
  const [loadingCoreTunnelEdit, setLoadingCoreTunnelEdit] = useState(false);
  const [savingCoreTunnelEdit, setSavingCoreTunnelEdit] = useState(false);
  const draggedIndex = useRef<number | null>(null);
  const [connectionSource, setConnectionSource] = useState<GraphConnection | null>(null);

  useEffect(() => {
    setTemplateEndpointCode("");
    setTemplateEndpointError("");
    setTemplateEndpointMessage("");
  }, [savedTunnelId]);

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
    setLoadingImportedEndpoints(true);
    apiFetch("/api/tunnel-endpoints")
      .then(async (response) => {
        const payload = await response.json() as { items?: ImportedEndpointDraftSummary[]; detail?: string };
        if (!response.ok) throw new Error(payload.detail ?? "Imported Client endpoint drafts could not be loaded.");
        if (active) {
          const items = Array.isArray(payload.items) ? payload.items : [];
          setImportedEndpointDrafts(items);
          setSelectedImportedEndpointId((current) =>
            items.some((item) => item.endpoint_id === current) ? current : items[0]?.endpoint_id ?? ""
          );
        }
      })
      .catch((error: unknown) => {
        if (active) setTemplateEndpointError(error instanceof Error ? error.message : "Imported endpoint drafts are unavailable.");
      })
      .finally(() => { if (active) setLoadingImportedEndpoints(false); });
    return () => { active = false; };
  }, [apiFetch]);

  useEffect(() => {
    let active = true;
    setOutboundPeerProfilesLoading(true);
    apiFetch("/api/agents/outbound-peers")
      .then(async (response) => {
        const payload = await response.json() as { profiles?: OutboundPeerProfile[]; detail?: string };
        if (!response.ok) throw new Error(payload.detail ?? "Paired Manager profiles could not be loaded.");
        if (active) {
          const profiles = Array.isArray(payload.profiles) ? payload.profiles : [];
          setOutboundPeerProfiles(profiles);
          setClientTransferProfileId((current) =>
            profiles.some((profile) => profile.profile_id === current && profile.remote_role === "client")
              ? current
              : profiles.find((profile) => profile.remote_role === "client")?.profile_id ?? ""
          );
          setOutboundPeerProfilesError("");
        }
      })
      .catch((error: unknown) => {
        if (active) setOutboundPeerProfilesError(error instanceof Error ? error.message : "Paired Manager profiles are unavailable.");
      })
      .finally(() => { if (active) setOutboundPeerProfilesLoading(false); });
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
  const settingsState = conditionalFieldState(settingsSchema, selectedNode?.settings ?? {});

  async function ensureSchema(nodeType: string): Promise<NodeSchema | null> {
    const cached = schemaCacheRef.current[nodeType];
    if (cached) {
      // Keep the render state synchronized with the shared cache when a node is
      // selected from an imported/existing graph after another async operation.
      setSchemaCache((current) => current[nodeType] ? current : { ...current, [nodeType]: cached });
      return cached;
    }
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

  function selectConnectionTarget(connection: GraphConnection) {
    draggedIndex.current = null;
    setConnectionSource(connection);
    setSelectedNames((current) => ({ ...current, [side]: connection.sourceName }));
  }

  function startConnectionDrag(event: DragEvent<HTMLButtonElement>, connection: GraphConnection) {
    event.stopPropagation();
    draggedIndex.current = null;
    setConnectionSource(connection);
    event.dataTransfer.effectAllowed = "link";
    const payload = JSON.stringify(connection);
    event.dataTransfer.setData("application/x-waterwall-node-link", payload);
    // Keep a text/plain fallback for browser automation and drag implementations
    // that expose only interoperable text payloads at the drop target.
    event.dataTransfer.setData("text/plain", payload);
  }

  function connectNode(connection: GraphConnection, targetName: string) {
    const sourceNode = activeGraph.nodes.find((node) => node.name === connection.sourceName);
    const targetNode = activeGraph.nodes.find((node) => node.name === targetName);
    if (!sourceNode || !targetNode || connection.sourceName === targetName) return;

    let replacement: GraphNode | null = null;
    if (connection.kind === "next") {
      replacement = { ...sourceNode, next: targetName };
    } else if (connection.kind === "route") {
      if (sourceNode.type !== "Router" && sourceNode.type !== "SniffRouter") return;
      if (!Number.isInteger(connection.index) || (connection.targetField !== "target" && connection.targetField !== "next")) return;
      const routeField = sourceNode.type === "Router" ? "rules" : "routes";
      const routes = sourceNode.settings[routeField];
      if (!Array.isArray(routes) || connection.index! < 0 || connection.index! >= routes.length) return;
      const current = routes[connection.index!];
      if (!current || typeof current !== "object" || Array.isArray(current)) return;
      const nextRoutes = [...routes];
      nextRoutes[connection.index!] = { ...(current as JsonObject), [connection.targetField]: targetName };
      replacement = { ...sourceNode, settings: { ...sourceNode.settings, [routeField]: nextRoutes } };
    } else if (connection.kind === "setting") {
      const field = connection.field;
      const fallbackTypes = new Set(["TlsServer", "VlessServer", "VmessServer", "TrojanServer", "HttpProxyServer"]);
      const allowedFields: Record<string, string[]> = {
        PacketSplitStream: ["up", "down"],
        Bridge: ["pair"],
        HalfDuplexClient: ["upload", "download"],
        RealityServer: ["destination"],
      };
      const allowed = allowedFields[sourceNode.type] ?? (fallbackTypes.has(sourceNode.type) ? ["fallback-node-name"] : []);
      if (!field || !allowed.includes(field)) return;
      if (sourceNode.type === "Bridge" && targetNode.type !== "Bridge") return;
      if (sourceNode.type === "PacketSplitStream") {
        const other = field === "up" ? "down" : "up";
        if (sourceNode.settings[other] === targetName) return;
      }
      const settings = { ...sourceNode.settings, [field]: targetName };
      if (field === "fallback-node-name") {
        delete settings.fallback;
        delete settings["fallback-node"];
      }
      replacement = { ...sourceNode, settings };
    } else {
      return;
    }

    const nodes = activeGraph.nodes.map((node) => (
      node.name === connection.sourceName ? replacement! : node
    ));
    setGraph({ ...activeGraph, nodes });
    setSelectedNames((current) => ({ ...current, [side]: connection.sourceName }));
  }

  function dropNode(event: DragEvent<HTMLDivElement>, index: number) {
    event.preventDefault();
    const linkSource = event.dataTransfer.getData("application/x-waterwall-node-link");
    const textPayload = event.dataTransfer.getData("text/plain");
    // Some browser/automation drag implementations omit custom MIME payloads
    // at drop time. The in-memory selection was set by this exact drag handle,
    // so it is a safe fallback within this editor instance.
    const connection = parseGraphConnection(linkSource || textPayload) ?? connectionSource;
    if (connection) {
      event.stopPropagation();
      connectNode(connection, activeGraph.nodes[index]?.name ?? "");
      setConnectionSource(null);
      draggedIndex.current = null;
      return;
    }
    const rawIndex = textPayload;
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
      if (result.compiled) {
        const nodeTypes = [...new Set([
          ...clientGraph.nodes.map((node) => node.type),
          ...serverGraph.nodes.map((node) => node.type),
        ])].sort();
        try {
          const capabilityResponse = await apiFetch("/api/core/capabilities/report", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ node_types: nodeTypes }),
          });
          const capabilityPayload = await capabilityResponse.json() as {
            capability_report?: Record<string, unknown>;
          };
          if (capabilityResponse.ok && capabilityPayload.capability_report) {
            result.capability_report = capabilityPayload.capability_report;
            result.activation_allowed = capabilityPayload.capability_report.status === "supported";
            result.operational_validation_performed = false;
          } else {
            result.capability_report = {
              status: "unknown",
              reason: "capability_report_unavailable",
              requested_node_types: nodeTypes,
              supported_node_types: [],
              unsupported_node_types: [],
              unknown_node_types: nodeTypes,
            };
            result.activation_allowed = false;
            result.operational_validation_performed = false;
          }
        } catch {
          result.capability_report = {
            status: "unknown",
            reason: "capability_report_unavailable",
            requested_node_types: nodeTypes,
            supported_node_types: [],
            unsupported_node_types: [],
            unknown_node_types: nodeTypes,
          };
          result.activation_allowed = false;
          result.operational_validation_performed = false;
        }
      }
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

  async function generateTransferCode() {
    setTransferBusy(true);
    setTransferError("");
    setTransferMessage("");
    try {
      const response = await apiFetch("/api/tunnel-bundle/advanced/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ design: currentDesign() }),
      });
      const payload = await response.json() as { code?: string; detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "The advanced design could not be exported.");
      if (typeof payload.code !== "string" || !payload.code.startsWith("WWM-ADVANCED1:")) {
        throw new Error("The Manager returned an invalid advanced design code.");
      }
      setTransferCode(payload.code);
      setTransferMessage("Full Client and Server design code generated. Copy the complete text and share it privately.");
    } catch (error) {
      setTransferError(error instanceof Error ? error.message : "Could not generate the advanced design code.");
    } finally {
      setTransferBusy(false);
    }
  }

  async function importTransferCode() {
    if (!transferCode.trim()) {
      setTransferError("Paste a WWM-ADVANCED1 code first.");
      setTransferMessage("");
      return;
    }
    setTransferBusy(true);
    setTransferError("");
    setTransferMessage("");
    try {
      const response = await apiFetch("/api/tunnel-bundle/advanced/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: transferCode }),
      });
      const payload = await response.json() as {
        imported?: boolean;
        design?: SavedTunnelRecord["design"];
        detail?: string;
      };
      if (!response.ok) throw new Error(payload.detail ?? "The advanced design code could not be imported.");
      const design = payload.design;
      if (
        payload.imported !== true
        || !design
        || !validGraphConfig(design.client_config)
        || !validGraphConfig(design.server_config)
        || !Array.isArray(design.pairs)
      ) {
        throw new Error("The Manager returned an incomplete advanced design.");
      }
      applyDesignToEditor(design);
      setSavedTunnelId("");
      setSavedTunnelName("");
      setTransferMessage("Both endpoint graphs and pair mappings were validated and loaded into the editor. Review and compile them before use.");
    } catch (error) {
      setTransferError(error instanceof Error ? error.message : "Could not import the advanced design code.");
    } finally {
      setTransferBusy(false);
    }
  }

  async function generateClientEndpointTemplateCode() {
    const savedDraft = savedTunnels.find((item) => item.tunnel_id === savedTunnelId);
    if (!savedDraft || savedDraft.local_role !== "server") {
      setTemplateEndpointError("Select a saved design whose local role is Server before exporting its Client endpoint.");
      setTemplateEndpointMessage("");
      return;
    }
    setTemplateEndpointBusy(true);
    setTemplateEndpointError("");
    setTemplateEndpointMessage("");
    setTemplateEndpointCode("");
    try {
      const response = await apiFetch("/api/tunnel-bundle/template/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ draft_id: savedDraft.tunnel_id }),
      });
      const payload = await response.json() as { code?: string; expires_in_seconds?: number; detail?: string; message?: string; security_note?: string };
      if (!response.ok) throw new Error(payload.detail ?? "The short-lived Client endpoint code could not be generated.");
      if (typeof payload.code !== "string" || !payload.code.startsWith("WWM-TEMPLATE1:")) {
        throw new Error("The Manager returned an invalid Client endpoint code.");
      }
      setTemplateEndpointCode(payload.code);
      setTemplateEndpointMessage(
        (payload.message ?? "Client endpoint code generated.") +
        " Declared expiry window: " + String(payload.expires_in_seconds ?? 300) + " seconds. " +
        (payload.security_note ?? "Treat this code as a secret.")
      );
    } catch (error) {
      setTemplateEndpointError(error instanceof Error ? error.message : "The Client endpoint code could not be generated.");
    } finally {
      setTemplateEndpointBusy(false);
    }
  }

  async function refreshImportedEndpointDrafts() {
    setLoadingImportedEndpoints(true);
    setTemplateEndpointError("");
    try {
      const response = await apiFetch("/api/tunnel-endpoints");
      const payload = await response.json() as { items?: ImportedEndpointDraftSummary[]; detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "Imported Client endpoint drafts could not be be refreshed.");
      const items = Array.isArray(payload.items) ? payload.items : [];
      setImportedEndpointDrafts(items);
      setSelectedImportedEndpointId((current) =>
        items.some((item) => item.endpoint_id === current) ? current : items[0]?.endpoint_id ?? ""
      );
    } catch (error) {
      setTemplateEndpointError(error instanceof Error ? error.message : "Imported endpoint drafts are unavailable.");
    } finally {
      setLoadingImportedEndpoints(false);
    }
  }

  async function importClientEndpointTemplateCode() {
    if (!templateEndpointImportCode.trim()) {
      setTemplateEndpointError("Paste a WWM-TEMPLATE1 code first.");
      setTemplateEndpointMessage("");
      return;
    }
    setTemplateEndpointBusy(true);
    setTemplateEndpointError("");
    setTemplateEndpointMessage("");
    try {
      const response = await apiFetch("/api/tunnel-bundle/template/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: templateEndpointImportCode }),
      });
      const payload = await response.json() as {
        imported?: boolean;
        endpoint_draft?: ImportedEndpointDraftSummary;
        detail?: string;
        message?: string;
        security_note?: string;
      };
      if (!response.ok || payload.imported !== true || !payload.endpoint_draft?.endpoint_id) {
        throw new Error(payload.detail ?? "The Client endpoint code could not be imported.");
      }
      setTemplateEndpointImportCode("");
      setTemplateEndpointMessage(
        (payload.message ?? "Only the Client endpoint was saved locally.") +
        " " + (payload.security_note ?? "")
      );
      await refreshImportedEndpointDrafts();
      setSelectedImportedEndpointId(payload.endpoint_draft.endpoint_id);
    } catch (error) {
      setTemplateEndpointError(error instanceof Error ? error.message : "The Client endpoint code could not be imported.");
    } finally {
      setTemplateEndpointBusy(false);
    }
  }

  async function loadImportedClientEndpointDraft(endpointId: string) {
    if (!endpointId) return;
    setTemplateEndpointError("");
    setTemplateEndpointMessage("");
    setLoadingImportedEndpoints(true);
    try {
      const response = await apiFetch("/api/tunnel-endpoints/" + encodeURIComponent(endpointId));
      const payload = await response.json() as ImportedEndpointDraftRecord & { detail?: string };
      if (!response.ok || payload.local_role !== "client" || !validGraphConfig(payload.config)) {
        throw new Error(payload.detail ?? "The selected local Client endpoint draft is invalid.");
      }
      setClientGraph(payload.config);
      setSide("client");
      setPairs([]);
      setSelectedNames((current) => ({ ...current, client: payload.config.nodes[0]?.name ?? "" }));
      setClientEndpointId("imported-client");
      setClientEndpointLabel(payload.name);
      setSavedTunnelId("");
      setSavedTunnelName("");
      setSavedLocalRole("client");
      setCompileResult(null);
      setCompileError("");
      for (const node of payload.config.nodes) {
        if (typeof node.type === "string") void ensureSchema(node.type);
      }
      setTemplateEndpointMessage(
        "Only the imported Client graph was loaded into the Client editor. The existing Server graph was not replaced or imported, and no Core configuration or service was changed."
      );
    } catch (error) {
      setTemplateEndpointError(error instanceof Error ? error.message : "The imported Client endpoint could not be loaded.");
    } finally {
      setLoadingImportedEndpoints(false);
    }
  }

  async function deleteImportedClientEndpointDraft(endpointId: string) {
    if (!endpointId) return;
    const selected = importedEndpointDrafts.find((item) => item.endpoint_id === endpointId);
    if (!selected) return;
    if (!window.confirm("Delete only this imported Client endpoint draft from this Manager's private library? This does not change Core configuration or service state.")) return;
    setLoadingImportedEndpoints(true);
    setTemplateEndpointError("");
    setTemplateEndpointMessage("");
    try {
      const response = await apiFetch("/api/tunnel-endpoints/" + encodeURIComponent(endpointId), { method: "DELETE" });
      const payload = await response.json() as { deleted?: boolean; detail?: string };
      if (!response.ok || payload.deleted !== true) throw new Error(payload.detail ?? "The imported endpoint draft could not be deleted.");
      setTemplateEndpointMessage("Only the selected local endpoint draft was deleted. Core configuration and service state were not changed.");
      await refreshImportedEndpointDrafts();
    } catch (error) {
      setTemplateEndpointError(error instanceof Error ? error.message : "The imported endpoint draft could not be deleted.");
    } finally {
      setLoadingImportedEndpoints(false);
    }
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

  async function refreshOutboundPeerProfiles() {
    setOutboundPeerProfilesLoading(true);
    setOutboundPeerProfilesError("");
    try {
      const response = await apiFetch("/api/agents/outbound-peers");
      const payload = await response.json() as { profiles?: OutboundPeerProfile[]; detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "Paired Manager profiles could not be refreshed.");
      const profiles = Array.isArray(payload.profiles) ? payload.profiles : [];
      setOutboundPeerProfiles(profiles);
      setClientTransferProfileId((current) =>
        profiles.some((profile) => profile.profile_id === current && profile.remote_role === "client")
          ? current
          : profiles.find((profile) => profile.remote_role === "client")?.profile_id ?? ""
      );
    } catch (error) {
      setOutboundPeerProfilesError(error instanceof Error ? error.message : "Paired Manager profiles are unavailable.");
    } finally {
      setOutboundPeerProfilesLoading(false);
    }
  }

  async function transferSavedClientEndpoint() {
    const savedDraft = savedTunnels.find((item) => item.tunnel_id === savedTunnelId);
    const port = Number(clientTransferListenPort);
    if (!savedDraft || savedDraft.local_role !== "server") {
      setClientTransferError("Select a saved design whose local role is Server.");
      return;
    }
    if (!clientTransferProfileId) {
      setClientTransferError("Select a paired Manager with the Client role.");
      return;
    }
    if (!clientTransferListenAddress.trim() || !Number.isInteger(port) || port < 1 || port > 65535) {
      setClientTransferError("Enter a loopback listener address and a port from 1 to 65535.");
      return;
    }
    const selectedProfile = outboundPeerProfiles.find((profile) =>
      profile.profile_id === clientTransferProfileId && profile.remote_role === "client"
    );
    if (!selectedProfile) {
      setClientTransferError("The selected outbound profile is not assigned the remote Client role.");
      return;
    }
    const confirmed = window.confirm(
      "Transfer only this saved design's Client graph to the selected paired Manager? Its shared tunnel credential will be sent inside the authenticated Agent channel. The Server graph and its local final-service destination will not be sent. The remote Core must already be stopped; this action registers the Client endpoint but does not start or stop either Core."
    );
    if (!confirmed) return;

    setClientTransferBusy(true);
    setClientTransferError("");
    setClientTransferMessage("");
    try {
      const response = await apiFetch("/api/core/tunnels/transfer-client", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          draft_id: savedDraft.tunnel_id,
          remote_profile_id: selectedProfile.profile_id,
          listen_address: clientTransferListenAddress.trim(),
          listen_port: port,
        }),
      });
      const payload = await response.json() as ClientTransferResult & { detail?: string };
      if (!response.ok || payload.transferred !== true || payload.remote_role !== "client" || payload.started !== false) {
        throw new Error(payload.detail ?? "The paired Manager did not confirm Client endpoint registration.");
      }
      setClientTransferMessage(
        payload.name + " Client endpoint registered on " + selectedProfile.host + ":" + selectedProfile.port + ". Remote Core remains stopped; no service was started."
      );
    } catch (error) {
      setClientTransferError(error instanceof Error ? error.message : "Client endpoint transfer failed.");
    } finally {
      setClientTransferBusy(false);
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

  async function loadRegisteredCoreTunnelForEdit(tunnelId: string) {
    if (loadingCoreTunnelEdit || savingCoreTunnelEdit || coreTunnelAction) return;
    setLoadingCoreTunnelEdit(true);
    setCoreTunnelError("");
    setCoreTunnelMessage("");
    try {
      const response = await apiFetch("/api/core/tunnels/" + encodeURIComponent(tunnelId));
      const payload = await response.json() as {
        tunnel?: RegisteredCoreTunnel;
        config?: GraphConfig;
        detail?: string;
      };
      if (
        !response.ok
        || payload.tunnel?.tunnel_id !== tunnelId
        || !payload.config
        || !Array.isArray(payload.config.nodes)
      ) {
        throw new Error(payload.detail ?? "The selected Manager-owned tunnel could not be loaded for editing.");
      }
      setEditingCoreTunnelId(tunnelId);
      setEditingCoreTunnelName(payload.tunnel.name);
      setEditingCoreTunnelRole(payload.tunnel.role);
      setEditingCoreTunnelConfig(JSON.stringify(payload.config, null, 2));
      setCoreTunnelMessage("The selected local endpoint graph is loaded below. Loading it did not change Core files or service state.");
    } catch (error) {
      setCoreTunnelError(error instanceof Error ? error.message : "The selected tunnel could not be loaded.");
    } finally {
      setLoadingCoreTunnelEdit(false);
    }
  }

  async function saveRegisteredCoreTunnelEdit() {
    if (!editingCoreTunnelId || savingCoreTunnelEdit || coreTunnelAction) return;
    let config: unknown;
    try {
      config = JSON.parse(editingCoreTunnelConfig);
    } catch {
      setCoreTunnelError("The local endpoint graph is not valid JSON. Correct it before saving.");
      return;
    }
    if (!config || typeof config !== "object" || Array.isArray(config)) {
      setCoreTunnelError("The local endpoint graph must be a JSON object.");
      return;
    }
    if (!window.confirm(
      "Update only this Manager-owned tunnel? The Manager Core service must already be stopped. The previous exact generation will be retained for rollback. This action will not start the Core or change the remote Manager."
    )) return;

    setSavingCoreTunnelEdit(true);
    setCoreTunnelError("");
    setCoreTunnelMessage("");
    try {
      const response = await apiFetch("/api/core/tunnels/" + encodeURIComponent(editingCoreTunnelId), {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: editingCoreTunnelName, config }),
      });
      const payload = await response.json() as { updated?: boolean; message?: string; detail?: string };
      if (!response.ok || payload.updated !== true) {
        throw new Error(payload.detail ?? "The selected Manager-owned tunnel could not be updated.");
      }
      setCoreTunnelMessage(payload.message ?? "Only the selected tunnel was updated. Core remains stopped.");
      setEditingCoreTunnelId("");
      setEditingCoreTunnelConfig("");
      await refreshCoreTunnels();
    } catch (error) {
      setCoreTunnelError(error instanceof Error ? error.message : "The selected tunnel could not be updated.");
    } finally {
      setSavingCoreTunnelEdit(false);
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
    const selected = registeredCoreTunnels.find((item) => item.tunnel_id === tunnelId);
    if (!selected) {
      setCoreTunnelError("Refresh the Core inventory before removing a tunnel that is no longer listed.");
      return;
    }
    const confirmation = "Remove only \"" + selected.name + "\" (" + selected.role.toUpperCase()
      + ") from this Manager-owned Core? Other entries are preserved. The Core must already be stopped; it will not be stopped or restarted automatically.";
    if (!window.confirm(confirmation)) return;
    setCoreTunnelError("");
    setCoreTunnelMessage("");
    setCoreTunnelAction(tunnelId);
    try {
      const response = await apiFetch("/api/core/tunnels/" + encodeURIComponent(tunnelId), { method: "DELETE" });
      const payload = await response.json() as { message?: string; detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "The selected Core tunnel could not be removed.");
      setCoreTunnelMessage(payload.message ?? "Only the selected tunnel was removed. Core remains stopped.");
      if (editingCoreTunnelId === tunnelId) {
        setEditingCoreTunnelId("");
        setEditingCoreTunnelConfig("");
      }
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
        <p><strong>Full graph, no guessed topology.</strong> Add the required nodes, connect them by name, and use raw node JSON for Router branches, PacketSplitStream paths, Bridge pairs and other special references. Validation and compilation are in-memory only. Runtime acceptance is a separate release gate; a successful compile is not runtime or production approval.</p>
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
            {savedTunnels.find((item) => item.tunnel_id === savedTunnelId)?.local_role === "server" && (
              <section className="advanced-graph-peer-transfer" aria-label="Secure paired Client endpoint transfer">
                <div className="advanced-graph-section-title">
                  <div>
                    <h3>Transfer Client endpoint to a paired Manager</h3>
                    <p>Send only the generated TCP Client graph over the existing authenticated Agent connection. The Server's local destination stays on this Manager.</p>
                  </div>
                </div>
                <div className="advanced-graph-peer-transfer-fields">
                  <label>Paired Manager with Client role
                    <select
                      value={clientTransferProfileId}
                      onChange={(event) => {
                        setClientTransferProfileId(event.target.value);
                        setClientTransferError("");
                        setClientTransferMessage("");
                      }}
                      disabled={clientTransferBusy || outboundPeerProfilesLoading}
                    >
                      <option value="">Select a paired Manager</option>
                      {outboundPeerProfiles
                        .filter((profile) => profile.remote_role === "client")
                        .map((profile) => (
                          <option key={profile.profile_id} value={profile.profile_id}>
                            {profile.host + ":" + profile.port + " · " + profile.profile_id.slice(0, 8)}
                          </option>
                        ))}
                    </select>
                  </label>
                  <label>Receiving Client listener address
                    <input
                      value={clientTransferListenAddress}
                      onChange={(event) => setClientTransferListenAddress(event.target.value)}
                      placeholder="127.0.0.1"
                      disabled={clientTransferBusy}
                    />
                    <small>Loopback only: 127.0.0.1 or ::1.</small>
                  </label>
                  <label>Receiving Client listener port
                    <input
                      type="number"
                      min="1"
                      max="65535"
                      value={clientTransferListenPort}
                      onChange={(event) => setClientTransferListenPort(event.target.value)}
                      placeholder="Enter an unused local port"
                      disabled={clientTransferBusy}
                    />
                    <small>The receiving Manager checks the port before registering.</small>
                  </label>
                </div>
                <div className="advanced-graph-actions">
                  <button
                    type="button"
                    className="advanced-graph-secondary"
                    onClick={() => void refreshOutboundPeerProfiles()}
                    disabled={outboundPeerProfilesLoading || clientTransferBusy}
                  >
                    <RefreshCw size={13} className={outboundPeerProfilesLoading ? "spin" : ""} />
                    {outboundPeerProfilesLoading ? "Loading paired Managers…" : "Refresh paired Managers"}
                  </button>
                  <button
                    type="button"
                    className="advanced-graph-primary"
                    onClick={() => void transferSavedClientEndpoint()}
                    disabled={!clientTransferProfileId || !clientTransferListenPort || clientTransferBusy || outboundPeerProfilesLoading}
                  >
                    <Cable size={14} /> {clientTransferBusy ? "Transferring Client endpoint…" : "Transfer Client endpoint"}
                  </button>
                </div>
                {outboundPeerProfilesError && <div className="advanced-graph-error"><XCircle size={15} />{outboundPeerProfilesError}</div>}
                {clientTransferError && <div className="advanced-graph-error" role="alert"><XCircle size={15} />{clientTransferError}</div>}
                {clientTransferMessage && <div className="advanced-graph-message" role="status">{clientTransferMessage}</div>}
                {!outboundPeerProfilesLoading && outboundPeerProfiles.filter((profile) => profile.remote_role === "client").length === 0 && (
                  <div className="advanced-graph-library-empty">No outbound paired Manager profile with the Client role is configured. Pair and approve the Agent, then provision its fixed outbound peer profile and the exact local Client permission on the receiving Manager.</div>
                )}
                <p className="advanced-graph-security-note">This first transfer path supports only the generated TCP Client template. The remote Core must already be stopped. The operation registers one Client tunnel only; it does not start or stop either Core, change firewall rules or modify other tunnels.</p>
              </section>
            )}
            <section className="advanced-graph-peer-transfer" aria-label="Short-lived Client endpoint code transfer">
              <div className="advanced-graph-section-title">
                <div>
                  <h3>Short-lived Client endpoint code</h3>
                  <p>Generate a Client-only code with a declared five-minute validity window from a saved Server-side design, then import that endpoint on the receiving Manager.</p>
                </div>
              </div>
              <div className="advanced-graph-actions">
                <button
                  type="button"
                  className="advanced-graph-primary"
                  onClick={() => void generateClientEndpointTemplateCode()}
                  disabled={!savedTunnelId || savedTunnels.find((item) => item.tunnel_id === savedTunnelId)?.local_role !== "server" || templateEndpointBusy}
                >
                  {templateEndpointBusy ? "Processing…" : "Generate 5-minute Client code"}
                </button>
              </div>
              <label className="advanced-graph-transfer-field">Generated Client-only code
                <textarea
                  aria-label="Generated WWM-TEMPLATE1 Client code"
                  readOnly
                  value={templateEndpointCode}
                  rows={5}
                  spellCheck={false}
                  placeholder="Select and save a Server-side tunnel draft, then generate a WWM-TEMPLATE1: code."
                />
              </label>
              <p className="advanced-graph-security-note">The export is created only after both source endpoint graphs and pair mappings pass local compile validation. It contains only the Client endpoint graph, not the Server graph or the Server's final local-service destination. The code may contain Client-side passwords, private keys or shared secrets. It is Base64URL, not encryption; its SHA-256 checksum is not a digital signature. The existing panel is HTTP-only, so the code travels in an unencrypted HTTP response/request: use this feature only over a trusted private network path. This warning does not change the frozen HTTP panel. Send the code privately. The code declares a five-minute expiry, but the envelope is unsigned: anyone holding it can alter the configuration or expiry and recompute the checksum. Treat this as an expected receiver time window, not a tamper-proof expiry; the code does not authenticate its sender.</p>

              <div className="advanced-graph-section-title">
                <div>
                  <h3>Import a Client endpoint code</h3>
                  <p>Import stores only the received Client graph in this Manager's private endpoint-draft library. It does not register or start Core.</p>
                </div>
              </div>
              <label className="advanced-graph-transfer-field">WWM-TEMPLATE1 code
                <textarea
                  aria-label="WWM-TEMPLATE1 import code"
                  value={templateEndpointImportCode}
                  onChange={(event) => {
                    setTemplateEndpointImportCode(event.target.value);
                    setTemplateEndpointError("");
                    setTemplateEndpointMessage("");
                  }}
                  rows={5}
                  spellCheck={false}
                  placeholder="WWM-TEMPLATE1:…"
                  disabled={templateEndpointBusy}
                />
              </label>
              <div className="advanced-graph-actions">
                <button
                  type="button"
                  className="advanced-graph-primary"
                  onClick={() => void importClientEndpointTemplateCode()}
                  disabled={templateEndpointBusy || !templateEndpointImportCode.trim()}
                >
                  {templateEndpointBusy ? "Importing…" : "Validate and import Client endpoint"}
                </button>
                <button
                  type="button"
                  className="advanced-graph-secondary"
                  onClick={() => void refreshImportedEndpointDrafts()}
                  disabled={loadingImportedEndpoints || templateEndpointBusy}
                >
                  <RefreshCw size={13} className={loadingImportedEndpoints ? "spin" : ""} /> Refresh imported endpoints
                </button>
              </div>
              <div className="advanced-graph-library-controls">
                <label>Imported local Client endpoint drafts
                  <select
                    aria-label="Imported Client endpoint draft"
                    value={selectedImportedEndpointId}
                    onChange={(event) => setSelectedImportedEndpointId(event.target.value)}
                    disabled={loadingImportedEndpoints || importedEndpointDrafts.length === 0}
                  >
                    <option value="">Select an imported Client draft</option>
                    {importedEndpointDrafts.map((item) => (
                      <option key={item.endpoint_id} value={item.endpoint_id}>
                        {item.name} · Client · {item.node_count} nodes
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <div className="advanced-graph-actions">
                <button
                  type="button"
                  className="advanced-graph-secondary"
                  onClick={() => void loadImportedClientEndpointDraft(selectedImportedEndpointId)}
                  disabled={!selectedImportedEndpointId || loadingImportedEndpoints || templateEndpointBusy}
                >
                  Load only Client graph into editor
                </button>
                <button
                  type="button"
                  className="advanced-graph-small-button danger"
                  onClick={() => void deleteImportedClientEndpointDraft(selectedImportedEndpointId)}
                  disabled={!selectedImportedEndpointId || loadingImportedEndpoints || templateEndpointBusy}
                >
                  <Trash2 size={13} /> Delete local endpoint draft
                </button>
              </div>
              {templateEndpointError && <div className="advanced-graph-error" role="alert"><XCircle size={15} />{templateEndpointError}</div>}
              {templateEndpointMessage && <div className="advanced-graph-message" role="status">{templateEndpointMessage}</div>}
              {importedEndpointDrafts.length === 0 && !loadingImportedEndpoints && (
                <div className="advanced-graph-library-empty">No imported Client endpoint drafts are stored on this Manager.</div>
              )}
              <p className="advanced-graph-security-note">The receiver checks the code's declared five-minute expiry against its local clock, but the code is unsigned: a holder can change the payload or expiry and recompute the checksum. The nonce ledger enforces one import per receiving Manager, not global one-time use across different Managers. This is not an authenticated invitation. The existing panel remains HTTP-only; the code is transmitted without HTTP encryption, so use only a trusted private network path. Import validates this endpoint's local schema and graph only; the original two-endpoint pair was validated by the issuing Manager. Review the imported config before any separate registration or activation.</p>
            </section>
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
                      <div className="advanced-graph-registered-actions">
                        <button
                          type="button"
                          className="advanced-graph-small-button"
                          onClick={() => void loadRegisteredCoreTunnelForEdit(item.tunnel_id)}
                          disabled={!!coreTunnelAction || loadingCoreTunnels || loadingCoreTunnelEdit || savingCoreTunnelEdit}
                        >{loadingCoreTunnelEdit && editingCoreTunnelId === item.tunnel_id ? "Loading…" : "Edit"}</button>
                        <button
                          type="button"
                          className="advanced-graph-small-button danger"
                          onClick={() => void removeRegisteredCoreTunnel(item.tunnel_id)}
                          disabled={!!coreTunnelAction || loadingCoreTunnels || savingCoreTunnelEdit}
                        >{coreTunnelAction === item.tunnel_id ? "Removing…" : "Remove"}</button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
              {editingCoreTunnelId && (
                <div className="advanced-graph-core-edit">
                  <div className="advanced-graph-section-title">
                    <div>
                      <h4>Edit registered {editingCoreTunnelRole.toUpperCase()} endpoint</h4>
                      <p>Only this Manager-owned endpoint graph is edited. Its paired endpoint on the other Manager is not changed.</p>
                    </div>
                  </div>
                  <label>Registered tunnel name
                    <input
                      value={editingCoreTunnelName}
                      onChange={(event) => setEditingCoreTunnelName(event.target.value)}
                      maxLength={80}
                      disabled={savingCoreTunnelEdit}
                    />
                  </label>
                  <label>Local endpoint graph JSON
                    <textarea
                      aria-label="Registered Core tunnel graph JSON"
                      value={editingCoreTunnelConfig}
                      onChange={(event) => setEditingCoreTunnelConfig(event.target.value)}
                      rows={18}
                      spellCheck={false}
                      disabled={savingCoreTunnelEdit}
                    />
                  </label>
                  <p className="advanced-graph-security-note">This graph may contain passwords or private credentials and is returned only to this authenticated Manager session. Update requires the Manager-owned Core to already be stopped. The update writes a verified new generation, retains the exact previous generation, and leaves Core stopped; it does not restart Core, change firewall rules, or contact the paired Manager. A legacy single tunnel is migrated into the Manager's multi-tunnel inventory when updated.</p>
                  <div className="advanced-graph-actions">
                    <button type="button" className="advanced-graph-secondary" onClick={() => {
                      setEditingCoreTunnelId("");
                      setEditingCoreTunnelConfig("");
                    }} disabled={savingCoreTunnelEdit}>Cancel edit</button>
                    <button type="button" className="advanced-graph-primary" onClick={() => void saveRegisteredCoreTunnelEdit()} disabled={savingCoreTunnelEdit || !editingCoreTunnelName.trim() || !editingCoreTunnelConfig.trim()}>
                      {savingCoreTunnelEdit ? "Updating…" : "Update this Core tunnel"}
                    </button>
                  </div>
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
                <div><h3>{side === "client" ? "Client" : "Server"} graph</h3><span>{connectionSource ? `Choose a destination node for ${connectionSource.label}.` : "Drag cards to reorder; click a Connect handle then a destination, or drag a handle onto a node."}</span></div>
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
                        className={"advanced-graph-node-card" + (isSelected ? " selected" : "") + (connectionSource && connectionSource.sourceName !== node.name ? " link-drop-target" : "")}
                        key={node.name + "-" + index}
                        draggable
                        onDragStart={(event) => startDrag(event, index)}
                        onDragOver={(event) => {
                          event.preventDefault();
                          const isConnectionDrag =
                            connectionSource !== null ||
                            Array.from(event.dataTransfer.types).includes("application/x-waterwall-node-link");
                          event.dataTransfer.dropEffect = isConnectionDrag ? "link" : "move";
                        }}
                        onDrop={(event) => dropNode(event, index)}
                        onClick={() => {
                          if (connectionSource) {
                            connectNode(connectionSource, node.name);
                            setConnectionSource(null);
                            return;
                          }
                          void ensureSchema(node.type);
                          setSelectedNames((current) => ({ ...current, [side]: node.name }));
                        }}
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
                            onDragStart={(event) => startConnectionDrag(event, { sourceName: node.name, kind: "next", label: "next edge" })}
                            // A completed drop clears the selection; an unsuccessful
                            // drag leaves it active for click-to-connect.
                            onDragEnd={() => {}}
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
                      <>
                        <ConditionalAlternativeGuidance groups={settingsState.alternativeGroups} value={selectedNode.settings} />
                        <div className="advanced-graph-fields-grid">
                        {Object.entries(settingsFields).map(([name, field]) => (
                          <ConditionalSchemaFieldEditor
                            key={name}
                            name={name}
                            field={field}
                            required={settingsState.required.has(name)}
                            requiredReason={settingsState.requiredReasons.get(name)}
                            prohibitedReason={settingsState.prohibitedReasons.get(name)}
                            valueConstraint={settingsState.valueConstraints.get(name)}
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
                      </>
                    ) : (
                      <p className="advanced-graph-hint">No extracted settings schema is available for this node. Use raw node JSON to edit its settings.</p>
                    )}
                    {selectedSchema && <p className="advanced-graph-hint">Reference schema loaded. Final field and graph validation runs on the Manager API.</p>}
                  </div>
                  <NamedReferenceEditor
                    node={selectedNode}
                    nodes={activeGraph.nodes}
                    onChange={(settings) => updateSelectedNode({ settings })}
                    onStartConnection={startConnectionDrag}
                    onEndConnection={() => setConnectionSource(null)}
                    onSelectConnection={selectConnectionTarget}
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
                <button type="button" aria-label="Remove pair mapping" onClick={() => {
                  setPairs((current) => current.filter((_, itemIndex) => itemIndex !== index));
                  setCompileResult(null);
                }}><Trash2 size={14} /></button>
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
          <section className="advanced-graph-transfer" aria-label="Advanced design code transfer">
            <div className="advanced-graph-section-title">
              <div>
                <h3>Transfer the complete design with a code</h3>
                <p>Includes both endpoint graphs, settings, endpoint labels and node-pair mappings.</p>
              </div>
            </div>
            <div className="advanced-graph-actions">
              <button type="button" className="advanced-graph-primary" onClick={() => void generateTransferCode()} disabled={transferBusy}>
                {transferBusy ? "Processing…" : "Generate full design code"}
              </button>
              <button type="button" className="advanced-graph-secondary" onClick={() => void importTransferCode()} disabled={transferBusy || !transferCode.trim()}>
                Validate and load code
              </button>
            </div>
            <label className="advanced-graph-transfer-field">Advanced tunnel transfer code
              <textarea
                aria-label="Advanced tunnel transfer code"
                value={transferCode}
                onChange={(event) => {
                  setTransferCode(event.target.value);
                  setTransferError("");
                  setTransferMessage("");
                }}
                rows={5}
                spellCheck={false}
                placeholder="WWM-ADVANCED1:…"
              />
            </label>
            {transferError && <div className="advanced-graph-error" role="alert"><XCircle size={16} />{transferError}</div>}
            {transferMessage && <div className="advanced-graph-message" role="status">{transferMessage}</div>}
            <p className="advanced-graph-security-note">This code is Base64, not encryption. It may contain passwords, private keys and shared secrets from both endpoints. Copy the complete text and send it only through a private channel. Import only loads a validated design into this editor; it does not register or start Core.</p>
          </section>
          {(fileError || compileError) && <div className="advanced-graph-error"><XCircle size={16} />{fileError || compileError}</div>}
          {fileMessage && <div className="advanced-graph-message" role="status">{fileMessage}</div>}
          {compileResult && (
            <div className="advanced-graph-result">
              <div className={"advanced-graph-result-state " + (compileResult.compiled ? "success" : "failed")}>
                {compileResult.compiled ? <CheckCircle2 size={18} /> : <AlertCircle size={18} />}
                <strong>{compileResult.compiled ? "Both graphs passed structural and pair validation" : "Graph validation needs correction"}</strong>
              </div>
              <p>{compileResult.message}</p>
              {compileResult.validation && (
                <div className="advanced-graph-connection-diagnostics-grid">
                  <ConnectionDiagnostics title="Client" validation={compileResult.validation.client_graph} />
                  <ConnectionDiagnostics title="Server" validation={compileResult.validation.server_graph} />
                </div>
              )}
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
              <InstalledCoreCapabilityNotice validation={compileResult} />
              <p className="advanced-graph-deferred-note">
                Compile-time capability evidence is read-only and bound to this Manager's exact installed Core artifact. It does not test config acceptance, startup, remote handshakes or traffic. Runtime sandbox validation is disabled by project policy.
              </p>

            </div>
          )}
          <p className="advanced-graph-security-note">Design and config downloads may contain credentials, private keys or shared secrets. Keep them private. This editor does not write files on the server, connect to the peer Manager, deploy configs or restart any Core service.</p>
        </>
      )}
    </section>
  );
}
