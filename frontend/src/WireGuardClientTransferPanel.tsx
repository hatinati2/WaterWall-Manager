import { useEffect, useState } from "react";
import { ArrowDownToLine, FileUp, LoaderCircle, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type WireGuardClientConfig = {
  name: string;
  nodes: Array<{
    name: string;
    type: string;
    settings: Record<string, unknown>;
    next?: string;
  }>;
};

const CODE_PREFIX = "WWM-WGCLIENT1:";
const FORMAT_NAME = "WWM-WGCLIENT1";
const REDACTED_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const MAX_CODE_LENGTH = 64 * 1024;

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function hasExactKeys(value: unknown, required: string[], optional: string[] = []): value is Record<string, unknown> {
  if (!isRecord(value)) return false;
  const keys = Object.keys(value).sort();
  const allowed = [...required, ...optional].sort();
  return required.every((key) => Object.prototype.hasOwnProperty.call(value, key))
    && keys.every((key) => allowed.includes(key));
}

function validKey(value: unknown): value is string {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(value)) return false;
  try {
    return atob(value).length === 32;
  } catch {
    return false;
  }
}

function validIpv4Cidr(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const parts = value.split("/");
  if (parts.length !== 2 || !/^(\d{1,3}\.){3}\d{1,3}$/.test(parts[0])) return false;
  const octets = parts[0].split(".").map(Number);
  const prefix = Number(parts[1]);
  return octets.every((part) => Number.isInteger(part) && part >= 0 && part <= 255)
    && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32;
}

function validHost(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 253
    && /^[A-Za-z0-9.-]+$/.test(value) && !value.startsWith(".") && !value.endsWith(".");
}

function validPort(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 65535;
}

function validInterfaceName(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_.-]{1,15}$/.test(value);
}

function isWireGuardClientConfig(value: unknown): value is WireGuardClientConfig {
  if (!hasExactKeys(value, ["name", "nodes"]) || value.name !== "wireguard-packet-client" || !Array.isArray(value.nodes) || value.nodes.length !== 3) {
    return false;
  }
  const [tun, wireguard, carrier] = value.nodes;
  if (!hasExactKeys(tun, ["name", "type", "settings", "next"])
    || tun.name !== "client-tun" || tun.type !== "TunDevice" || tun.next !== "wireguard-client"
    || !hasExactKeys(tun.settings, ["device-name", "device-ip", "device-mtu", "gso", "route-table", "system-route"])) {
    return false;
  }
  const tunSettings = tun.settings;
  const tunPrefix = typeof tunSettings["device-ip"] === "string"
    ? Number(tunSettings["device-ip"].split("/")[1])
    : 0;
  if (!validInterfaceName(tunSettings["device-name"])
    || !validIpv4Cidr(tunSettings["device-ip"])
    || !Number.isInteger(tunPrefix) || tunPrefix < 1
    || typeof tunSettings["device-mtu"] !== "number"
    || !Number.isInteger(tunSettings["device-mtu"])
    || tunSettings["device-mtu"] < 68 || tunSettings["device-mtu"] > 65535
    || tunSettings.gso !== false
    || tunSettings["route-table"] !== "off"
    || tunSettings["system-route"] !== false) {
    return false;
  }

  if (!hasExactKeys(wireguard, ["name", "type", "settings", "next"])
    || wireguard.name !== "wireguard-client" || wireguard.type !== "WireGuardClient" || wireguard.next !== "udp-carrier"
    || !hasExactKeys(wireguard.settings, ["privatekey", "mtu", "peers"])) {
    return false;
  }
  const wgSettings = wireguard.settings;
  if (!validKey(wgSettings.privatekey)
    || typeof wgSettings.mtu !== "number"
    || !Number.isInteger(wgSettings.mtu)
    || wgSettings.mtu < 68 || wgSettings.mtu > 65535
    || wgSettings.mtu !== tunSettings["device-mtu"]
    || !Array.isArray(wgSettings.peers) || wgSettings.peers.length !== 1) {
    return false;
  }

  const peer = wgSettings.peers[0];
  if (!hasExactKeys(peer, ["publickey", "allowedips", "endpoint", "persistentkeepalive"], ["presharedkey"])
    || !validKey(peer.publickey)
    || typeof peer.allowedips !== "string") {
    return false;
  }
  const allowedIps = peer.allowedips.split(",");
  if (allowedIps.length < 1 || allowedIps.length > 16 || allowedIps.some((cidr) => !validIpv4Cidr(cidr))) return false;
  if (Object.prototype.hasOwnProperty.call(peer, "presharedkey") && !validKey(peer.presharedkey)) return false;
  if (typeof peer.endpoint !== "string") return false;
  const endpointSeparator = peer.endpoint.lastIndexOf(":");
  if (endpointSeparator <= 0) return false;
  const endpointHost = peer.endpoint.slice(0, endpointSeparator);
  const endpointPort = Number(peer.endpoint.slice(endpointSeparator + 1));
  if (!validHost(endpointHost) || !validPort(endpointPort)) return false;
  if (typeof peer.persistentkeepalive !== "number"
    || !Number.isInteger(peer.persistentkeepalive)
    || peer.persistentkeepalive < 0 || peer.persistentkeepalive > 65535) return false;

  if (!hasExactKeys(carrier, ["name", "type", "settings"])
    || carrier.name !== "udp-carrier" || carrier.type !== "UdpConnector"
    || !hasExactKeys(carrier.settings, ["address", "port"])
    || carrier.settings.address !== endpointHost
    || carrier.settings.port !== endpointPort
    || !validHost(carrier.settings.address)
    || !validPort(carrier.settings.port)) {
    return false;
  }
  return true;
}

function encodeClientCode(config: WireGuardClientConfig): string {
  const envelope = JSON.stringify({ format: FORMAT_NAME, version: 1, client_config: config });
  const bytes = new TextEncoder().encode(envelope);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  const base64url = btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  return CODE_PREFIX + base64url;
}

function isJsonWhitespace(character: string): boolean {
  const code = character.charCodeAt(0);
  return character === " " || code === 9 || code === 10 || code === 13;
}

function hasDuplicateJsonObjectKeys(json: string): boolean {
  const stack: Array<{ type: "object" | "array"; keys?: Set<string> }> = [];
  let index = 0;

  while (index < json.length) {
    const character = json[index];
    if (isJsonWhitespace(character)) {
      index += 1;
      continue;
    }
    if (character === "{") {
      stack.push({ type: "object", keys: new Set<string>() });
      index += 1;
      continue;
    }
    if (character === "[") {
      stack.push({ type: "array" });
      index += 1;
      continue;
    }
    if (character === "}" || character === "]") {
      const expected = character === "}" ? "object" : "array";
      if (stack[stack.length - 1]?.type === expected) stack.pop();
      index += 1;
      continue;
    }
    if (character !== '"') {
      index += 1;
      continue;
    }

    const start = index;
    index += 1;
    while (index < json.length) {
      if (json[index] === "\\") {
        index += 2;
      } else if (json[index] === '"') {
        index += 1;
        break;
      } else {
        index += 1;
      }
    }

    let decoded: unknown;
    try {
      decoded = JSON.parse(json.slice(start, index)) as unknown;
    } catch {
      // The full JSON.parse below reports malformed strings consistently.
      return false;
    }
    let lookahead = index;
    while (lookahead < json.length && isJsonWhitespace(json[lookahead])) lookahead += 1;
    const current = stack[stack.length - 1];
    if (typeof decoded === "string" && current?.type === "object" && json[lookahead] === ":") {
      const keys = current.keys;
      if (!keys) return true;
      if (keys.has(decoded)) return true;
      keys.add(decoded);
    }
  }
  return false;
}

function decodeClientCode(value: string): WireGuardClientConfig {
  const code = value.trim();
  if (!code.startsWith(CODE_PREFIX) || code.length > MAX_CODE_LENGTH) {
    throw new Error("Enter a complete WWM-WGCLIENT1 code within the supported size limit.");
  }
  const encoded = code.slice(CODE_PREFIX.length);
  if (!encoded || !/^[A-Za-z0-9_-]+$/.test(encoded)) {
    throw new Error("The WireGuard Client handoff code is not valid Base64URL.");
  }
  const base64 = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - encoded.length % 4) % 4);
  let binary: string;
  try {
    binary = atob(base64);
  } catch {
    throw new Error("The WireGuard Client handoff code could not be decoded.");
  }
  const canonicalBase64url = btoa(binary).replace(/=/g, "").replaceAll("+", "-").replaceAll("/", "_");
  if (canonicalBase64url !== encoded) {
    throw new Error("The WireGuard Client handoff code is not canonical Base64URL.");
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  let jsonText: string;
  try {
    jsonText = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("The WireGuard Client handoff payload is not valid UTF-8 JSON.");
  }
  if (hasDuplicateJsonObjectKeys(jsonText)) {
    throw new Error("The WireGuard Client handoff payload contains duplicate JSON object keys.");
  }
  let envelope: unknown;
  try {
    envelope = JSON.parse(jsonText) as unknown;
  } catch {
    throw new Error("The WireGuard Client handoff payload is not valid UTF-8 JSON.");
  }
  if (!hasExactKeys(envelope, ["format", "version", "client_config"])
    || envelope.format !== FORMAT_NAME || envelope.version !== 1
    || !isWireGuardClientConfig(envelope.client_config)) {
    throw new Error("The handoff does not contain a supported, valid static-peer WireGuard Client graph.");
  }
  return envelope.client_config;
}

function redactClientConfig(config: WireGuardClientConfig): WireGuardClientConfig {
  const copy = JSON.parse(JSON.stringify(config)) as WireGuardClientConfig;
  const wireguard = copy.nodes.find((node) => node.type === "WireGuardClient");
  if (wireguard) {
    wireguard.settings.privatekey = REDACTED_KEY;
    const peers = wireguard.settings.peers;
    if (Array.isArray(peers)) {
      wireguard.settings.peers = peers.map((peer) => {
        if (!isRecord(peer)) return peer;
        const { presharedkey: _presharedkey, ...safePeer } = peer;
        return safePeer;
      });
    }
  }
  return copy;
}

function downloadClientConfig(config: WireGuardClientConfig): void {
  const blob = new Blob([JSON.stringify(config, null, 2) + "\n"], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "waterwall-wireguard-client-imported.json";
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function WireGuardClientTransferPanel({
  apiFetch,
  clientConfig,
  valid,
}: {
  apiFetch: ApiFetch;
  clientConfig: WireGuardClientConfig | null;
  valid: boolean;
}) {
  const [generatedCode, setGeneratedCode] = useState("");
  const [importCode, setImportCode] = useState("");
  const [importedConfig, setImportedConfig] = useState<WireGuardClientConfig | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  useEffect(() => {
    setGeneratedCode("");
  }, [clientConfig]);

  function createCode() {
    if (!clientConfig || !valid) return;
    setError("");
    setMessage("");
    setGeneratedCode(encodeClientCode(clientConfig));
  }

  async function importCodeInBrowser() {
    if (busy || !importCode.trim()) return;
    setBusy(true);
    setError("");
    setMessage("");
    setImportedConfig(null);
    try {
      const config = decodeClientCode(importCode);
      const response = await apiFetch("/api/validate/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(redactClientConfig(config)),
      });
      const payload = await response.json() as {
        valid?: boolean;
        errors?: Array<{ path: string; message: string }>;
        detail?: string;
      };
      if (!response.ok || payload.valid !== true || (payload.errors?.length ?? 0) > 0) {
        const firstError = payload.errors?.[0]?.message;
        throw new Error(payload.detail ?? firstError ?? "The receiving Manager rejected the redacted Client graph.");
      }
      setImportedConfig(config);
      setImportCode("");
      setMessage("The Client graph passed this Manager's schema/graph checks. Its real private key and optional PSK stayed in this browser; nothing was saved in Manager storage or registered with Core.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The WireGuard Client handoff could not be imported.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="modular-save-draft wireguard-client-transfer" aria-label="Browser-only WireGuard Client handoff">
      <h4>Browser-only WireGuard Client handoff</h4>
      <p>Create a portable code from the generated Client endpoint, then paste it into this panel on the receiving Manager. The transfer and imported draft stay in browser memory; this flow never stores the Client config in the Manager's design library.</p>
      <div className="datagram-builder-note" role="note">
        <ShieldAlert size={16} />
        <p>
          The code contains the Client private key and, when enabled, the shared PSK. Base64URL is not encryption. The code has no signature, sender authentication, expiry or replay protection; review the destination and keys before downloading. The receiving Manager receives only a redacted graph for validation (private key replaced and PSK removed). The HTTP-only panel itself is unencrypted, so use only a trusted private network path and transfer the code out-of-band over a trusted channel.
        </p>
      </div>
      <div className="modular-actions">
        <button type="button" className="modular-primary" onClick={createCode} disabled={!clientConfig || !valid}>
          <ShieldCheck size={15} /> Create browser-only Client code
        </button>
      </div>
      <label className="advanced-graph-transfer-field">
        Generated WWM-WGCLIENT1 Client code
        <textarea readOnly value={generatedCode} rows={4} spellCheck={false}
          placeholder="Validate both endpoints, then create the Client-only code." />
      </label>
      <div className="advanced-graph-section-title">
        <div>
          <h4>Import a WireGuard Client code</h4>
          <p>Import can be used before generating a local tunnel. The full Client config remains in this page's memory until the page is closed or refreshed.</p>
        </div>
      </div>
      <label className="advanced-graph-transfer-field">
        WWM-WGCLIENT1 code to import
        <textarea value={importCode} onChange={(event) => { setImportCode(event.target.value); setError(""); setMessage(""); }}
          rows={4} spellCheck={false} placeholder="WWM-WGCLIENT1:…" disabled={busy} />
      </label>
      <div className="modular-actions">
        <button type="button" className="modular-secondary" onClick={() => void importCodeInBrowser()} disabled={busy || !importCode.trim()}>
          {busy ? <LoaderCircle size={15} className="spin" /> : <FileUp size={15} />}
          {busy ? "Validating redacted Client graph…" : "Validate and import Client code"}
        </button>
        {importedConfig && (
          <button type="button" className="modular-secondary" onClick={() => downloadClientConfig(importedConfig)}>
            <ArrowDownToLine size={15} /> Download imported Client config
          </button>
        )}
      </div>
      {importedConfig && (
        <p className="modular-message" role="status">
          Imported Client graph: {importedConfig.nodes.length} nodes. It is available for download only; no Manager-side draft or Core configuration was created.
        </p>
      )}
      {error && <p className="modular-error" role="alert"><XCircle size={15} /> {error}</p>}
      {message && <p className="modular-message" role="status">{message}</p>}
    </section>
  );
}
