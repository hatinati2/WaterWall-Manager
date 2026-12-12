import { useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  Download,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { saveRemoteExitDraft } from "./remoteExitDraft";
import TemplateEndpointTransferPanel from "./TemplateEndpointTransferPanel";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type ConfigNode = {
  name: string;
  type: string;
  settings?: Record<string, unknown>;
  next?: string;
};
type EndpointConfig = { name: string; "config-version": number; nodes: ConfigNode[] };
type PairInput = { client_node: string; server_node: string };
type GeneratedConfigs = {
  client: EndpointConfig;
  server: EndpointConfig;
  pairs: PairInput[];
};
type ValidationIssue = { path: string; message: string };
type PairCheck = { checks?: string[] };
type PairReport = {
  valid: boolean;
  message?: string;
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
  pair_checks: PairCheck[];
  runtime_validation_required: boolean;
};

function createUuidV4(): string {
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.getRandomValues) {
    throw new Error("Secure random UUID generation is not available in this browser.");
  }
  const bytes = new Uint8Array(16);
  cryptoApi.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join("-");
}

function utf8Bytes(value: string): number {
  return new TextEncoder().encode(value).length;
}

function validUuid(value: string): boolean {
  return /^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$/.test(value.trim());
}

function validHost(value: string): boolean {
  const host = value.trim();
  if (!host || host.includes("://") || /[\s/?#@]/.test(host)) return false;
  if (host.includes(":")) return /^\[[0-9a-fA-F:.]+\]$/.test(host);
  return /^[A-Za-z0-9.-]+$/.test(host);
}

function socketAddress(value: string): string {
  const host = value.trim();
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function validPort(value: number, allowPrivileged = false): boolean {
  return Number.isInteger(value)
    && value >= (allowPrivileged ? 1 : 1024)
    && value <= 65535;
}

function makeVmessPair(
  uuid: string,
  serverAddress: string,
  serverTcpPort: number,
  localSocksPort: number,
  tlsSni: string,
  certificatePath: string,
  privateKeyPath: string,
): GeneratedConfigs {
  return {
    client: {
      name: "vmess-socks5-client",
      "config-version": 1,
      nodes: [
        {
          name: "local-socks",
          type: "TcpUdpListener",
          settings: { address: "127.0.0.1", port: localSocksPort },
          next: "socks",
        },
        {
          name: "socks",
          type: "Socks5Server",
          settings: {
            "no-auth": true,
            connect: true,
            udp: true,
            ipv4: "127.0.0.1",
          },
          next: "vmess",
        },
        {
          name: "vmess",
          type: "VmessClient",
          settings: {
            uuid: uuid.trim(),
            address: "dest_context->address",
            port: "dest_context->port",
            protocol: "dest_context->protocol",
            security: "aes-128-gcm",
            "dns-behaviour": { resolve: false },
          },
          next: "tls",
        },
        {
          name: "tls",
          type: "TlsClient",
          settings: { sni: tlsSni.trim(), verify: true },
          next: "server",
        },
        {
          name: "server",
          type: "TcpConnector",
          settings: { address: socketAddress(serverAddress), port: serverTcpPort },
        },
      ],
    },
    server: {
      name: "vmess-socks5-server",
      "config-version": 1,
      nodes: [
        {
          name: "entry",
          type: "TcpListener",
          settings: { address: "0.0.0.0", port: serverTcpPort },
          next: "tls",
        },
        {
          name: "tls",
          type: "TlsServer",
          settings: {
            "cert-file": certificatePath.trim(),
            "key-file": privateKeyPath.trim(),
          },
          next: "vmess",
        },
        {
          name: "vmess",
          type: "VmessServer",
          settings: { uuid: uuid.trim(), connect: true, udp: true },
          next: "outbound",
        },
        {
          name: "outbound",
          type: "TcpUdpConnector",
          settings: {
            address: "dest_context->address",
            port: "dest_context->port",
          },
        },
      ],
    },
    pairs: [
      { client_node: "vmess", server_node: "vmess" },
      { client_node: "tls", server_node: "tls" },
    ],
  };
}

function downloadConfig(fileName: string, config: EndpointConfig): void {
  const blob = new Blob([JSON.stringify(config, null, 2)], {
    type: "application/json;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export default function VmessTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [expanded, setExpanded] = useState(false);
  const [serverAddress, setServerAddress] = useState("");
  const [serverTcpPort, setServerTcpPort] = useState(443);
  const [localSocksPort, setLocalSocksPort] = useState(1080);
  const [tlsSni, setTlsSni] = useState("");
  const [certificatePath, setCertificatePath] = useState("");
  const [privateKeyPath, setPrivateKeyPath] = useState("");
  const [uuid, setUuid] = useState(() => {
    try {
      return createUuidV4();
    } catch {
      return "";
    }
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [generated, setGenerated] = useState<GeneratedConfigs | null>(null);
  const [report, setReport] = useState<PairReport | null>(null);
  const [savingDraft, setSavingDraft] = useState(false);
  const [draftError, setDraftError] = useState("");
  const [draftMessage, setDraftMessage] = useState("");

  function clearValidation() {
    setGenerated(null);
    setReport(null);
    setError("");
    setDraftError("");
    setDraftMessage("");
  }

  function generateNewUuid() {
    clearValidation();
    try {
      setUuid(createUuidV4());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Secure UUID generation is unavailable.");
    }
  }

  async function validateAndGenerate() {
    clearValidation();
    if (!validHost(serverAddress)) {
      setError("Enter the remote VMess Server address as a hostname, IPv4 address or bracketed IPv6 address, without a scheme or port.");
      return;
    }
    if (!validHost(tlsSni) || utf8Bytes(tlsSni.trim()) > 255) {
      setError("Enter the TLS certificate hostname (SNI), up to 255 UTF-8 bytes.");
      return;
    }
    if (!validPort(serverTcpPort, true) || !validPort(localSocksPort)) {
      setError("Use ports 1–65535 for the remote TLS listener and 1024–65535 for the local SOCKS5 listener.");
      return;
    }
    if (!validUuid(uuid)) {
      setError("Generate a fresh UUID or enter a valid dashed or compact UUID.");
      return;
    }
    if (!certificatePath.trim() || !privateKeyPath.trim()) {
      setError("Enter the Server certificate-chain path and private-key path for TLS.");
      return;
    }

    const candidate = makeVmessPair(
      uuid,
      serverAddress,
      serverTcpPort,
      localSocksPort,
      tlsSni,
      certificatePath,
      privateKeyPath,
    );
    setBusy(true);
    try {
      const response = await apiFetch("/api/validate/pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_config: candidate.client,
          server_config: candidate.server,
          pairs: candidate.pairs,
        }),
      });
      const payload = await response.json() as PairReport & { detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "VMess endpoint validation is unavailable.");
      if (typeof payload.valid !== "boolean") throw new Error("The pair validator returned an unexpected response.");
      setGenerated(candidate);
      setReport(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The VMess endpoint graphs could not be validated.");
    } finally {
      setBusy(false);
    }
  }

  async function saveForPairedTransfer() {
    if (!generated || !report?.valid) return;
    setSavingDraft(true);
    setDraftError("");
    setDraftMessage("");
    try {
      const saved = await saveRemoteExitDraft(apiFetch, "Remote VMess over TLS", generated);
      setDraftMessage(
        "Saved in this Manager's private tunnel library (ID " + saved.tunnel_id + "). Open Advanced Graph Editor, refresh Saved tunnel library, select this Server draft, then use Transfer Client endpoint."
      );
    } catch (reason) {
      setDraftError(reason instanceof Error ? reason.message : "The remote-exit design could not be saved.");
    } finally {
      setSavingDraft(false);
    }
  }

  const pairChecks = report?.pair_checks?.flatMap((item) => item.checks ?? []) ?? [];

  return (
    <section className="remote-vmess-panel" aria-label="Remote VMess proxy template">
      <button
        type="button"
        className="vmess-builder-toggle"
        aria-expanded={expanded}
        onClick={() => setExpanded((value) => !value)}
      >
        <span>
          <strong>{expanded ? "Hide remote VMess / TLS setup" : "Show remote VMess / TLS setup"}</strong>
          <small>Remote SOCKS5 exit for TCP and UDP using modern VMess AEAD with AES-128-GCM inside verified TLS.</small>
        </span>
        <ChevronDown size={17} />
      </button>

      {expanded && (
        <section className="datagram-builder vmess-builder" aria-labelledby="vmess-builder-heading">
          <div className="datagram-builder-heading">
            <div>
              <span className="datagram-builder-eyebrow">REMOTE EXIT · SOCKS5 TCP + UDP</span>
              <h3 id="vmess-builder-heading">VMess remote exit over TLS</h3>
              <p>Applications use a local SOCKS5 proxy. VMess carries each requested destination to the remote Server, which opens the TCP or UDP connection from its own host.</p>
            </div>
            <span className="datagram-builder-badge">VMess v0 · TLS</span>
          </div>

          <div className="datagram-builder-note vmess-security-note" role="note">
            <ShieldAlert size={17} />
            <p><strong>VMess uses modern AEAD authentication with AES-128-GCM body security.</strong> This template also wraps VMess in TLS with certificate verification enabled. The shared UUID authenticates the VMess request; TLS authenticates the Server certificate to the Client, not the Client to the Server. Keep both downloaded configs private and keep the Client and Server clocks synchronized because VMess authentication is time-sensitive.</p>
          </div>
          <div className="datagram-builder-note vmess-info-note" role="note">
            <ShieldCheck size={17} />
            <p>The local SOCKS5 listener is fixed to 127.0.0.1 and uses no-auth only on loopback. TCP CONNECT and UDP ASSOCIATE are enabled. UDP datagrams travel inside the TCP/TLS connection and are restored to UDP at the remote Server; no public UDP listener is created. Destination hostnames are sent to the remote exit for resolution.</p>
          </div>

          <div className="datagram-builder-fields">
            <label className="datagram-builder-field">
              <span>Remote VMess Server address</span>
              <input value={serverAddress} onChange={(event) => { setServerAddress(event.target.value); clearValidation(); }}
                placeholder="198.51.100.20" autoComplete="off" />
              <small>Actual IP/hostname used by the Client TcpConnector. Enter a host only; the port is separate.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server TCP/TLS port</span>
              <input type="number" min={1} max={65535} value={serverTcpPort}
                onChange={(event) => { setServerTcpPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Used by the Server TcpListener and Client TcpConnector. Official proxy example: 443.</small>
            </label>
            <label className="datagram-builder-field">
              <span>TLS SNI / certificate hostname</span>
              <input value={tlsSni} onChange={(event) => { setTlsSni(event.target.value); clearValidation(); }}
                placeholder="tunnel.example.com" autoComplete="off" />
              <small>The certificate presented by the Server must be valid for this name; it can differ from the carrier IP.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Local SOCKS5 port</span>
              <input type="number" min={1024} max={65535} value={localSocksPort}
                onChange={(event) => { setLocalSocksPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Local TCP control and UDP entry port. Bind address remains 127.0.0.1.</small>
            </label>
            <div className="datagram-builder-field">
              <label htmlFor="vmess-shared-uuid">Shared VMess UUID</label>
              <div className="vmess-uuid-controls">
                <input id="vmess-shared-uuid" value={uuid}
                  onChange={(event) => { setUuid(event.target.value); clearValidation(); }}
                  placeholder="Generate a fresh UUID" autoComplete="off" spellCheck={false} />
                <button type="button" className="modular-secondary" onClick={generateNewUuid}>
                  Generate new UUID
                </button>
              </div>
              <small>The same UUID is written into both endpoint configs. The Manager does not store or transfer it to another host.</small>
            </div>
            <label className="datagram-builder-field">
              <span>Server certificate-chain path</span>
              <input value={certificatePath} onChange={(event) => { setCertificatePath(event.target.value); clearValidation(); }}
                placeholder="/etc/waterwall/fullchain.pem" autoComplete="off" />
              <small>Existing file path on the Server host. The Manager does not copy or inspect the certificate.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server private-key path</span>
              <input value={privateKeyPath} onChange={(event) => { setPrivateKeyPath(event.target.value); clearValidation(); }}
                placeholder="/etc/waterwall/privkey.pem" autoComplete="off" />
              <small>Existing file path on the Server host. The private key contents are never placed in the Client config.</small>
            </label>
          </div>

          <div className="datagram-builder-actions">
            <button type="button" className="modular-primary" onClick={() => void validateAndGenerate()} disabled={busy}>
              <ShieldCheck size={15} /> {busy ? "Validating both endpoints…" : "Validate and generate both configs"}
            </button>
          </div>
          {error && <div className="modular-error" role="alert"><XCircle size={16} />{error}</div>}

          {report && generated && (
            <div className="datagram-builder-result">
              <InstalledCoreCapabilityNotice validation={report} />
              <div className={report.valid ? "datagram-builder-result-state success" : "datagram-builder-result-state failed"}>
                {report.valid ? <CheckCircle2 size={17} /> : <XCircle size={17} />}
                <strong>{report.valid ? "Both VMess endpoint graphs are valid" : "VMess pair needs correction"}</strong>
              </div>
              <p>{report.message ?? "The Manager checked both graphs and the VMess/TLS peer relationships."} This is static schema and pair validation, not an installed-Core test.</p>
              {pairChecks.length > 0 && <div className="datagram-builder-checks">
                <strong>VMess / TLS compatibility</strong>
                {pairChecks.map((check, index) => <span key={index}>{check}</span>)}
              </div>}
              {report.errors?.length > 0 && <div className="modular-issues">
                <h4>Validation errors</h4>
                {report.errors.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
              </div>}
              {report.warnings?.length > 0 && <div className="modular-issues warning">
                <h4>Warnings</h4>
                {report.warnings.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
              </div>}
              <div className="datagram-builder-previews">
                <label className="datagram-builder-preview">
                  <span>Client config</span>
                  <textarea readOnly rows={14} value={JSON.stringify(generated.client, null, 2)} />
                </label>
                <label className="datagram-builder-preview">
                  <span>Server config</span>
                  <textarea readOnly rows={14} value={JSON.stringify(generated.server, null, 2)} />
                </label>
              </div>
              <div className="datagram-builder-actions">
                <button type="button" className="modular-secondary" onClick={() => downloadConfig("waterwall-vmess-client.json", generated.client)} disabled={!report.valid}>
                  <Download size={15} /> Download Client config
                </button>
                <button type="button" className="modular-secondary" onClick={() => downloadConfig("waterwall-vmess-server.json", generated.server)} disabled={!report.valid}>
                  <Download size={15} /> Download Server config
                </button>
              </div>
              <div className="datagram-builder-actions">
                <button
                  type="button"
                  className="modular-primary"
                  onClick={() => void saveForPairedTransfer()}
                  disabled={!report.valid || savingDraft}
                >
                  {savingDraft ? "Saving paired design…" : "Save for secure paired transfer"}
                </button>
              </div>
              {draftError && <p className="datagram-builder-result-state failed" role="alert">{draftError}</p>}
              {draftMessage && <p className="datagram-builder-result-state success" role="status">{draftMessage}</p>}
            </div>
          )}
          <TemplateEndpointTransferPanel apiFetch={apiFetch} templateName={"Remote VMess over TLS"} generated={generated} valid={report?.valid ?? false} />
        </section>
      )}
    </section>
  );
}
