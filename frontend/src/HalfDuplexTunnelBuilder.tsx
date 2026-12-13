import { useState } from "react";
import { CheckCircle2, Download, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import TemplateEndpointTransferPanel from "./TemplateEndpointTransferPanel";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type ConfigNode = { name: string; type: string; settings?: Record<string, unknown>; next?: string };
type EndpointConfig = { name: string; "config-version": number; nodes: ConfigNode[] };
type PairInput = { client_node: string; server_node: string };
type GeneratedConfigs = { client: EndpointConfig; server: EndpointConfig; pairs: PairInput[] };
type ValidationIssue = { path: string; message: string };
type PairReport = {
  valid: boolean;
  message?: string;
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
  pair_checks: Array<{ checks?: string[] }>;
  runtime_validation_required: boolean;
};

function validHost(value: string): boolean {
  const host = value.trim();
  if (!host || host.includes("://") || /[\s/?#@]/.test(host)) return false;
  if (host.startsWith("[") && host.endsWith("]")) {
    return /^[\[\]0-9a-fA-F:]+$/.test(host) && host.length >= 4;
  }
  if (!/^[A-Za-z0-9.-]+$/.test(host) || host.length > 253) return false;
  return !host.startsWith(".") && !host.endsWith(".") && !host.includes("..");
}

function validPeerAddress(value: string): boolean {
  const host = value.trim();
  // The generated Server listener binds 0.0.0.0 and uses an IPv4 allowlist.
  // Do not generate an IPv6-literal Client destination for that IPv4-only peer.
  if (host.startsWith("[") && host.endsWith("]")) return false;
  if (!validHost(host)) return false;
  // Do not let an out-of-range dotted quad slip through as a numeric hostname.
  if (/^\\d+(?:\\.\\d+){3}$/.test(host)) {
    return host.split(".").every((octet) => Number(octet) >= 0 && Number(octet) <= 255);
  }
  return true;
}

function validTlsName(value: string): boolean {
  const host = value.trim();
  const labels = host.split(".");
  return host.length <= 255
    && labels.every((label) => label.length > 0 && label.length <= 63
      && /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label))
    && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
}

function socketAddress(value: string): string {
  const host = value.trim();
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function validPort(value: number): boolean {
  return Number.isInteger(value) && value >= 1 && value <= 65535;
}

function normalizePeerWhitelist(value: string): string | null {
  const raw = value.trim();
  const parts = raw.split("/");
  if (parts.length > 2 || !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(parts[0])) return null;
  const octets = parts[0].split(".").map(Number);
  if (octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  const prefix = parts.length === 1 ? 32 : Number(parts[1]);
  if (!Number.isInteger(prefix) || prefix < 1 || prefix > 32) return null;
  return parts[0] + "/" + prefix;
}

function makeHalfDuplexConfigs(
  peerAddress: string,
  peerPort: number,
  peerWhitelist: string,
  clientPort: number,
  serviceAddress: string,
  servicePort: number,
  sni: string,
  serverCertFile: string,
  serverKeyFile: string,
): GeneratedConfigs {
  const client: EndpointConfig = {
    name: "waterwall-halfduplex-client",
    "config-version": 1,
    nodes: [
      {
        name: "client-inbound",
        type: "TcpListener",
        settings: { address: "127.0.0.1", port: clientPort, nodelay: true },
        next: "halfduplex-client",
      },
      {
        name: "halfduplex-client",
        type: "HalfDuplexClient",
        settings: {},
        next: "tls-client",
      },
      {
        name: "tls-client",
        type: "TlsClient",
        settings: { sni, verify: true, alpns: ["http/1.1"] },
        next: "peer-carrier",
      },
      {
        name: "peer-carrier",
        type: "TcpConnector",
        settings: {
          address: socketAddress(peerAddress),
          port: peerPort,
          nodelay: true,
          "dns-behaviour": { resolve: true, strategy: "only-ipv4" },
        },
      },
    ],
  };

  const server: EndpointConfig = {
    name: "waterwall-halfduplex-server",
    "config-version": 1,
    nodes: [
      {
        name: "peer-listener",
        type: "TcpListener",
        settings: { address: "0.0.0.0", port: peerPort, nodelay: true, whitelist: [peerWhitelist] },
        next: "tls-server",
      },
      {
        name: "tls-server",
        type: "TlsServer",
        settings: {
          "cert-file": serverCertFile,
          "key-file": serverKeyFile,
          sni,
          "select-alpns": ["http/1.1"],
        },
        next: "halfduplex-server",
      },
      {
        name: "halfduplex-server",
        type: "HalfDuplexServer",
        settings: {},
        next: "local-service",
      },
      {
        name: "local-service",
        type: "TcpConnector",
        settings: { address: socketAddress(serviceAddress), port: servicePort, nodelay: true },
      },
    ],
  };

  return {
    client,
    server,
    pairs: [
      { client_node: "halfduplex-client", server_node: "halfduplex-server" },
      { client_node: "tls-client", server_node: "tls-server" },
      { client_node: "peer-carrier", server_node: "peer-listener" },
    ],
  };
}

function downloadConfig(fileName: string, config: EndpointConfig): void {
  const blob = new Blob([JSON.stringify(config, null, 2)], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export default function HalfDuplexTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [expanded, setExpanded] = useState(false);
  const [peerAddress, setPeerAddress] = useState("");
  const [peerPort, setPeerPort] = useState(9443);
  const [peerWhitelistInput, setPeerWhitelistInput] = useState("");
  const [clientPort, setClientPort] = useState(1080);
  const [serviceAddress, setServiceAddress] = useState("127.0.0.1");
  const [servicePort, setServicePort] = useState(8080);
  const [sni, setSni] = useState("");
  const [serverCertFile, setServerCertFile] = useState("");
  const [serverKeyFile, setServerKeyFile] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [generated, setGenerated] = useState<GeneratedConfigs | null>(null);
  const [report, setReport] = useState<PairReport | null>(null);

  function clearValidation() {
    setGenerated(null);
    setReport(null);
    setError("");
  }

  async function validateAndGenerate() {
    clearValidation();
    const whitelist = normalizePeerWhitelist(peerWhitelistInput);
    if (!validPeerAddress(peerAddress)) {
      setError("Enter the reachable Server address as an IPv4 address or a hostname with an IPv4 address record, without a scheme or port. This template uses an IPv4-only Server peer listener.");
      return;
    }
    if (!whitelist) {
      setError("Enter the Client host's public IPv4 address or CIDR (for example 198.51.100.20/32). IPv4 only; /0 is not accepted.");
      return;
    }
    if (!validPort(peerPort) || !validPort(clientPort) || !validPort(servicePort) || peerPort === servicePort) {
      setError("Use valid ports from 1–65535. The Server peer-listener port and local-service destination port must differ.");
      return;
    }
    if (!validHost(serviceAddress)) {
      setError("Enter the Server-side local service address as a hostname or IP address, without a scheme or port.");
      return;
    }
    if (!validTlsName(sni)) {
      setError("Enter a TLS DNS name (not an IP address) that is covered by the Server certificate.");
      return;
    }
    if (!serverCertFile.trim() || !serverKeyFile.trim()) {
      setError("Enter the Server-side PEM certificate-chain path and private-key path. The files remain on the Server host.");
      return;
    }

    const candidate = makeHalfDuplexConfigs(
      peerAddress,
      peerPort,
      whitelist,
      clientPort,
      serviceAddress,
      servicePort,
      sni.trim(),
      serverCertFile.trim(),
      serverKeyFile.trim(),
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
      if (!response.ok) throw new Error(payload.detail ?? "Half-Duplex endpoint validation is unavailable.");
      if (typeof payload.valid !== "boolean") throw new Error("The pair validator returned an unexpected response.");
      setGenerated(candidate);
      setReport(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The Half-Duplex endpoint graphs could not be validated.");
    } finally {
      setBusy(false);
    }
  }

  const pairChecks = report?.pair_checks?.flatMap((item) => item.checks ?? []) ?? [];

  return (
    <section className="rtmp-builder-panel multipath-builder-panel halfduplex-builder-panel" aria-label="Half-Duplex TCP tunnel template">
      <button
        type="button"
        className="rtmp-builder-toggle"
        aria-expanded={expanded}
        onClick={() => setExpanded((value) => !value)}
      >
        <span>
          <strong>{expanded ? "Hide Half-Duplex TCP setup" : "Show Half-Duplex TCP setup"}</strong>
          <small>Split one logical full-duplex stream across two separately protected TCP connections.</small>
        </span>
        <span aria-hidden="true">⌄</span>
      </button>
      {expanded && (
        <section className="datagram-builder rtmp-builder halfduplex-builder" aria-labelledby="halfduplex-builder-heading">
          <div className="datagram-builder-heading">
            <div>
              <span className="datagram-builder-eyebrow">PAIRED FULL-DUPLEX STREAM / TWO TCP HALVES</span>
              <h3 id="halfduplex-builder-heading">Half-Duplex TCP tunnel</h3>
              <p>The local TCP listener accepts one application stream. HalfDuplexClient creates separate upload and download transport lines; HalfDuplexServer matches them and reconstructs the original stream for the Server-side service.</p>
            </div>
            <span className="datagram-builder-badge">HALF-DUPLEX · TCP + TLS</span>
          </div>

          <div className="datagram-builder-note rtmp-tls-note" role="note">
            <ShieldAlert size={17} />
            <p>
              <strong>Two protected transport connections per application stream.</strong>{" "}
              Both halves use the same documented <code>next</code> path and each performs its own TLS handshake. The Client verifies the Server certificate for the configured SNI. TLS provides Server authentication here; this template does not configure mutual TLS/client certificates.
            </p>
          </div>
          <div className="datagram-builder-note" role="note">
            <ShieldCheck size={17} />
            <p>
              The Server peer listener is restricted to the Client host's public IPv4 allowlist. The Client application listener binds only to <code>127.0.0.1</code>. The Server certificate and private key stay on the Server host; only their file paths enter the Server config. The Manager does not open firewall ports.
            </p>
          </div>
          <div className="datagram-builder-note" role="note">
            <ShieldAlert size={17} />
            <p>
              The internal 17-byte Half-Duplex pairing intro and its random pair ID are routing metadata, not authentication or encryption. TLS protects both transport lines and authenticates the Server certificate; the Manager does not treat the intro as a security credential.
            </p>
          </div>

          <div className="datagram-builder-fields">
            <label className="datagram-builder-field">
              <span>Reachable Server address (peer)</span>
              <input
                value={peerAddress}
                onChange={(event) => { setPeerAddress(event.target.value); clearValidation(); }}
                placeholder="gateway.example.net"
                autoComplete="off"
              />
              <small>IPv4 address or hostname with an IPv4 address record; no scheme or port. The Server peer listener and allowlist are IPv4-only.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server peer TCP port</span>
              <input
                type="number" min={1} max={65535}
                value={peerPort}
                onChange={(event) => { setPeerPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }}
              />
              <small>Both Half-Duplex transport connections reach this same Server TCP listener.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Client public IPv4 / CIDR allowlist</span>
              <input
                value={peerWhitelistInput}
                onChange={(event) => { setPeerWhitelistInput(event.target.value); clearValidation(); }}
                placeholder="198.51.100.20/32"
                autoComplete="off"
              />
              <small>Public egress IP of the Client host, as seen by the Server. A bare IPv4 address is treated as /32.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Client local TCP port (loopback only)</span>
              <input
                type="number" min={1} max={65535}
                value={clientPort}
                onChange={(event) => { setClientPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }}
              />
              <small>Applications on the Client host connect to 127.0.0.1 at this port.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server-side local service address</span>
              <input
                value={serviceAddress}
                onChange={(event) => { setServiceAddress(event.target.value); clearValidation(); }}
                placeholder="127.0.0.1"
                autoComplete="off"
              />
              <small>Destination reached after the Server reconstructs the original full-duplex TCP stream.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server-side local service TCP port</span>
              <input
                type="number" min={1} max={65535}
                value={servicePort}
                onChange={(event) => { setServicePort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }}
              />
              <small>Must differ from the Server peer-listener port.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server TLS name (SNI)</span>
              <input
                value={sni}
                onChange={(event) => { setSni(event.target.value); clearValidation(); }}
                placeholder="tunnel.example.net"
                autoComplete="off"
              />
              <small>DNS name covered by the Server certificate SAN. Used for SNI and certificate verification.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server certificate-chain PEM path</span>
              <input
                value={serverCertFile}
                onChange={(event) => { setServerCertFile(event.target.value); clearValidation(); }}
                placeholder="/etc/waterwall/fullchain.pem"
                autoComplete="off"
              />
              <small>Path on the Server host. The certificate file itself is not uploaded or copied.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server private-key PEM path</span>
              <input
                value={serverKeyFile}
                onChange={(event) => { setServerKeyFile(event.target.value); clearValidation(); }}
                placeholder="/etc/waterwall/privkey.pem"
                autoComplete="off"
              />
              <small>Path on the Server host. Only this path enters the downloaded config; the private-key file stays there.</small>
            </label>
          </div>

          <div className="datagram-builder-checks">
            <strong>Generated topology</strong>
            <span>Client: TcpListener(127.0.0.1) → HalfDuplexClient → TlsClient(verify=true) → TcpConnector(peer)</span>
            <span>Server: TcpListener(IPv4 allowlist) → TlsServer → HalfDuplexServer(primary) → TcpConnector(local service)</span>
            <span>The HalfDuplex nodes use the documented shared <code>next</code> path; the two transport lines are paired by the internal intro.</span>
          </div>

          <div className="datagram-builder-actions">
            <button type="button" className="modular-primary" onClick={() => void validateAndGenerate()} disabled={busy}>
              <ShieldCheck size={15} /> {busy ? "Validating both Half-Duplex endpoints…" : "Validate and generate both configs"}
            </button>
          </div>
          {error && <div className="modular-error" role="alert"><XCircle size={16} />{error}</div>}

          {report && generated && (
            <div className="datagram-builder-result">
              <InstalledCoreCapabilityNotice validation={report} />
              <div className={report.valid ? "datagram-builder-result-state success" : "datagram-builder-result-state failed"}>
                {report.valid ? <CheckCircle2 size={17} /> : <XCircle size={17} />}
                <strong>{report.valid ? "Both Half-Duplex endpoint graphs are valid" : "Half-Duplex graph pair needs correction"}</strong>
              </div>
              <p>{report.message ?? "The Manager checked both endpoint graphs and the declared node pairs."} This is static schema, graph and pair validation—not an installed-Core test or end-to-end connectivity check.</p>
              {pairChecks.length > 0 && (
                <div className="datagram-builder-checks">
                  <strong>Half-Duplex compatibility checks</strong>
                  {pairChecks.map((check, index) => <span key={index}>{check}</span>)}
                </div>
              )}
              {report.errors?.length > 0 && (
                <div className="modular-issues">
                  <h4>Validation errors</h4>
                  {report.errors.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
                </div>
              )}
              {report.warnings?.length > 0 && (
                <div className="modular-issues warning">
                  <h4>Warnings</h4>
                  {report.warnings.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
                </div>
              )}
              <div className="datagram-builder-actions">
                <button
                  type="button" className="modular-secondary"
                  onClick={() => downloadConfig("waterwall-halfduplex-client.json", generated.client)}
                  disabled={!report.valid}
                >
                  <Download size={15} /> Download Client config
                </button>
                <button
                  type="button" className="modular-secondary"
                  onClick={() => downloadConfig("waterwall-halfduplex-server.json", generated.server)}
                  disabled={!report.valid}
                >
                  <Download size={15} /> Download Server config
                </button>
              </div>
              <p className="datagram-builder-security-footnote">
                These configurations contain host addresses and certificate/key file paths. Keep them private and install each file only on its corresponding host. TLS verifies the Server to the Client; it does not configure client-certificate authentication. Each logical application connection adds two TCP carrier connections. Exact installed-Core support, certificate-file validity and real end-to-end traffic remain separate acceptance checks.
              </p>
            </div>
          )}
          <TemplateEndpointTransferPanel
            apiFetch={apiFetch}
            templateName="Half-Duplex TCP"
            generated={generated}
            valid={report?.valid ?? false}
          />
        </section>
      )}
    </section>
  );
}
