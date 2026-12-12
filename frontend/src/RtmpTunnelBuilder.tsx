import { useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  Download,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import TemplateEndpointTransferPanel from "./TemplateEndpointTransferPanel";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type RtmpMode = "rtmp" | "rtmps";
type ConfigNode = {
  name: string;
  type: string;
  settings?: Record<string, unknown>;
  next?: string;
};
type EndpointConfig = { name: string; "config-version": number; nodes: ConfigNode[] };
type PairInput = { client_node: string; server_node: string };
type GeneratedConfigs = { client: EndpointConfig; server: EndpointConfig; pairs: PairInput[] };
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

function utf8Bytes(value: string): number {
  return new TextEncoder().encode(value).length;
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

function makeRtmpConfigs(
  mode: RtmpMode,
  serverAddress: string,
  serverTcpPort: number,
  clientLocalTcpPort: number,
  destinationAddress: string,
  destinationTcpPort: number,
  rtmpUrlHost: string,
  rtmpUrlPort: number,
  tlsSni: string,
  app: string,
  stream: string,
  certificatePath: string,
  privateKeyPath: string,
): GeneratedConfigs {
  const secure = mode === "rtmps";
  const scheme = secure ? "rtmps://" : "rtmp://";
  const urlHost = rtmpUrlHost.trim();
  const urlAuthorityHost = urlHost.includes(":") && !urlHost.startsWith("[")
    ? "[" + urlHost + "]"
    : urlHost;
  const tcUrl = scheme + urlAuthorityHost + ":" + rtmpUrlPort + "/" + encodeURIComponent(app.trim());
  const clientNodes: ConfigNode[] = [
    {
      name: "application",
      type: "TcpListener",
      settings: { address: "127.0.0.1", port: clientLocalTcpPort },
      next: "rtmp",
    },
    {
      name: "rtmp",
      type: "RtmpClient",
      settings: { "tc-url": tcUrl, app: app.trim(), stream: stream.trim() },
      next: secure ? "tls" : "carrier",
    },
  ];
  if (secure) {
    clientNodes.push({
      name: "tls",
      type: "TlsClient",
      settings: { sni: tlsSni.trim(), verify: true, alpns: [] },
      next: "carrier",
    });
  }
  clientNodes.push({
    name: "carrier",
    type: "TcpConnector",
    settings: { address: socketAddress(serverAddress), port: serverTcpPort },
  });

  const serverNodes: ConfigNode[] = [
    {
      name: "carrier",
      type: "TcpListener",
      settings: { address: "0.0.0.0", port: serverTcpPort },
      next: secure ? "tls" : "rtmp",
    },
  ];
  if (secure) {
    serverNodes.push({
      name: "tls",
      type: "TlsServer",
      settings: {
        "cert-file": certificatePath.trim(),
        "key-file": privateKeyPath.trim(),
        "select-alpns": [],
      },
      next: "rtmp",
    });
  }
  serverNodes.push(
    {
      name: "rtmp",
      type: "RtmpServer",
      settings: { app: app.trim(), stream: stream.trim() },
      next: "application",
    },
    {
      name: "application",
      type: "TcpConnector",
      settings: { address: socketAddress(destinationAddress), port: destinationTcpPort },
    },
  );

  const pairs: PairInput[] = [{ client_node: "rtmp", server_node: "rtmp" }];
  if (secure) pairs.push({ client_node: "tls", server_node: "tls" });

  return {
    client: { name: secure ? "rtmps-client" : "rtmp-client", "config-version": 1, nodes: clientNodes },
    server: { name: secure ? "rtmps-server" : "rtmp-server", "config-version": 1, nodes: serverNodes },
    pairs,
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

export default function RtmpTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [expanded, setExpanded] = useState(false);
  const [mode, setMode] = useState<RtmpMode>("rtmps");
  const [serverAddress, setServerAddress] = useState("");
  const [serverTcpPort, setServerTcpPort] = useState(443);
  const [clientLocalTcpPort, setClientLocalTcpPort] = useState(8080);
  const [destinationAddress, setDestinationAddress] = useState("127.0.0.1");
  const [destinationTcpPort, setDestinationTcpPort] = useState(8080);
  const [rtmpUrlHost, setRtmpUrlHost] = useState("");
  const [rtmpUrlPort, setRtmpUrlPort] = useState(443);
  const [tlsSni, setTlsSni] = useState("");
  const [app, setApp] = useState("waterwall");
  const [stream, setStream] = useState("tunnel");
  const [certificatePath, setCertificatePath] = useState("");
  const [privateKeyPath, setPrivateKeyPath] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [generated, setGenerated] = useState<GeneratedConfigs | null>(null);
  const [report, setReport] = useState<PairReport | null>(null);

  function clearValidation() {
    setGenerated(null);
    setReport(null);
    setError("");
  }

  function selectMode(nextMode: RtmpMode) {
    setMode(nextMode);
    const standardPort = nextMode === "rtmps" ? 443 : 1935;
    setServerTcpPort(standardPort);
    setRtmpUrlPort(standardPort);
    clearValidation();
  }

  async function validateAndGenerate() {
    clearValidation();
    if (!validHost(serverAddress)) {
      setError("Enter the Server TCP carrier address as a hostname, IPv4 address or bracketed IPv6 address, without a scheme or port.");
      return;
    }
    if (!validHost(rtmpUrlHost)) {
      setError("Enter the hostname or IP announced in the RTMP application URL.");
      return;
    }
    if (!validPort(serverTcpPort, true) || !validPort(clientLocalTcpPort) ||
        !validPort(destinationTcpPort, true) || !validPort(rtmpUrlPort, true)) {
      setError("Use ports 1–65535 for the TCP carrier, RTMP URL and destination service, and 1024–65535 for the Client local listener.");
      return;
    }
    if (!app.trim() || utf8Bytes(app.trim()) > 127) {
      setError("The RTMP application name must contain 1–127 UTF-8 bytes.");
      return;
    }
    if (!stream.trim() || utf8Bytes(stream.trim()) > 255) {
      setError("The RTMP stream name must contain 1–255 UTF-8 bytes.");
      return;
    }
    if (mode === "rtmps") {
      if (!validHost(tlsSni) || utf8Bytes(tlsSni.trim()) > 255) {
        setError("Enter the TLS certificate hostname (SNI), up to 255 UTF-8 bytes.");
        return;
      }
      if (!certificatePath.trim() || !privateKeyPath.trim()) {
        setError("Enter the Server certificate-chain path and private-key path for RTMPS.");
        return;
      }
    }

    const scheme = mode === "rtmps" ? "rtmps://" : "rtmp://";
    const host = rtmpUrlHost.trim().includes(":") && !rtmpUrlHost.trim().startsWith("[")
      ? "[" + rtmpUrlHost.trim() + "]"
      : rtmpUrlHost.trim();
    const tcUrl = scheme + host + ":" + rtmpUrlPort + "/" + encodeURIComponent(app.trim());
    if (utf8Bytes(tcUrl) > 255) {
      setError("The generated RTMP tc-url exceeds WaterWall's 255-byte limit; shorten its hostname or application name.");
      return;
    }

    const candidate = makeRtmpConfigs(
      mode,
      serverAddress,
      serverTcpPort,
      clientLocalTcpPort,
      destinationAddress,
      destinationTcpPort,
      rtmpUrlHost,
      rtmpUrlPort,
      tlsSni,
      app,
      stream,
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
      if (!response.ok) throw new Error(payload.detail ?? "RTMP endpoint validation is unavailable.");
      if (typeof payload.valid !== "boolean") throw new Error("The pair validator returned an unexpected response.");
      setGenerated(candidate);
      setReport(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The RTMP endpoint graphs could not be validated.");
    } finally {
      setBusy(false);
    }
  }

  const pairChecks = report?.pair_checks?.flatMap((item) => item.checks ?? []) ?? [];
  const scheme = mode === "rtmps" ? "rtmps://" : "rtmp://";
  const previewHost = rtmpUrlHost.trim().includes(":") && !rtmpUrlHost.trim().startsWith("[")
    ? "[" + rtmpUrlHost.trim() + "]"
    : rtmpUrlHost.trim();
  const tcUrlPreview = previewHost
    ? scheme + previewHost + ":" + rtmpUrlPort + "/" + encodeURIComponent(app.trim())
    : "Enter an RTMP URL hostname to preview tc-url.";

  return (
    <section className="rtmp-builder-panel" aria-label="RTMP transport template">
      <button
        type="button"
        className="rtmp-builder-toggle"
        aria-expanded={expanded}
        onClick={() => setExpanded((value) => !value)}
      >
        <span>
          <strong>{expanded ? "Hide RTMP / RTMPS setup" : "Show RTMP / RTMPS setup"}</strong>
          <small>Dedicated TCP transport using WaterWall's ww.data profile; not a video-ingest preset.</small>
        </span>
        <ChevronDown size={17} />
      </button>

      {expanded && (
        <section className="datagram-builder rtmp-builder" aria-labelledby="rtmp-builder-heading">
          <div className="datagram-builder-heading">
            <div>
              <span className="datagram-builder-eyebrow">ORDERED FULL-DUPLEX TCP STREAM</span>
              <h3 id="rtmp-builder-heading">RTMP / RTMPS transport</h3>
              <p>Each incoming local TCP connection opens one WaterWall RTMP session. Both peers must support the WaterWall ww.data profile; ordinary video publishing and playback endpoints are not compatible.</p>
            </div>
            <span className="datagram-builder-badge">RTMP · TCP</span>
          </div>

          {mode === "rtmps" ? (
            <div className="datagram-builder-note rtmp-tls-note" role="note">
              <ShieldCheck size={17} />
              <p><strong>RTMPS is selected by default.</strong> TlsClient certificate verification stays enabled, using the CA roots bundled in WaterWall. TLS authenticates the Server to the Client, but does not authenticate the Client to the Server; the RTMP app and stream names are selectors, not passwords. The Server certificate and private-key paths must already exist on the Server host.</p>
            </div>
          ) : (
            <div className="datagram-builder-note rtmp-plain-warning" role="note">
              <ShieldAlert size={17} />
              <p><strong>Plain RTMP is not encrypted.</strong> Application data and RTMP app/stream names travel in cleartext. Use it only on a trusted network; choose RTMPS for a TLS-protected carrier.</p>
            </div>
          )}
          <div className="datagram-builder-note" role="note">
            <ShieldCheck size={17} />
            <p>The RTMP URL in tc-url, the actual TCP carrier address, and TLS SNI are independent values. The RTMP URL path is generated from the app name; both peers must use the same app and stream. WaterWall carries one ordered byte stream per RTMP session, not video frames.</p>
          </div>

          <div className="datagram-protocol-switch" role="group" aria-label="Choose RTMP transport">
            <button type="button" className={mode === "rtmps" ? "selected" : ""}
              aria-pressed={mode === "rtmps"} onClick={() => selectMode("rtmps")}>
              RTMPS · verified TLS
            </button>
            <button type="button" className={mode === "rtmp" ? "selected" : ""}
              aria-pressed={mode === "rtmp"} onClick={() => selectMode("rtmp")}>
              RTMP · plain TCP
            </button>
          </div>

          <div className="datagram-builder-fields">
            <label className="datagram-builder-field">
              <span>Server TCP carrier address</span>
              <input value={serverAddress} onChange={(event) => { setServerAddress(event.target.value); clearValidation(); }}
                placeholder="203.0.113.20" autoComplete="off" />
              <small>Actual address used by the Client TcpConnector. Enter a host/IP only; port is separate.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server TCP carrier port</span>
              <input type="number" min={1} max={65535} value={serverTcpPort}
                onChange={(event) => { setServerTcpPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Also used by the Server TcpListener. Standard examples: 443 for RTMPS, 1935 for RTMP.</small>
            </label>
            <label className="datagram-builder-field">
              <span>RTMP URL hostname</span>
              <input value={rtmpUrlHost} onChange={(event) => { setRtmpUrlHost(event.target.value); clearValidation(); }}
                placeholder="tunnel.example.com" autoComplete="off" />
              <small>Host announced inside the RTMP handshake; independent from the carrier IP/address.</small>
            </label>
            <label className="datagram-builder-field">
              <span>RTMP URL port</span>
              <input type="number" min={1} max={65535} value={rtmpUrlPort}
                onChange={(event) => { setRtmpUrlPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Port written into tc-url; it can differ from the actual TcpConnector port.</small>
            </label>
            {mode === "rtmps" && (
              <>
                <label className="datagram-builder-field">
                  <span>TLS SNI / certificate hostname</span>
                  <input value={tlsSni} onChange={(event) => { setTlsSni(event.target.value); clearValidation(); }}
                    placeholder="tunnel.example.com" autoComplete="off" />
                  <small>TlsClient verifies the certificate against this hostname when verify=true.</small>
                </label>
                <label className="datagram-builder-field">
                  <span>Server certificate-chain path</span>
                  <input value={certificatePath} onChange={(event) => { setCertificatePath(event.target.value); clearValidation(); }}
                    placeholder="/etc/waterwall/fullchain.pem" autoComplete="off" />
                  <small>Local file path on the Server host. The Manager does not copy or inspect the file.</small>
                </label>
                <label className="datagram-builder-field">
                  <span>Server private-key path</span>
                  <input value={privateKeyPath} onChange={(event) => { setPrivateKeyPath(event.target.value); clearValidation(); }}
                    placeholder="/etc/waterwall/privkey.pem" autoComplete="off" />
                  <small>Local file path on the Server host. Keep private-key contents on that host.</small>
                </label>
              </>
            )}
            <label className="datagram-builder-field">
              <span>Client local TCP port</span>
              <input type="number" min={1024} max={65535} value={clientLocalTcpPort}
                onChange={(event) => { setClientLocalTcpPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Applications on the Client host connect to 127.0.0.1 at this port.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server-side destination address</span>
              <input value={destinationAddress} onChange={(event) => { setDestinationAddress(event.target.value); clearValidation(); }}
                placeholder="127.0.0.1" autoComplete="off" />
              <small>Service reached from the Server host; default is loopback.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server-side destination port</span>
              <input type="number" min={1} max={65535} value={destinationTcpPort}
                onChange={(event) => { setDestinationTcpPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>RTMP application name</span>
              <input value={app} onChange={(event) => { setApp(event.target.value); clearValidation(); }}
                maxLength={127} autoComplete="off" />
              <small>Default: waterwall. The URL application path is generated from this value.</small>
            </label>
            <label className="datagram-builder-field">
              <span>RTMP stream name</span>
              <input value={stream} onChange={(event) => { setStream(event.target.value); clearValidation(); }}
                maxLength={255} autoComplete="off" />
              <small>Default: tunnel. Must match on the Server.</small>
            </label>
          </div>

          <div className="datagram-builder-checks">
            <strong>Generated RTMP tc-url</strong>
            <code>{tcUrlPreview}</code>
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
                <strong>{report.valid
                  ? (mode === "rtmps" ? "Both RTMPS endpoint graphs are valid" : "Both RTMP endpoint graphs are valid")
                  : "RTMP/RTMPS pair needs correction"}</strong>
              </div>
              <p>{report.message ?? "The Manager checked both graphs and the selected peer pairs."} This is static schema and pair validation, not an installed-Core test.</p>
              {pairChecks.length > 0 && <div className="datagram-builder-checks">
                <strong>RTMP / TLS compatibility</strong>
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
                  <textarea readOnly rows={12} value={JSON.stringify(generated.client, null, 2)} />
                </label>
                <label className="datagram-builder-preview">
                  <span>Server config</span>
                  <textarea readOnly rows={12} value={JSON.stringify(generated.server, null, 2)} />
                </label>
              </div>
              <div className="datagram-builder-actions">
                <button type="button" className="modular-secondary" onClick={() => downloadConfig(mode === "rtmps" ? "waterwall-rtmps-client.json" : "waterwall-rtmp-client.json", generated.client)} disabled={!report.valid}>
                  <Download size={15} /> Download Client config
                </button>
                <button type="button" className="modular-secondary" onClick={() => downloadConfig(mode === "rtmps" ? "waterwall-rtmps-server.json" : "waterwall-rtmp-server.json", generated.server)} disabled={!report.valid}>
                  <Download size={15} /> Download Server config
                </button>
              </div>
            </div>
          )}
          <TemplateEndpointTransferPanel apiFetch={apiFetch} templateName={(mode === "rtmps" ? "RTMPS over TLS" : "RTMP over TCP")} generated={generated} valid={report?.valid ?? false} />
        </section>
      )}
    </section>
  );
}
