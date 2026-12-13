import { useState } from "react";
import { CheckCircle2, Download, ShieldCheck, XCircle } from "lucide-react";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type ProxyKind = "socks5" | "http";
type ConfigNode = {
  name: string;
  type: string;
  settings: Record<string, unknown>;
  next?: string;
};
type ProxyConfig = {
  name: string;
  author: string;
  "config-version": number;
  "core-minimum-version": number;
  nodes: ConfigNode[];
};
type ValidationIssue = { path: string; message: string };
type ValidationReport = {
  valid: boolean;
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
  schema_nodes_checked: number;
  runtime_validation_required: boolean;
};

function makeLocalProxy(kind: ProxyKind, port: number): ProxyConfig {
  if (kind === "socks5") {
    return {
      name: "waterwall-local-socks5",
      author: "waterwall-manager",
      "config-version": 1,
      "core-minimum-version": 0,
      nodes: [
        {
          name: "local-listener",
          type: "TcpUdpListener",
          settings: { address: "127.0.0.1", port, nodelay: true },
          next: "socks5-server",
        },
        {
          name: "socks5-server",
          type: "Socks5Server",
          settings: {
            "no-auth": true,
            connect: true,
            udp: true,
            ipv4: "127.0.0.1",
          },
          next: "direct-out",
        },
        {
          name: "direct-out",
          type: "TcpUdpConnector",
          settings: {
            address: "dest_context->address",
            port: "dest_context->port",
            nodelay: true,
          },
        },
      ],
    };
  }
  return {
    name: "waterwall-local-http-proxy",
    author: "waterwall-manager",
    "config-version": 1,
    "core-minimum-version": 0,
    nodes: [
      {
        name: "local-listener",
        type: "TcpListener",
        settings: { address: "127.0.0.1", port, nodelay: true },
        next: "http-proxy-server",
      },
      {
        name: "http-proxy-server",
        type: "HttpProxyServer",
        settings: { "no-auth": true },
        next: "direct-out",
      },
      {
        name: "direct-out",
        type: "TcpConnector",
        settings: {
          address: "dest_context->address",
          port: "dest_context->port",
          nodelay: true,
        },
      },
    ],
  };
}

function downloadConfig(fileName: string, config: ProxyConfig): void {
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

export default function LocalProxyBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [kind, setKind] = useState<ProxyKind>("socks5");
  const [port, setPort] = useState(1080);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [config, setConfig] = useState<ProxyConfig | null>(null);
  const [report, setReport] = useState<ValidationReport | null>(null);

  function changeKind(next: ProxyKind) {
    setKind(next);
    setPort(next === "socks5" ? 1080 : 8080);
    setConfig(null);
    setReport(null);
    setError("");
  }

  async function validateAndBuild() {
    setError("");
    setConfig(null);
    setReport(null);
    if (!Number.isInteger(port) || port < 1024 || port > 65535) {
      setError("Choose a local port from 1024 to 65535.");
      return;
    }
    const candidate = makeLocalProxy(kind, port);
    setBusy(true);
    try {
      const response = await apiFetch("/api/validate/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(candidate),
      });
      const payload = await response.json() as ValidationReport & { detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "Config validation is unavailable.");
      setConfig(candidate);
      setReport(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The local proxy config could not be validated.");
    } finally {
      setBusy(false);
    }
  }

  const label = kind === "socks5" ? "SOCKS5" : "HTTP proxy";
  const configName = kind === "socks5" ? "waterwall-local-socks5.json" : "waterwall-local-http-proxy.json";

  return (
    <section className="local-proxy-builder" aria-labelledby="local-proxy-heading">
      <div className="local-proxy-heading">
        <div>
          <span className="local-proxy-eyebrow">GUIDED APPLICATION PROXY</span>
          <h3 id="local-proxy-heading">Create a local proxy</h3>
          <p>Applications on this same machine connect to 127.0.0.1. WaterWall opens each requested destination directly from this host.</p>
        </div>
        <span className="local-proxy-local-badge">LOCAL ONLY</span>
      </div>

      <div className="local-proxy-safety" role="note">
        <ShieldCheck size={17} />
        <p><strong>Private by default.</strong> The listener is fixed to 127.0.0.1 and uses no authentication, so it is not exposed to other machines. This is a local proxy, not a remote exit tunnel. Remote proxy templates are separate.</p>
      </div>

      <div className="local-proxy-fields">
        <label className="local-proxy-field">
          <span>Proxy type</span>
          <select value={kind} onChange={(event) => changeKind(event.target.value as ProxyKind)} aria-label="Local proxy type">
            <option value="socks5">SOCKS5 · TCP CONNECT + UDP ASSOCIATE</option>
            <option value="http">HTTP proxy · HTTP + CONNECT</option>
          </select>
          <small>{kind === "socks5"
            ? "Supports TCP destinations and UDP relay using the matching dual-protocol WaterWall nodes."
            : "Supports ordinary HTTP proxy requests and HTTPS through CONNECT. It does not provide UDP."}</small>
        </label>
        <label className="local-proxy-field">
          <span>Local proxy port</span>
          <input type="number" min={1024} max={65535} value={port}
            onChange={(event) => { setPort(event.target.value === "" ? 0 : Number(event.target.value)); setConfig(null); setReport(null); setError(""); }}
            aria-label="Local proxy port" />
          <small>Only this port is written into the generated config. The Manager does not open it or change firewall rules.</small>
        </label>
      </div>

      <div className="local-proxy-actions">
        <button type="button" className="modular-primary" onClick={() => void validateAndBuild()} disabled={busy}>
          <ShieldCheck size={15} /> {busy ? "Validating config…" : "Validate and generate config"}
        </button>
      </div>
      {error && <div className="modular-error" role="alert"><XCircle size={16} />{error}</div>}

      {report && config && (
        <div className="local-proxy-result">
          <InstalledCoreCapabilityNotice validation={report} />
          <div className={report.valid ? "local-proxy-result-state success" : "local-proxy-result-state failed"}>
            {report.valid ? <CheckCircle2 size={17} /> : <XCircle size={17} />}
            <strong>{report.valid ? "Config graph is valid" : "Config needs correction"}</strong>
          </div>
          <p>{report.valid
            ? "The Manager checked the node schemas and graph connections. This does not test the installed Core binary, check live port availability or start a service."
            : "The generated graph did not pass the Manager's static validation."}</p>
          {report.errors?.length > 0 && <div className="modular-issues">
            <h4>Validation errors</h4>
            {report.errors.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
          </div>}
          {report.warnings?.length > 0 && <div className="modular-issues warning">
            <h4>Warnings</h4>
            {report.warnings.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
          </div>}
          <label className="local-proxy-preview">
            <span>Generated WaterWall config</span>
            <textarea readOnly rows={14} value={JSON.stringify(config, null, 2)} />
          </label>
          <div className="local-proxy-actions">
            <button type="button" className="modular-secondary" onClick={() => downloadConfig(configName, config)} disabled={!report.valid}>
              <Download size={15} /> Download {label} config
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
