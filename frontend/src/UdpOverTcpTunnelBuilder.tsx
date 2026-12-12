import { useState } from "react";
import { saveRemoteExitDraft } from "./remoteExitDraft";
import TemplateEndpointTransferPanel from "./TemplateEndpointTransferPanel";
import { CheckCircle2, Download, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type ConfigNode = {
  name: string;
  type: string;
  settings?: Record<string, string | number | boolean>;
  next?: string;
};
type EndpointConfig = { name: string; "config-version": number; nodes: ConfigNode[] };
type GeneratedConfigs = { client: EndpointConfig; server: EndpointConfig; pairs: Array<{ client_node: string; server_node: string }> };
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

function makeUdpOverTcpConfigs(
  serverAddress: string,
  serverTcpPort: number,
  clientUdpPort: number,
  destinationAddress: string,
  destinationUdpPort: number,
): GeneratedConfigs {
  return {
    client: {
      name: "udp-over-tcp-client",
      "config-version": 1,
      nodes: [
        {
          name: "udp-application",
          type: "UdpListener",
          settings: { address: "127.0.0.1", port: clientUdpPort },
          next: "udp-over-tcp",
        },
        {
          name: "udp-over-tcp",
          type: "UdpOverTcpClient",
          next: "tcp-carrier",
        },
        {
          name: "tcp-carrier",
          type: "TcpConnector",
          settings: { address: serverAddress.trim(), port: serverTcpPort },
        },
      ],
    },
    server: {
      name: "udp-over-tcp-server",
      "config-version": 1,
      nodes: [
        {
          name: "tcp-carrier",
          type: "TcpListener",
          settings: { address: "0.0.0.0", port: serverTcpPort },
          next: "udp-over-tcp",
        },
        {
          name: "udp-over-tcp",
          type: "UdpOverTcpServer",
          next: "udp-destination",
        },
        {
          name: "udp-destination",
          type: "UdpConnector",
          settings: { address: destinationAddress.trim(), port: destinationUdpPort },
        },
      ],
    },
    pairs: [{ client_node: "udp-over-tcp", server_node: "udp-over-tcp" }],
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

function validHost(value: string): boolean {
  const trimmed = value.trim();
  return Boolean(trimmed) && !trimmed.includes("://") && !/\s/.test(trimmed);
}

function validPort(value: number, allowPrivileged = false): boolean {
  return Number.isInteger(value)
    && value >= (allowPrivileged ? 1 : 1024)
    && value <= 65535;
}

export default function UdpOverTcpTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [serverAddress, setServerAddress] = useState("");
  const [serverTcpPort, setServerTcpPort] = useState(4433);
  const [clientUdpPort, setClientUdpPort] = useState(5353);
  const [destinationAddress, setDestinationAddress] = useState("127.0.0.1");
  const [destinationUdpPort, setDestinationUdpPort] = useState(5353);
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

  async function validateAndGenerate() {
    clearValidation();
    if (!validHost(serverAddress)) {
      setError("Enter the Server hostname or IP address without a URL scheme or spaces.");
      return;
    }
    if (!validHost(destinationAddress)) {
      setError("Enter the Server-side UDP destination hostname or IP address.");
      return;
    }
    if (!validPort(serverTcpPort) || !validPort(clientUdpPort) || !validPort(destinationUdpPort, true)) {
      setError("Use ports 1024–65535 for the Client UDP bind and Server TCP listener, and 1–65535 for the Server-side UDP destination.");
      return;
    }

    const candidate = makeUdpOverTcpConfigs(
      serverAddress,
      serverTcpPort,
      clientUdpPort,
      destinationAddress,
      destinationUdpPort,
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
      if (!response.ok) throw new Error(payload.detail ?? "UDP-over-TCP endpoint validation is unavailable.");
      if (typeof payload.valid !== "boolean") throw new Error("The pair validator returned an unexpected response.");
      setGenerated(candidate);
      setReport(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The UDP-over-TCP endpoint graphs could not be validated.");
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
      const saved = await saveRemoteExitDraft(apiFetch, "UDP-over-TCP", generated);
      setDraftMessage(
        "Saved in this Manager's private tunnel library (ID " + saved.tunnel_id + "). Open Advanced Graph Editor, refresh Saved tunnel library, select this Server draft, then use Transfer Client endpoint."
      );
    } catch (reason) {
      setDraftError(reason instanceof Error ? reason.message : "The paired tunnel design could not be saved.");
    } finally {
      setSavingDraft(false);
    }
  }

  const pairChecks = report?.pair_checks?.flatMap((item) => item.checks ?? []) ?? [];

  return (
    <section className="datagram-builder udp-over-tcp-builder" aria-labelledby="udp-over-tcp-heading">
      <div className="datagram-builder-heading">
        <div>
          <span className="datagram-builder-eyebrow">UDP DATAGRAMS THROUGH A TCP STREAM</span>
          <h3 id="udp-over-tcp-heading">UDP-over-TCP</h3>
          <p>Carry locally received UDP datagrams over one TCP stream and restore them as UDP datagrams at the Server-side destination.</p>
        </div>
        <span className="datagram-builder-badge">2-BYTE FRAMING</span>
      </div>

      <div className="datagram-builder-note udp-over-tcp-security-note" role="note">
        <ShieldAlert size={17} />
        <p><strong>This node pair does not encrypt or authenticate the connection.</strong> It adds only a fixed 2-byte big-endian datagram-length prefix. Use a separately protected stream path before sending sensitive traffic over an untrusted network. The Server listens on <code>0.0.0.0</code> TCP; the Manager does not open firewall rules, write Core configuration, check live ports or start services.</p>
      </div>
      <div className="datagram-builder-note udp-over-tcp-framing-note" role="note">
        <ShieldCheck size={17} />
        <p>Each datagram is limited to 65,505 bytes. Empty datagrams have a zero-length frame, but correct handling depends on the exact installed Core build and cannot be proven by static validation. The Manager does not probe runtime behavior.</p>
      </div>

      <div className="datagram-builder-fields">
        <label className="datagram-builder-field">
          <span>Server hostname or IP</span>
          <input value={serverAddress} onChange={(event) => { setServerAddress(event.target.value); clearValidation(); }}
            placeholder="server.example.com" autoComplete="off" />
          <small>Address the Client uses for the remote TCP connection.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server TCP listener port</span>
          <input type="number" min={1024} max={65535} value={serverTcpPort}
            onChange={(event) => { setServerTcpPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          <small>Used by the Server TcpListener and Client TcpConnector.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Client local UDP port</span>
          <input type="number" min={1024} max={65535} value={clientUdpPort}
            onChange={(event) => { setClientUdpPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          <small>Applications on the Client host send UDP to 127.0.0.1 at this port.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server-side UDP destination address</span>
          <input value={destinationAddress} onChange={(event) => { setDestinationAddress(event.target.value); clearValidation(); }}
            placeholder="127.0.0.1" autoComplete="off" />
          <small>Destination reached from the Server host; default is loopback.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server-side UDP destination port</span>
          <input type="number" min={1} max={65535} value={destinationUdpPort}
            onChange={(event) => { setDestinationUdpPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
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
            <strong>{report.valid ? "Both UDP-over-TCP endpoint graphs are valid" : "UDP-over-TCP pair needs correction"}</strong>
          </div>
          <p>{report.message ?? "The Manager checked both graphs and the UDP-over-TCP peer relationship."} This is static schema and pair validation, not an installed-Core test.</p>
          {pairChecks.length > 0 && <div className="datagram-builder-checks">
            <strong>Datagram framing compatibility</strong>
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
            <button type="button" className="modular-secondary" onClick={() => downloadConfig("waterwall-udp-over-tcp-client.json", generated.client)} disabled={!report.valid}>
              <Download size={15} /> Download Client config
            </button>
            <button type="button" className="modular-secondary" onClick={() => downloadConfig("waterwall-udp-over-tcp-server.json", generated.server)} disabled={!report.valid}>
              <Download size={15} /> Download Server config
            </button>
          </div>
          <div className="datagram-builder-actions">
            <button type="button" className="modular-primary" onClick={() => void saveForPairedTransfer()} disabled={!report.valid || savingDraft}>
              {savingDraft ? "Saving paired design…" : "Save for secure paired transfer"}
            </button>
          </div>
          {draftError && <p className="datagram-builder-result-state failed" role="alert">{draftError}</p>}
          {draftMessage && <p className="datagram-builder-result-state success" role="status">{draftMessage}</p>}
        </div>
      )}
      <TemplateEndpointTransferPanel apiFetch={apiFetch} templateName={"UDP-over-TCP"} generated={generated} valid={report?.valid ?? false} />
    </section>
  );
}
