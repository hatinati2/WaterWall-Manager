import { useState } from "react";
import { saveRemoteExitDraft } from "./remoteExitDraft";
import TemplateEndpointTransferPanel from "./TemplateEndpointTransferPanel";
import { CheckCircle2, Download, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type ConfigNode = {
  name: string;
  type: string;
  settings: Record<string, string | number | boolean>;
  next?: string;
};
type KcpConfig = { name: string; "config-version": number; nodes: ConfigNode[] };
type GeneratedConfigs = { client: KcpConfig; server: KcpConfig; pairs: Array<{ client_node: string; server_node: string }> };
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

function makeKcpConfigs(
  serverAddress: string,
  serverPort: number,
  clientLocalPort: number,
  destinationAddress: string,
  destinationPort: number,
  fec: boolean,
  fecDataShards: number,
  fecParityShards: number,
): GeneratedConfigs {
  const kcpSettings: Record<string, string | number | boolean> = fec
    ? { fec: true, "fec-data-shards": fecDataShards, "fec-parity-shards": fecParityShards }
    : { fec: false };

  return {
    client: {
      name: "kcp-udp-client",
      "config-version": 1,
      nodes: [
        {
          name: "application",
          type: "TcpListener",
          settings: { address: "127.0.0.1", port: clientLocalPort },
          next: "kcp",
        },
        {
          name: "kcp",
          type: "KcpClient",
          settings: { ...kcpSettings },
          next: "carrier",
        },
        {
          name: "carrier",
          type: "UdpConnector",
          settings: { address: serverAddress.trim(), port: serverPort },
        },
      ],
    },
    server: {
      name: "kcp-udp-server",
      "config-version": 1,
      nodes: [
        {
          name: "carrier",
          type: "UdpListener",
          settings: { address: "0.0.0.0", port: serverPort },
          next: "kcp",
        },
        {
          name: "kcp",
          type: "KcpServer",
          settings: { ...kcpSettings },
          next: "application",
        },
        {
          name: "application",
          type: "TcpConnector",
          settings: { address: destinationAddress.trim(), port: destinationPort },
        },
      ],
    },
    pairs: [{ client_node: "kcp", server_node: "kcp" }],
  };
}

function downloadConfig(fileName: string, config: KcpConfig): void {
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

function validPort(value: number, allowPrivileged = false): boolean {
  return Number.isInteger(value)
    && value >= (allowPrivileged ? 1 : 1024)
    && value <= 65535;
}

function validHost(value: string): boolean {
  const trimmed = value.trim();
  return Boolean(trimmed) && !trimmed.includes("://") && !/\s/.test(trimmed);
}

export default function KcpTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [serverAddress, setServerAddress] = useState("");
  const [serverPort, setServerPort] = useState(4433);
  const [clientLocalPort, setClientLocalPort] = useState(1080);
  const [destinationAddress, setDestinationAddress] = useState("127.0.0.1");
  const [destinationPort, setDestinationPort] = useState(9000);
  const [fec, setFec] = useState(false);
  const [fecDataShards, setFecDataShards] = useState(10);
  const [fecParityShards, setFecParityShards] = useState(3);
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
      setError("Enter a valid Server-side destination hostname or IP address.");
      return;
    }
    if (!validPort(serverPort) || !validPort(clientLocalPort) || !validPort(destinationPort, true)) {
      setError("Use ports 1024–65535 for the UDP listener and local bind, and 1–65535 for the destination service.");
      return;
    }
    if (fec && (
      !Number.isInteger(fecDataShards)
      || !Number.isInteger(fecParityShards)
      || fecDataShards < 1
      || fecParityShards < 1
      || fecDataShards + fecParityShards > 255
    )) {
      setError("FEC requires positive data/parity shard counts whose sum does not exceed 255.");
      return;
    }

    const candidate = makeKcpConfigs(
      serverAddress,
      serverPort,
      clientLocalPort,
      destinationAddress,
      destinationPort,
      fec,
      fecDataShards,
      fecParityShards,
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
      if (!response.ok) throw new Error(payload.detail ?? "KCP endpoint validation is unavailable.");
      if (typeof payload.valid !== "boolean") throw new Error("The pair validator returned an unexpected response.");
      setGenerated(candidate);
      setReport(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The KCP endpoint graphs could not be validated.");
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
      const saved = await saveRemoteExitDraft(apiFetch, "KCP over UDP", generated);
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
    <section className="datagram-builder kcp-builder" aria-labelledby="kcp-builder-heading">
      <div className="datagram-builder-heading">
        <div>
          <span className="datagram-builder-eyebrow">GUIDED STREAM OVER UDP</span>
          <h3 id="kcp-builder-heading">KCP over UDP</h3>
          <p>Carry a local TCP service as a reliable stream across a UDP path using matching KcpClient and KcpServer nodes.</p>
        </div>
        <span className="datagram-builder-badge">KCP · UDP</span>
      </div>

      <div className="datagram-builder-note kcp-security-note" role="note">
        <ShieldAlert size={17} />
        <p><strong>KCP is not encryption or authentication.</strong> Session identifiers do not authenticate the peer, and FEC only helps recover lost datagrams. Do not use this template by itself for sensitive traffic across an untrusted network. The Server listens on <code>0.0.0.0</code> UDP; the Manager does not open firewall rules, write Core configuration, check live ports or start services.</p>
      </div>

      <div className="datagram-builder-fields">
        <label className="datagram-builder-field">
          <span>Server hostname or IP</span>
          <input value={serverAddress} onChange={(event) => { setServerAddress(event.target.value); clearValidation(); }}
            placeholder="server.example.com" autoComplete="off" />
          <small>Address the Client uses to reach the remote Server.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server UDP port</span>
          <input type="number" min={1024} max={65535} value={serverPort}
            onChange={(event) => { setServerPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          <small>Used by the Server UdpListener and Client UdpConnector.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Client local TCP port</span>
          <input type="number" min={1024} max={65535} value={clientLocalPort}
            onChange={(event) => { setClientLocalPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          <small>Applications on the Client host connect to 127.0.0.1 at this port.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server-side destination address</span>
          <input value={destinationAddress} onChange={(event) => { setDestinationAddress(event.target.value); clearValidation(); }}
            placeholder="127.0.0.1" autoComplete="off" />
          <small>Service reached locally from the Server host.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server-side destination port</span>
          <input type="number" min={1} max={65535} value={destinationPort}
            onChange={(event) => { setDestinationPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
        </label>
        <label className="datagram-builder-field kcp-fec-toggle">
          <span>Forward error correction (FEC)</span>
          <span className="kcp-checkbox-row">
            <input type="checkbox" aria-label="Enable KCP FEC" checked={fec}
              onChange={(event) => { setFec(event.target.checked); clearValidation(); }} />
            Enable matching FEC on both endpoints
          </span>
          <small>Optional loss recovery. FEC is not encryption and does not authenticate peers.</small>
        </label>
        {fec && (
          <>
            <label className="datagram-builder-field">
              <span>FEC data shards</span>
              <input type="number" min={1} max={254} value={fecDataShards}
                onChange={(event) => { setFecDataShards(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Default: 10. Must match on Client and Server.</small>
            </label>
            <label className="datagram-builder-field">
              <span>FEC parity shards</span>
              <input type="number" min={1} max={254} value={fecParityShards}
                onChange={(event) => { setFecParityShards(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Default: 3. Data + parity shards must not exceed 255.</small>
            </label>
          </>
        )}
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
            <strong>{report.valid ? "Both KCP endpoint graphs are valid" : "KCP pair needs correction"}</strong>
          </div>
          <p>{report.message ?? "The Manager checked both graphs and the KCP peer relationship."} This is static schema and pair validation, not an installed-Core test.</p>
          {pairChecks.length > 0 && <div className="datagram-builder-checks">
            <strong>KCP compatibility</strong>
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
            <button type="button" className="modular-secondary" onClick={() => downloadConfig("waterwall-kcp-client.json", generated.client)} disabled={!report.valid}>
              <Download size={15} /> Download Client config
            </button>
            <button type="button" className="modular-secondary" onClick={() => downloadConfig("waterwall-kcp-server.json", generated.server)} disabled={!report.valid}>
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
      <TemplateEndpointTransferPanel apiFetch={apiFetch} templateName={"KCP over UDP"} generated={generated} valid={report?.valid ?? false} />
    </section>
  );
}
