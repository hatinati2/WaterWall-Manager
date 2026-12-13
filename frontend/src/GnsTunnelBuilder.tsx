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

function makeGnsConfigs(
  serverAddress: string,
  serverUdpPort: number,
  clientLocalTcpPort: number,
  destinationAddress: string,
  destinationTcpPort: number,
  clientSendMtu: number,
  serverSendMtu: number,
  clientSendRate: number,
  serverSendRate: number,
): GeneratedConfigs {
  return {
    client: {
      name: "gns-reliable-client",
      "config-version": 1,
      nodes: [
        {
          name: "application",
          type: "TcpListener",
          settings: { address: "127.0.0.1", port: clientLocalTcpPort },
          next: "gns",
        },
        {
          name: "gns",
          type: "GnsClient",
          settings: { "send-mtu": clientSendMtu, "send-rate": clientSendRate },
          next: "carrier",
        },
        {
          name: "carrier",
          type: "UdpConnector",
          settings: { address: serverAddress.trim(), port: serverUdpPort },
        },
      ],
    },
    server: {
      name: "gns-reliable-server",
      "config-version": 1,
      nodes: [
        {
          name: "carrier",
          type: "UdpListener",
          settings: { address: "0.0.0.0", port: serverUdpPort },
          next: "gns",
        },
        {
          name: "gns",
          type: "GnsServer",
          settings: { "send-mtu": serverSendMtu, "send-rate": serverSendRate },
          next: "application",
        },
        {
          name: "application",
          type: "TcpConnector",
          settings: { address: destinationAddress.trim(), port: destinationTcpPort },
        },
      ],
    },
    pairs: [{ client_node: "gns", server_node: "gns" }],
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

function validSendMtu(value: number): boolean {
  return Number.isInteger(value) && value >= 228 && value <= 65535;
}

function validSendRate(value: number): boolean {
  return Number.isInteger(value) && value >= 1024 && value <= 104857600;
}

export default function GnsTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [serverAddress, setServerAddress] = useState("");
  const [serverUdpPort, setServerUdpPort] = useState(9001);
  const [clientLocalTcpPort, setClientLocalTcpPort] = useState(8081);
  const [destinationAddress, setDestinationAddress] = useState("127.0.0.1");
  const [destinationTcpPort, setDestinationTcpPort] = useState(8081);
  const [clientSendMtu, setClientSendMtu] = useState(1400);
  const [serverSendMtu, setServerSendMtu] = useState(1400);
  const [clientSendRate, setClientSendRate] = useState(262144);
  const [serverSendRate, setServerSendRate] = useState(262144);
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
      setError("Enter the Server-side destination hostname or IP address.");
      return;
    }
    if (!validPort(serverUdpPort) || !validPort(clientLocalTcpPort) || !validPort(destinationTcpPort, true)) {
      setError("Use ports 1024–65535 for the Server UDP listener and Client local TCP listener, and 1–65535 for the destination service.");
      return;
    }
    if (!validSendMtu(clientSendMtu) || !validSendMtu(serverSendMtu)) {
      setError("Each GNS send MTU must be an integer from 228 to 65,535 bytes.");
      return;
    }
    if (!validSendRate(clientSendRate) || !validSendRate(serverSendRate)) {
      setError("Each GNS send rate must be an integer from 1,024 to 104,857,600 bytes per second.");
      return;
    }

    const candidate = makeGnsConfigs(
      serverAddress,
      serverUdpPort,
      clientLocalTcpPort,
      destinationAddress,
      destinationTcpPort,
      clientSendMtu,
      serverSendMtu,
      clientSendRate,
      serverSendRate,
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
      if (!response.ok) throw new Error(payload.detail ?? "GNS endpoint validation is unavailable.");
      if (typeof payload.valid !== "boolean") throw new Error("The pair validator returned an unexpected response.");
      setGenerated(candidate);
      setReport(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The GNS endpoint graphs could not be validated.");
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
      const saved = await saveRemoteExitDraft(apiFetch, "GNS over UDP", generated);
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
    <section className="datagram-builder gns-builder" aria-labelledby="gns-builder-heading">
      <div className="datagram-builder-heading">
        <div>
          <span className="datagram-builder-eyebrow">ENCRYPTED RELIABLE MESSAGES OVER UDP</span>
          <h3 id="gns-builder-heading">GNS over UDP</h3>
          <p>Each local TCP stream uses its own native GameNetworkingSockets connection across a UDP path. The Server restores the ordered byte stream for the selected TCP service.</p>
        </div>
        <span className="datagram-builder-badge">GNS · UDP</span>
      </div>

      <div className="datagram-builder-note gns-security-note" role="note">
        <ShieldAlert size={17} />
        <p><strong>GNS encrypts traffic but does not authenticate peer identity.</strong> Data packets use AES-256-GCM, but the Server accepts any peer that completes the GNS handshake. Add a separate security/authentication layer on the stream side when peer identity must be verified. GNS has no congestion control and does not reduce its rate when packets are lost; keep each send rate at or below actual path capacity. The Manager does not open firewall rules, write Core configuration, check live ports or start services.</p>
      </div>
      <div className="datagram-builder-note gns-info-note" role="note">
        <ShieldCheck size={17} />
        <p>Each application stream gets a separate GNS connection. Client and Server send MTU and send rate are independent per side and are not negotiated. Both MTU fields start at 1,400 bytes, matching the official WaterWall example; the default send rate is 262,144 bytes/s (about 2 Mbit/s) per connection and direction.</p>
      </div>
      <div className="datagram-builder-note gns-path-note" role="note">
        <ShieldAlert size={17} />
        <p>The first GNS handshake packet is 512 bytes and mostly zero-filled; some networks drop it. If the connection cannot establish on such a path, the official advanced example places an Obfuscator pair around the UDP carrier. Obfuscator changes packet bytes but is not encryption or peer authentication; it is not inserted automatically by this beginner template.</p>
      </div>

      <div className="datagram-builder-fields">
        <label className="datagram-builder-field">
          <span>Server hostname or IP</span>
          <input value={serverAddress} onChange={(event) => { setServerAddress(event.target.value); clearValidation(); }}
            placeholder="server.example.com" autoComplete="off" />
          <small>Address the Client uses to reach the remote UDP listener.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server UDP port</span>
          <input type="number" min={1024} max={65535} value={serverUdpPort}
            onChange={(event) => { setServerUdpPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          <small>Used by the Server UdpListener and Client UdpConnector.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Client local TCP port</span>
          <input type="number" min={1024} max={65535} value={clientLocalTcpPort}
            onChange={(event) => { setClientLocalTcpPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          <small>Applications on the Client host connect to 127.0.0.1 at this port.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server-side TCP destination address</span>
          <input value={destinationAddress} onChange={(event) => { setDestinationAddress(event.target.value); clearValidation(); }}
            placeholder="127.0.0.1" autoComplete="off" />
          <small>Service reached from the Server host; default is loopback.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server-side TCP destination port</span>
          <input type="number" min={1} max={65535} value={destinationTcpPort}
            onChange={(event) => { setDestinationTcpPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
        </label>
        <label className="datagram-builder-field">
          <span>Client send MTU (bytes)</span>
          <input type="number" min={228} max={65535} step={1} value={clientSendMtu}
            onChange={(event) => { setClientSendMtu(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          <small>Client-side IPv4 packet budget for outgoing GNS data datagrams. Initial value: 1,400 bytes.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server send MTU (bytes)</span>
          <input type="number" min={228} max={65535} step={1} value={serverSendMtu}
            onChange={(event) => { setServerSendMtu(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          <small>Server-side IPv4 packet budget for outgoing GNS data datagrams. It is independent of the Client MTU.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Client send rate (bytes/s)</span>
          <input type="number" min={1024} max={104857600} step={1} value={clientSendRate}
            onChange={(event) => { setClientSendRate(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          <small>Outbound GNS limit for each Client connection. Default: 262,144 bytes/s.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server send rate (bytes/s)</span>
          <input type="number" min={1024} max={104857600} step={1} value={serverSendRate}
            onChange={(event) => { setServerSendRate(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          <small>Outbound GNS limit for each Server connection. Default: 262,144 bytes/s.</small>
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
            <strong>{report.valid ? "Both GNS endpoint graphs are valid" : "GNS pair needs correction"}</strong>
          </div>
          <p>{report.message ?? "The Manager checked both graphs and the GNS peer relationship."} This is static schema and pair validation, not an installed-Core test.</p>
          {pairChecks.length > 0 && <div className="datagram-builder-checks">
            <strong>GNS compatibility</strong>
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
            <button type="button" className="modular-secondary" onClick={() => downloadConfig("waterwall-gns-client.json", generated.client)} disabled={!report.valid}>
              <Download size={15} /> Download Client config
            </button>
            <button type="button" className="modular-secondary" onClick={() => downloadConfig("waterwall-gns-server.json", generated.server)} disabled={!report.valid}>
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
      <TemplateEndpointTransferPanel apiFetch={apiFetch} templateName={"GNS over UDP"} generated={generated} valid={report?.valid ?? false} />
    </section>
  );
}
