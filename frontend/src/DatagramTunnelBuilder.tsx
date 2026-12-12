import { useState } from "react";
import { saveRemoteExitDraft } from "./remoteExitDraft";
import TemplateEndpointTransferPanel from "./TemplateEndpointTransferPanel";
import { CheckCircle2, Download, ShieldCheck, XCircle } from "lucide-react";
import KcpTunnelBuilder from "./KcpTunnelBuilder";
import UdpOverTcpTunnelBuilder from "./UdpOverTcpTunnelBuilder";
import EnetTunnelBuilder from "./EnetTunnelBuilder";
import GnsTunnelBuilder from "./GnsTunnelBuilder";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type ConfigNode = {
  name: string;
  type: string;
  settings: Record<string, string | number | boolean>;
  next?: string;
};
type QuicConfig = { name: string; nodes: ConfigNode[] };
type GeneratedConfigs = { client: QuicConfig; server: QuicConfig; pairs: Array<{ client_node: string; server_node: string }> };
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

type QuicInputs = {
  serverAddress: string;
  serverPort: number;
  clientLocalPort: number;
  sni: string;
  caFile: string;
  certFile: string;
  keyFile: string;
  destinationAddress: string;
  destinationPort: number;
};

function makeQuicConfigs(input: QuicInputs): GeneratedConfigs {
  return {
    client: {
      name: "quic-datagram-client",
      nodes: [
        {
          name: "application",
          type: "TcpListener",
          settings: { address: "127.0.0.1", port: input.clientLocalPort },
          next: "quic",
        },
        {
          name: "quic",
          type: "QuicClient",
          settings: {
            sni: input.sni.trim(),
            verify: true,
            "ca-file": input.caFile.trim(),
            protocol: "h3",
          },
          next: "carrier",
        },
        {
          name: "carrier",
          type: "UdpConnector",
          settings: { address: input.serverAddress.trim(), port: input.serverPort },
        },
      ],
    },
    server: {
      name: "quic-datagram-server",
      nodes: [
        {
          name: "carrier",
          type: "UdpListener",
          settings: { address: "0.0.0.0", port: input.serverPort },
          next: "quic",
        },
        {
          name: "quic",
          type: "QuicServer",
          settings: {
            "cert-file": input.certFile.trim(),
            "key-file": input.keyFile.trim(),
            protocol: "h3",
          },
          next: "application",
        },
        {
          name: "application",
          type: "TcpConnector",
          settings: {
            address: input.destinationAddress.trim(),
            port: input.destinationPort,
          },
        },
      ],
    },
    pairs: [{ client_node: "quic", server_node: "quic" }],
  };
}

function downloadConfig(fileName: string, config: QuicConfig): void {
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

function QuicTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [serverAddress, setServerAddress] = useState("");
  const [serverPort, setServerPort] = useState(4433);
  const [clientLocalPort, setClientLocalPort] = useState(1080);
  const [sni, setSni] = useState("");
  const [caFile, setCaFile] = useState("server.crt");
  const [certFile, setCertFile] = useState("server.crt");
  const [keyFile, setKeyFile] = useState("server.key");
  const [destinationAddress, setDestinationAddress] = useState("127.0.0.1");
  const [destinationPort, setDestinationPort] = useState(9000);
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
    if (!serverAddress.trim() || serverAddress.trim().includes("://") || /\s/.test(serverAddress.trim())) {
      setError("Enter the Server hostname or IP address without a URL scheme.");
      return;
    }
    if (!sni.trim()) {
      setError("Enter the DNS name covered by the Server certificate (TLS SNI).");
      return;
    }
    if (!validPort(serverPort) || !validPort(clientLocalPort) || !validPort(destinationPort, true)) {
      setError("Use ports 1024–65535 for the UDP listener and local bind, and 1–65535 for the destination service.");
      return;
    }
    if (![caFile, certFile, keyFile, destinationAddress].every((value) => value.trim())) {
      setError("Certificate paths and the Server-side destination address are required.");
      return;
    }

    const candidate = makeQuicConfigs({
      serverAddress,
      serverPort,
      clientLocalPort,
      sni,
      caFile,
      certFile,
      keyFile,
      destinationAddress,
      destinationPort,
    });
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
      if (!response.ok) throw new Error(payload.detail ?? "QUIC endpoint validation is unavailable.");
      if (typeof payload.valid !== "boolean") throw new Error("The pair validator returned an unexpected response.");
      setGenerated(candidate);
      setReport(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The QUIC endpoint graphs could not be validated.");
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
      const saved = await saveRemoteExitDraft(apiFetch, "QUIC over UDP", generated);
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
    <section className="datagram-builder" aria-labelledby="datagram-builder-heading">
      <div className="datagram-builder-heading">
        <div>
          <span className="datagram-builder-eyebrow">GUIDED UDP / DATAGRAM TRANSPORT</span>
          <h3 id="datagram-builder-heading">QUIC over UDP</h3>
          <p>Generate a matching Client and Server pair. The network carrier between the two Managers is UDP; the local application entry and destination follow the reviewed QUIC example.</p>
        </div>
        <span className="datagram-builder-badge">QUIC · H3</span>
      </div>

      <div className="datagram-builder-note" role="note">
        <ShieldCheck size={17} />
        <p><strong>Validation only.</strong> The Server listens on <code>0.0.0.0</code> UDP at the selected port. The Manager does not open firewall rules, write Core configuration, copy certificates, check live ports or start services. Certificate paths must already exist on their respective hosts. Only the matching public CA certificate path is placed in the Client config; the Server private-key path stays in the Server config.</p>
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
        <label className="datagram-builder-field">
          <span>TLS SNI / certificate DNS name</span>
          <input value={sni} onChange={(event) => { setSni(event.target.value); clearValidation(); }}
            placeholder="server.example.com" autoComplete="off" />
          <small>Must match the name covered by the Server certificate.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Client CA certificate path</span>
          <input value={caFile} onChange={(event) => { setCaFile(event.target.value); clearValidation(); }} />
          <small>Path on the Client host. Verification is kept enabled.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server certificate path</span>
          <input value={certFile} onChange={(event) => { setCertFile(event.target.value); clearValidation(); }} />
          <small>Path on the Server host.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server private key path</span>
          <input value={keyFile} onChange={(event) => { setKeyFile(event.target.value); clearValidation(); }} />
          <small>Path on the Server host. The private key contents are never uploaded or exported to the Client.</small>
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
            <strong>{report.valid ? "Both QUIC endpoint graphs are valid" : "QUIC pair needs correction"}</strong>
          </div>
          <p>{report.message ?? "The Manager checked both graphs and the QUIC peer relationship."} This is static schema and pair validation, not an installed-Core test.</p>
          {pairChecks.length > 0 && <div className="datagram-builder-checks">
            <strong>QUIC compatibility</strong>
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
            <button type="button" className="modular-secondary" onClick={() => downloadConfig("waterwall-quic-client.json", generated.client)} disabled={!report.valid}>
              <Download size={15} /> Download Client config
            </button>
            <button type="button" className="modular-secondary" onClick={() => downloadConfig("waterwall-quic-server.json", generated.server)} disabled={!report.valid}>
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
      <TemplateEndpointTransferPanel apiFetch={apiFetch} templateName="QUIC over UDP" generated={generated} valid={report?.valid ?? false} />
    </section>
  );
}


export default function DatagramTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [transport, setTransport] = useState<"quic" | "kcp" | "udp-over-tcp" | "enet" | "gns">("quic");

  return (
    <>
      <div className="datagram-protocol-switch" role="group" aria-label="Choose UDP transport">
        <button type="button" className={transport === "quic" ? "selected" : ""}
          aria-pressed={transport === "quic"} onClick={() => setTransport("quic")}>
          QUIC over UDP
        </button>
        <button type="button" className={transport === "kcp" ? "selected" : ""}
          aria-pressed={transport === "kcp"} onClick={() => setTransport("kcp")}>
          KCP over UDP
        </button>
        <button type="button" className={transport === "udp-over-tcp" ? "selected" : ""}
          aria-pressed={transport === "udp-over-tcp"} onClick={() => setTransport("udp-over-tcp")}>
          UDP-over-TCP
        </button>
        <button type="button" className={transport === "enet" ? "selected" : ""}
          aria-pressed={transport === "enet"} onClick={() => setTransport("enet")}>
          ENet over UDP
        </button>
        <button type="button" className={transport === "gns" ? "selected" : ""}
          aria-pressed={transport === "gns"} onClick={() => setTransport("gns")}>
          GNS over UDP
        </button>
      </div>
      {transport === "quic"
        ? <QuicTunnelBuilder apiFetch={apiFetch} />
        : transport === "kcp"
          ? <KcpTunnelBuilder apiFetch={apiFetch} />
          : transport === "udp-over-tcp"
            ? <UdpOverTcpTunnelBuilder apiFetch={apiFetch} />
            : transport === "enet"
            ? <EnetTunnelBuilder apiFetch={apiFetch} />
            : <GnsTunnelBuilder apiFetch={apiFetch} />}
    </>
  );
}
