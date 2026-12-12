import { useState } from "react";
import { CheckCircle2, Download, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type ConfigNode = {
  name: string;
  type: string;
  settings: Record<string, unknown>;
  next?: string;
};
type EndpointConfig = { name: string; nodes: ConfigNode[] };
type ValidationIssue = { path: string; message: string };
type GraphReport = {
  valid: boolean;
  message?: string;
  errors?: ValidationIssue[];
  warnings?: ValidationIssue[];
  schema_nodes_checked?: number;
};

type Ipv4Cidr = { address: string; prefix: number; network: number; broadcast: number };

function parseIpv4Cidr(value: string): Ipv4Cidr | null {
  const parts = value.trim().split("/");
  if (parts.length > 2 || !/^(\d{1,3}\.){3}\d{1,3}$/.test(parts[0])) return null;
  const octets = parts[0].split(".").map(Number);
  if (octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  const prefix = parts.length === 1 ? 32 : Number(parts[1]);
  if (!Number.isInteger(prefix) || prefix < 1 || prefix > 32) return null;
  const number = octets.reduce((result, part) => ((result << 8) | part) >>> 0, 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (number & mask) >>> 0;
  return {
    address: octets.join("."),
    prefix,
    network,
    broadcast: (network | (~mask >>> 0)) >>> 0,
  };
}

function validHost(value: string): boolean {
  const host = value.trim();
  if (!host || host.includes("://") || /[\s/?#@]/.test(host)) return false;
  if (host.startsWith("[") && host.endsWith("]")) {
    return /^[\[\]0-9a-fA-F:]+$/.test(host) && host.length >= 4;
  }
  if (!/^[A-Za-z0-9.-]+$/.test(host) || host.length > 253) return false;
  if (host.startsWith(".") || host.endsWith(".") || host.includes("..")) return false;
  return true;
}

function validPort(value: number): boolean {
  return Number.isInteger(value) && value >= 1 && value <= 65535;
}

function safeInterfaceName(value: string): boolean {
  return /^[A-Za-z0-9_.-]{1,15}$/.test(value.trim());
}

function makePacketGateway(input: {
  ingress: "tun" | "rawsocket";
  tunName: string;
  tunAddress: Ipv4Cidr;
  tunMtu: number;
  captureRanges: Ipv4Cidr[];
  enableRouter: boolean;
  matchNetwork: "tcp" | "udp" | "tcp,udp";
  matchPort: number;
  redirectAddress: string;
  redirectPort: number;
}): EndpointConfig {
  const nodes: ConfigNode[] = [];
  if (input.ingress === "tun") {
    nodes.push({
      name: "packet-ingress",
      type: "TunDevice",
      settings: {
        "device-name": input.tunName.trim(),
        "device-ip": input.tunAddress.address + "/" + input.tunAddress.prefix,
        "device-mtu": input.tunMtu,
        gso: false,
        "route-table": "off",
        "system-route": false,
        "fragment-policy": "reassemble",
      },
      next: "packet-bridge",
    });
  } else {
    nodes.push({
      name: "packet-ingress",
      type: "RawSocket",
      settings: {
        "capture-device-name": "ww-raw-capture",
        "raw-device-name": "ww-raw-output",
        "capture-filter-mode": "source-ip",
        "capture-ips": input.captureRanges.map((item) => item.address + "/" + item.prefix),
        "capture-protocols": [6, 17],
        "skip-sysctl": true,
        "kernel-queue-tune": false,
        "fragment-policy": "reassemble",
      },
      next: "packet-bridge",
    });
  }
  nodes.push({
    name: "packet-bridge",
    type: "PacketsToConnection",
    settings: {},
    next: input.enableRouter ? "connection-router" : "default-egress",
  });
  if (input.enableRouter) {
    nodes.push({
      name: "connection-router",
      type: "Router",
      settings: {
        rules: [
          {
            network: input.matchNetwork,
            "destination-port": input.matchPort,
            target: "matched-egress",
          },
        ],
      },
      next: "default-egress",
    });
  }
  nodes.push({
    name: "default-egress",
    type: "TcpUdpConnector",
    settings: {
      address: "dest_context->address",
      port: "dest_context->port",
    },
  });
  if (input.enableRouter) {
    nodes.push({
      name: "matched-egress",
      type: "TcpUdpConnector",
      settings: {
        address: input.redirectAddress.trim(),
        port: input.redirectPort,
      },
    });
  }
  return { name: "packet-connection-gateway", nodes };
}

function downloadConfig(config: EndpointConfig): void {
  const blob = new Blob([JSON.stringify(config, null, 2)], {
    type: "application/json;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "waterwall-packet-connection-gateway.json";
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export default function PacketAdapterRouterBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [ingress, setIngress] = useState<"tun" | "rawsocket">("tun");
  const [tunName, setTunName] = useState("ww-packet");
  const [tunAddress, setTunAddress] = useState("10.77.0.1/24");
  const [tunMtu, setTunMtu] = useState(1380);
  const [captureIps, setCaptureIps] = useState("198.51.100.10/32");
  const [rawSocketAcknowledged, setRawSocketAcknowledged] = useState(false);
  const [enableRouter, setEnableRouter] = useState(false);
  const [matchNetwork, setMatchNetwork] = useState<"tcp" | "udp" | "tcp,udp">("tcp");
  const [matchPort, setMatchPort] = useState(443);
  const [redirectAddress, setRedirectAddress] = useState("127.0.0.1");
  const [redirectPort, setRedirectPort] = useState(8443);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [config, setConfig] = useState<EndpointConfig | null>(null);
  const [report, setReport] = useState<GraphReport | null>(null);

  function clearValidation() {
    setConfig(null);
    setReport(null);
    setError("");
  }

  async function validateAndGenerate() {
    clearValidation();
    let tun: Ipv4Cidr | null = null;
    let captureRanges: Ipv4Cidr[] = [];
    if (ingress === "tun") {
      tun = parseIpv4Cidr(tunAddress);
      if (!safeInterfaceName(tunName)) {
        setError("Use a TUN interface name containing 1–15 letters, digits, dot, underscore or hyphen.");
        return;
      }
      if (!tun) {
        setError("Enter a valid IPv4 TUN interface CIDR, for example 10.77.0.1/24.");
        return;
      }
      if (!Number.isInteger(tunMtu) || tunMtu < 68 || tunMtu > 65535) {
        setError("TUN device MTU must be a whole number from 68 through 65535.");
        return;
      }
    } else {
      const values = captureIps.split(",").map((item) => item.trim()).filter(Boolean);
      captureRanges = values.map(parseIpv4Cidr).filter((item): item is Ipv4Cidr => item !== null);
      if (captureRanges.length < 1 || captureRanges.length !== values.length || captureRanges.length > 16) {
        setError("Enter 1–16 valid IPv4 source addresses/CIDRs separated by commas. IPv6 is not supported by this capture filter.");
        return;
      }
      if (!rawSocketAcknowledged) {
        setError("Acknowledge the RawSocket host-capture and firewall behavior before generating this configuration.");
        return;
      }
    }
    if (enableRouter) {
      if (!validPort(matchPort)) {
        setError("The Router destination-port match must be an integer from 1 through 65535.");
        return;
      }
      if (!validHost(redirectAddress)) {
        setError("Enter a redirect destination hostname, IPv4 address or bracketed IPv6 address without a scheme.");
        return;
      }
      if (!validPort(redirectPort)) {
        setError("The redirect egress port must be an integer from 1 through 65535.");
        return;
      }
    }

    const candidate = makePacketGateway({
      ingress,
      tunName,
      tunAddress: tun ?? { address: "10.77.0.1", prefix: 24, network: 0, broadcast: 0 },
      tunMtu,
      captureRanges,
      enableRouter,
      matchNetwork,
      matchPort,
      redirectAddress,
      redirectPort,
    });
    setBusy(true);
    try {
      const response = await apiFetch("/api/validate/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(candidate),
      });
      const payload = await response.json() as GraphReport & { detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? "Packet graph validation is unavailable.");
      if (typeof payload.valid !== "boolean") throw new Error("The graph validator returned an unexpected response.");
      setConfig(candidate);
      setReport(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The packet-to-connection graph could not be validated.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="datagram-builder packet-adapter-builder" aria-labelledby="packet-adapter-heading">
      <div className="datagram-builder-heading">
        <div>
          <span className="datagram-builder-eyebrow">GUIDED LAYER-3 PACKET / LAYER-4 CONNECTION</span>
          <h3 id="packet-adapter-heading">TUN / RawSocket packet gateway + Router</h3>
          <p>Build a single-host IPv4 packet adapter, bridge it into TCP/UDP connections, and optionally route matching connections to a separate egress.</p>
        </div>
        <span className="datagram-builder-badge">L3 → PTC → L4</span>
      </div>

      <div className="datagram-protocol-switch" role="group" aria-label="Choose packet ingress adapter">
        <button type="button" className={ingress === "tun" ? "selected" : ""}
          aria-pressed={ingress === "tun"} onClick={() => { setIngress("tun"); clearValidation(); }}>
          TunDevice ingress
        </button>
        <button type="button" className={ingress === "rawsocket" ? "selected" : ""}
          aria-pressed={ingress === "rawsocket"} onClick={() => { setIngress("rawsocket"); clearValidation(); }}>
          RawSocket capture
        </button>
      </div>

      <div className="datagram-builder-note" role="note">
        <ShieldAlert size={17} />
        <p>
          <strong>This is not a generic TCP tunnel or an OS Router.</strong>{" "}
          {ingress === "tun"
            ? "TunDevice is the real L3 adapter. Route selected IPv4 traffic into the TUN through separately planned host routing; this builder deliberately leaves route-table off and system-route false."
            : "RawSocket captures matching inbound IPv4 packets by source address and injects reply packets through its raw output device. Matching captured packets are removed from the host kernel path and handled by WaterWall."}
          {" "}PacketsToConnection converts complete supported IPv4 TCP/UDP packets into normal WaterWall connection lines. It does not create TUN devices, OS routes, policy rules, forwarding, or NAT.
        </p>
      </div>

      {ingress === "tun" ? (
        <>
          <div className="datagram-builder-fields">
            <label className="datagram-builder-field">
              <span>TUN interface name</span>
              <input value={tunName} onChange={(event) => { setTunName(event.target.value); clearValidation(); }} />
              <small>Linux interface names are limited to 15 characters.</small>
            </label>
            <label className="datagram-builder-field">
              <span>TUN IPv4 address / CIDR</span>
              <input value={tunAddress} onChange={(event) => { setTunAddress(event.target.value); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>TUN device MTU</span>
              <input type="number" min={68} max={65535} value={tunMtu}
                onChange={(event) => { setTunMtu(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Must be planned against the actual packet path; this is not path-MTU discovery.</small>
            </label>
          </div>
          <div className="datagram-builder-note" role="note">
            <ShieldAlert size={17} />
            <p>
              <strong>Linux TunDevice side effect:</strong> when the Core later starts this configuration, WaterWall writes <code>rp_filter=0</code> to <code>all</code> and the TUN interface. This is not restored on stop and occurs even when native routes are disabled. The builder does not start Core or change sysctls.
            </p>
          </div>
        </>
      ) : (
        <>
          <div className="datagram-builder-fields">
            <label className="datagram-builder-field">
              <span>Captured source IPv4 addresses / CIDRs</span>
              <textarea rows={3} value={captureIps}
                onChange={(event) => { setCaptureIps(event.target.value); clearValidation(); }}
                placeholder="198.51.100.10/32, 203.0.113.0/24" />
              <small>Matches source IPv4 addresses on inbound packets destined for local host addresses. This RawSocket template does not implement outgoing destination-IP capture.</small>
            </label>
          </div>
          <div className="datagram-builder-note" role="note">
            <ShieldAlert size={17} />
            <p>
              <strong>RawSocket host impact is significant:</strong> when the Core later starts this config, matching packets are intercepted and dropped from the normal host kernel path; raw output bypasses conntrack. Linux capture uses NFQUEUE/iptables and requires CAP_NET_ADMIN; this recipe restricts captured IPv4 protocols to TCP (6) and UDP (17), which requires the Linux iptables BPF match (xt_bpf). It sets <code>skip-sysctl: true</code> and <code>kernel-queue-tune: false</code>, but these do not disable NFQUEUE/iptables setup. Windows uses WinDivert. Do not activate without reviewing host firewall, packet path and recovery requirements.
            </p>
          </div>
          <label className="datagram-builder-field">
            <span>
              <input type="checkbox" checked={rawSocketAcknowledged}
                onChange={(event) => { setRawSocketAcknowledged(event.target.checked); clearValidation(); }} />
              I understand that starting this Core config will intercept the matching packets, remove them from normal host-kernel processing, and use RawSocket/iptables or WinDivert behavior.
            </span>
          </label>
        </>
      )}

      <div className="datagram-builder-note" role="note">
        <ShieldCheck size={17} />
        <p>
          <strong>Bridge contract:</strong> <code>PacketsToConnection</code> accepts complete IPv4 datagrams and exposes TCP/UDP flows. IPv6, ICMP and fragmented packets are not supported at this bridge; the packet adapter is explicitly set to <code>fragment-policy: reassemble</code>. UDP pause is lossy; this is not a packet-preserving generic router.
        </p>
      </div>

      <div className="datagram-builder-field">
        <label>
          <input type="checkbox" checked={enableRouter}
            onChange={(event) => { setEnableRouter(event.target.checked); clearValidation(); }} />
          Add an optional metadata-only Router rule
        </label>
        <small>Router is Layer 4 and is placed only after PacketsToConnection. The first matching rule wins; no sniffing or protocol inspection is enabled.</small>
      </div>
      {enableRouter && (
        <div className="datagram-builder-fields">
          <label className="datagram-builder-field">
            <span>Match connection network</span>
            <select value={matchNetwork} onChange={(event) => { setMatchNetwork(event.target.value as typeof matchNetwork); clearValidation(); }}>
              <option value="tcp">TCP only</option>
              <option value="udp">UDP only</option>
              <option value="tcp,udp">TCP and UDP</option>
            </select>
          </label>
          <label className="datagram-builder-field">
            <span>Match destination port</span>
            <input type="number" min={1} max={65535} value={matchPort}
              onChange={(event) => { setMatchPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          </label>
          <label className="datagram-builder-field">
            <span>Matched branch destination host</span>
            <input value={redirectAddress} onChange={(event) => { setRedirectAddress(event.target.value); clearValidation(); }} />
            <small>Hostname, IPv4 address or bracketed IPv6 literal; no URL scheme.</small>
          </label>
          <label className="datagram-builder-field">
            <span>Matched branch destination port</span>
            <input type="number" min={1} max={65535} value={redirectPort}
              onChange={(event) => { setRedirectPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
          </label>
        </div>
      )}

      <div className="datagram-builder-note" role="note">
        <ShieldAlert size={17} />
        <p>
          <strong>No host operations:</strong> this builder only performs local input checks, validates the configuration graph, and downloads one JSON file. It never writes Core configuration, registers or starts a tunnel, creates an interface, changes routes, sysctls, forwarding, NAT, firewall rules, packages, services or unrelated server resources.
        </p>
      </div>

      <div className="datagram-builder-actions">
        <button type="button" className="modular-primary" onClick={() => void validateAndGenerate()} disabled={busy}>
          <ShieldCheck size={15} /> {busy ? "Validating packet graph…" : "Validate and generate packet gateway"}
        </button>
      </div>
      {error && <div className="modular-error" role="alert"><XCircle size={16} />{error}</div>}

      {report && config && (
        <div className="datagram-builder-result">
          <InstalledCoreCapabilityNotice validation={report} />
          <div className={report.valid ? "datagram-builder-result-state success" : "datagram-builder-result-state failed"}>
            {report.valid ? <CheckCircle2 size={17} /> : <XCircle size={17} />}
            <strong>{report.valid ? "Packet gateway graph passed static validation" : "Packet gateway graph needs correction"}</strong>
          </div>
          <p>{report.message ?? "WaterWall node schemas and layer-graph topology were checked."} This does not verify installed-Core support, OS capabilities or live packet traffic.</p>
          {report.warnings?.length ? <div className="modular-issues warning">
            <h4>Warnings</h4>
            {report.warnings.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
          </div> : null}
          {report.errors?.length ? <div className="modular-issues">
            <h4>Validation errors</h4>
            {report.errors.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
          </div> : null}
          <details className="wireguard-config-preview">
            <summary>Show generated configuration</summary>
            <label className="datagram-builder-preview">
              <span>Single-host packet gateway config</span>
              <textarea readOnly rows={20} value={JSON.stringify(config, null, 2)} />
            </label>
          </details>
          <div className="datagram-builder-actions">
            <button type="button" className="modular-secondary" onClick={() => downloadConfig(config)} disabled={!report.valid}>
              <Download size={15} /> Download packet gateway config
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
