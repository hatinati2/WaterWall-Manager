import { useState } from "react";
import {
  CheckCircle2,
  Download,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import TemplateEndpointTransferPanel from "./TemplateEndpointTransferPanel";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type ConfigNode = {
  name: string;
  type: string;
  settings?: Record<string, unknown>;
  next?: string;
};
type EndpointConfig = {
  name: string;
  "config-version": number;
  nodes: ConfigNode[];
};
type PairInput = { client_node: string; server_node: string };
type GeneratedConfigs = {
  client: EndpointConfig;
  server: EndpointConfig;
  pairs: PairInput[];
};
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
  if (host.includes(":")) return /^\[[0-9a-fA-F:.]+\]$/.test(host);
  return /^[A-Za-z0-9.-]+$/.test(host);
}

function validTlsName(value: string): boolean {
  const host = value.trim();
  const labels = host.split(".");
  return host.length <= 255
    && labels.every((label) => label.length > 0
      && label.length <= 63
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

function generateReverseSecret(): string {
  const bytes = new Uint8Array(32);
  window.crypto.getRandomValues(bytes);
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

function generateRealityPassword(): string {
  const bytes = new Uint8Array(24);
  window.crypto.getRandomValues(bytes);
  let binary = "";
  for (const value of bytes) binary += String.fromCharCode(value);
  return btoa(binary).split("+").join("-").split("/").join("_").replace(/=+$/g, "");
}

function makeReverseConfigs(
  peerAddress: string,
  peerPort: number,
  peerWhitelist: string,
  userBindAddress: "127.0.0.1" | "0.0.0.0",
  userPort: number,
  localServiceAddress: string,
  localServicePort: number,
  activationMinSize: number,
  activationMaxSize: number,
  reverseSecret: string,
  realityPassword: string,
  muxEnabled: boolean,
  muxMode: "timer" | "counter" | "fixed-connections-count",
  muxConnectionDurationMs: number,
  muxConnectionCapacity: number,
  muxPerWorkerConnectionsCount: number,
  peerCarrierMode: "tls" | "reality" | "plain",
  peerSni: string,
  serverCertFile: string,
  serverKeyFile: string,
): GeneratedConfigs {
  const reverseSettings = {
    "reverse-secret-length": 640,
    "reverse-secret": reverseSecret,
  };
  const muxClientSettings: Record<string, unknown> = {
    mode: muxMode,
    keepalive: true,
    "max-children": 10000,
  };
  if (muxMode === "timer") muxClientSettings["connection-duration-ms"] = muxConnectionDurationMs;
  if (muxMode === "counter") muxClientSettings["connection-capacity"] = muxConnectionCapacity;
  if (muxMode === "fixed-connections-count") {
    muxClientSettings["per-worker-connections-count"] = muxPerWorkerConnectionsCount;
  }
  const muxServerSettings = {
    keepalive: true,
    "max-children": 10000,
  };
  const carrierClientNode = peerCarrierMode === "tls"
    ? "tls-peer-client"
    : peerCarrierMode === "reality" ? "reality-peer-client" : "peer-carrier";
  return {
    client: {
      name: "waterwall-reverse-client",
      "config-version": 1,
      nodes: [
        {
          name: "bridge-local",
          type: "Bridge",
          settings: { pair: "bridge-reverse" },
          next: "local-service",
        },
        {
          name: "local-service",
          type: "TcpConnector",
          settings: {
            address: socketAddress(localServiceAddress),
            port: localServicePort,
            nodelay: true,
          },
        },
        {
          name: "bridge-reverse",
          type: "Bridge",
          settings: { pair: "bridge-local" },
          next: "reverse-client",
        },
        {
          name: "reverse-client",
          type: "ReverseClient",
          settings: reverseSettings,
          next: muxEnabled ? "mux-peer-client" : carrierClientNode,
        },
        ...(muxEnabled ? [{
          name: "mux-peer-client",
          type: "MuxClient",
          settings: muxClientSettings,
          next: carrierClientNode,
        }] : []),
        ...(peerCarrierMode === "tls" ? [{
          name: "tls-peer-client",
          type: "TlsClient",
          settings: {
            sni: peerSni,
            verify: true,
            alpns: ["http/1.1"],
          },
          next: "peer-carrier",
        }] : []),
        ...(peerCarrierMode === "reality" ? [{
          name: "reality-peer-client",
          type: "RealityClient",
          settings: {
            sni: peerSni,
            verify: true,
            password: realityPassword,
            algorithm: "chacha20-poly1305",
            salt: "waterwall-reality",
            "kdf-iterations": 12000,
          },
          next: "peer-carrier",
        }] : []),
        {
          name: "peer-carrier",
          type: "TcpConnector",
          settings: {
            address: socketAddress(peerAddress),
            port: peerPort,
            nodelay: true,
          },
        },
      ],
    },
    server: {
      name: "waterwall-reverse-server",
      "config-version": 1,
      nodes: [
        {
          name: "users-inbound",
          type: "TcpListener",
          settings: {
            address: userBindAddress,
            port: userPort,
            nodelay: true,
          },
          next: "bridge-users",
        },
        {
          name: "bridge-users",
          type: "Bridge",
          settings: { pair: "bridge-reverse" },
        },
        {
          name: "bridge-reverse",
          type: "Bridge",
          settings: { pair: "bridge-users" },
        },
        ...(peerCarrierMode === "tls" ? [{
          name: "tls-peer-server",
          type: "TlsServer",
          settings: {
            "cert-file": serverCertFile,
            "key-file": serverKeyFile,
            sni: peerSni,
            "select-alpns": ["http/1.1"],
          },
          next: muxEnabled ? "mux-peer-server" : "reverse-server",
        }] : []),
        ...(peerCarrierMode === "reality" ? [{
          name: "reality-peer-server",
          type: "RealityServer",
          settings: {
            destination: "reality-visitor-site",
            password: realityPassword,
            algorithm: "chacha20-poly1305",
            salt: "waterwall-reality",
            "kdf-iterations": 12000,
          },
          next: muxEnabled ? "mux-peer-server" : "reverse-server",
        }] : []),
        ...(muxEnabled ? [{
          name: "mux-peer-server",
          type: "MuxServer",
          settings: muxServerSettings,
          next: "reverse-server",
        }] : []),
        {
          name: "reverse-server",
          type: "ReverseServer",
          settings: {
            "activation-min-size": activationMinSize,
            "activation-max-size": activationMaxSize,
            ...reverseSettings,
          },
          next: "bridge-reverse",
        },
        {
          name: "reverse-peer-inbound",
          type: "TcpListener",
          settings: {
            address: "0.0.0.0",
            port: peerPort,
            nodelay: true,
            whitelist: [peerWhitelist],
          },
          next: peerCarrierMode === "tls"
            ? "tls-peer-server"
            : peerCarrierMode === "reality"
              ? "reality-peer-server"
              : muxEnabled ? "mux-peer-server" : "reverse-server",
        },
        ...(peerCarrierMode === "reality" ? [{
          name: "reality-visitor-site",
          type: "TcpConnector",
          settings: {
            address: socketAddress(peerSni),
            port: 443,
            nodelay: true,
          },
        }] : []),
      ],
    },
    pairs: [
      { client_node: "reverse-client", server_node: "reverse-server" },
      { client_node: "peer-carrier", server_node: "reverse-peer-inbound" },
      ...(peerCarrierMode === "tls" ? [{
        client_node: "tls-peer-client",
        server_node: "tls-peer-server",
      }] : []),
      ...(peerCarrierMode === "reality" ? [{
        client_node: "reality-peer-client",
        server_node: "reality-peer-server",
      }] : []),
      ...(muxEnabled ? [{
        client_node: "mux-peer-client",
        server_node: "mux-peer-server",
      }] : []),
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

export default function ReverseTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [expanded, setExpanded] = useState(false);
  const [peerAddress, setPeerAddress] = useState("");
  const [peerPort, setPeerPort] = useState(8443);
  const [peerWhitelistInput, setPeerWhitelistInput] = useState("");
  const [userBindAddress, setUserBindAddress] = useState<"127.0.0.1" | "0.0.0.0">("127.0.0.1");
  const [userPort, setUserPort] = useState(18080);
  const [localServiceAddress, setLocalServiceAddress] = useState("127.0.0.1");
  const [localServicePort, setLocalServicePort] = useState(3000);
  const [activationMinSize, setActivationMinSize] = useState(64);
  const [activationMaxSize, setActivationMaxSize] = useState(1024);
  const [peerCarrierMode, setPeerCarrierMode] = useState<"tls" | "reality" | "plain">("tls");
  const [peerSni, setPeerSni] = useState("");
  const [muxEnabled, setMuxEnabled] = useState(false);
  const [muxMode, setMuxMode] = useState<"timer" | "counter" | "fixed-connections-count">("counter");
  const [muxConnectionDurationMs, setMuxConnectionDurationMs] = useState(30000);
  const [muxConnectionCapacity, setMuxConnectionCapacity] = useState(128);
  const [muxPerWorkerConnectionsCount, setMuxPerWorkerConnectionsCount] = useState(2);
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
    if (!validHost(peerAddress)) {
      setError("Enter the reachable Server address as a hostname, IPv4 address or bracketed IPv6 address, without a scheme or port.");
      return;
    }
    if (!whitelist) {
      setError("Enter the Client host's public IPv4 address or CIDR (for example 198.51.100.20 or 198.51.100.20/32). IPv4 only; /0 is not accepted.");
      return;
    }
    if (
      !validPort(peerPort)
      || !validPort(userPort)
      || !validPort(localServicePort)
      || peerPort === userPort
    ) {
      setError("Use valid ports from 1–65535. The Server's reverse-peer port and user-entry port must be different.");
      return;
    }
    if (!validHost(localServiceAddress)) {
      setError("Enter the Client-side local service address as a hostname or IP address, without a scheme or port.");
      return;
    }
    if (peerCarrierMode === "tls" || peerCarrierMode === "reality") {
      if (!validTlsName(peerSni)) {
        setError(peerCarrierMode === "tls"
          ? "Enter a TLS DNS name (not an IP address) that is covered by the Server certificate."
          : "Enter a public Reality cover-site DNS name (not an IP address). It must match the visitor site's TLS certificate.");
        return;
      }
      if (peerCarrierMode === "tls" && (!serverCertFile.trim() || !serverKeyFile.trim())) {
        setError("Enter the Server-side PEM certificate-chain path and private-key path. The files remain on the Server host.");
        return;
      }
    }
    if (muxEnabled) {
      const modeValue = muxMode === "timer"
        ? muxConnectionDurationMs
        : muxMode === "counter" ? muxConnectionCapacity : muxPerWorkerConnectionsCount;
      const minimum = muxMode === "timer" ? 61 : 1;
      if (!Number.isInteger(modeValue) || modeValue < minimum || modeValue > 2147483647) {
        setError(muxMode === "timer"
          ? "Mux timer rotation must be an integer of at least 61 milliseconds."
          : "Mux counter capacity and fixed per-worker connection count must be positive 32-bit integers.");
        return;
      }
    }
    if (
      !Number.isInteger(activationMinSize)
      || !Number.isInteger(activationMaxSize)
      || activationMinSize < 4
      || activationMinSize > 65536
      || activationMaxSize < 4
      || activationMaxSize > 65536
      || activationMinSize > activationMaxSize
    ) {
      setError("ReverseServer activation prefix bounds must be integers from 4–65536, with minimum no greater than maximum.");
      return;
    }

    let reverseSecret: string;
    try {
      reverseSecret = generateReverseSecret();
    } catch {
      setError("A cryptographically secure browser random-number source is unavailable; no reverse design was generated.");
      return;
    }
    let realityPassword = "";
    if (peerCarrierMode === "reality") {
      try {
        realityPassword = generateRealityPassword();
      } catch {
        setError("A cryptographically secure browser random-number source is unavailable; no Reality design was generated.");
        return;
      }
    }
    const candidate = makeReverseConfigs(
      peerAddress,
      peerPort,
      whitelist,
      userBindAddress,
      userPort,
      localServiceAddress,
      localServicePort,
      activationMinSize,
      activationMaxSize,
      reverseSecret,
      realityPassword,
      muxEnabled,
      muxMode,
      muxConnectionDurationMs,
      muxConnectionCapacity,
      muxPerWorkerConnectionsCount,
      peerCarrierMode,
      peerSni.trim(),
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
      if (!response.ok) throw new Error(payload.detail ?? "Reverse endpoint validation is unavailable.");
      if (typeof payload.valid !== "boolean") throw new Error("The pair validator returned an unexpected response.");
      setGenerated(candidate);
      setReport(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The reverse endpoint graphs could not be validated.");
    } finally {
      setBusy(false);
    }
  }

  const pairChecks = report?.pair_checks?.flatMap((item) => item.checks ?? []) ?? [];

  return (
    <section className="rtmp-builder-panel reverse-builder-panel" aria-label="TCP Reverse tunnel template">
      <button
        type="button"
        className="rtmp-builder-toggle"
        aria-expanded={expanded}
        onClick={() => setExpanded((value) => !value)}
      >
        <span>
          <strong>{expanded ? "Hide TCP Reverse setup" : "Show TCP Reverse setup"}</strong>
          <small>Dedicated ReverseClient / ReverseServer topology connected by reciprocal Bridge pairs.</small>
        </span>
        <span aria-hidden="true">⌄</span>
      </button>

      {expanded && (
        <section className="datagram-builder rtmp-builder reverse-builder" aria-labelledby="reverse-builder-heading">
          <div className="datagram-builder-heading">
            <div>
              <span className="datagram-builder-eyebrow">TWO BRIDGED TCP PATHS</span>
              <h3 id="reverse-builder-heading">TCP Reverse tunnel</h3>
              <p>The Client host makes outbound connections to the reachable Server. The Server's local user entry is joined to those reverse links through a reciprocal Bridge pair.</p>
            </div>
            <span className="datagram-builder-badge">REVERSE · TCP</span>
          </div>

          <div className="datagram-builder-note rtmp-tls-note" role="note">
            <ShieldAlert size={17} />
            <p>
              <strong>{peerCarrierMode === "tls" ? "TLS peer carrier:" : peerCarrierMode === "reality" ? "Reality V2 peer carrier:" : "Plain TCP security boundary:"}</strong>{" "}
              {peerCarrierMode === "tls"
                ? "The peer link uses TlsClient/TlsServer. TlsClient certificate verification is enabled, so the Client verifies the Server against the WaterWall build's CA bundle and the configured SNI. This authenticates the Server to the Client, not the Client to the Server; keep the IPv4 allowlist and reverse handshake. The Manager only writes the Server certificate/key file paths into its config, never the private-key contents. Certificate validity and SAN coverage still need exact-Core testing."
                : peerCarrierMode === "reality"
                  ? "RealityClient uses WaterWall Reality V2 with verified TLS and a freshly generated shared Reality password. The Server's RealityServer sends ordinary/failed visitors to a separate TcpConnector for the selected public cover site on TCP 443; authenticated Reality traffic continues to ReverseServer. The visitor target is not the reverse peer address. This is not mTLS. Both endpoints must run a compatible Reality V2 Core build; exact installed-build support is not established by static validation."
                  : "Plain TCP does not encrypt peer traffic. The reverse secret only transforms the reverse-link handshake; it is not encryption or cryptographic peer authentication. Use this mode only on a trusted/private network with suitable host/network controls."}
              {muxEnabled && " Mux only combines multiple reverse child streams over shared parent transport connections; it does not encrypt or authenticate the peer. Keep TLS or Reality enabled for cryptographic transport protection."}
              {" "}The Manager does not change firewall rules.
            </p>
          </div>

          <div className="datagram-builder-note" role="note">
            <ShieldCheck size={17} />
            <p>A fresh high-entropy shared reverse handshake value is generated for each validation and embedded in both downloaded files. The value is not displayed in this panel. Keep both files private and deploy them only to their corresponding hosts.</p>
          </div>

          <div className="datagram-builder-fields">
            <label className="datagram-builder-field">
              <span>Reachable Server address (peer)</span>
              <input value={peerAddress} onChange={(event) => { setPeerAddress(event.target.value); clearValidation(); }}
                placeholder="gateway.example.net" autoComplete="off" />
              <small>Address the Client can dial to reach the Server's reverse-peer listener. Host/IP only, no scheme or port.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server reverse-peer TCP port</span>
              <input type="number" min={1} max={65535} value={peerPort}
                onChange={(event) => { setPeerPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Used by the Client TcpConnector and Server TcpListener bound to 0.0.0.0.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Peer carrier protection</span>
              <select value={peerCarrierMode} onChange={(event) => {
                setPeerCarrierMode(event.target.value as "tls" | "reality" | "plain");
                clearValidation();
              }}>
                <option value="tls">TLS with Server certificate verification (recommended)</option>
                <option value="reality">Reality V2 · verified TLS cover + shared password</option>
                <option value="plain">Plain TCP · trusted/private network only</option>
              </select>
              <small>
                {peerCarrierMode === "reality"
                  ? "RealityClient is placed after ReverseClient. RealityServer keeps the direct ReverseServer protected branch and has a separate visitor-site destination."
                  : "TLS keeps the required Bridge/Reverse adjacency intact: it is placed after ReverseClient and before ReverseServer."}
              </small>
            </label>
            <label className="datagram-builder-field">
              <span>
                <input
                  type="checkbox"
                  checked={muxEnabled}
                  onChange={(event) => { setMuxEnabled(event.target.checked); clearValidation(); }}
                />{" "}
                Multiplex Reverse links with MuxClient / MuxServer
              </span>
              <small>Mux lets multiple logical Reverse links share fewer outer TCP connections. It is not encryption; TLS or Reality remains responsible for protecting the peer transport.</small>
            </label>
            {muxEnabled && <>
              <label className="datagram-builder-field">
                <span>Mux parent rotation mode</span>
                <select value={muxMode} onChange={(event) => {
                  setMuxMode(event.target.value as "timer" | "counter" | "fixed-connections-count");
                  clearValidation();
                }}>
                  <option value="counter">Counter · rotate after a set number of child streams</option>
                  <option value="timer">Timer · rotate by parent connection age</option>
                  <option value="fixed-connections-count">Fixed pool · keep a set number per worker</option>
                </select>
                <small>The rotation mode is a Client-side policy. MuxServer does not need a matching mode.</small>
              </label>
              {muxMode === "counter" && <label className="datagram-builder-field">
                <span>Mux child streams per parent connection</span>
                <input type="number" min={1} max={2147483647} value={muxConnectionCapacity}
                  onChange={(event) => { setMuxConnectionCapacity(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
                <small>Counter mode closes a parent to new children after this many opened logical streams. Default: 128.</small>
              </label>}
              {muxMode === "timer" && <label className="datagram-builder-field">
                <span>Mux parent rotation interval (milliseconds)</span>
                <input type="number" min={61} max={2147483647} value={muxConnectionDurationMs}
                  onChange={(event) => { setMuxConnectionDurationMs(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
                <small>Timer mode stops attaching new child streams after this parent age. Minimum: 61 ms.</small>
              </label>}
              {muxMode === "fixed-connections-count" && <label className="datagram-builder-field">
                <span>Mux parent connections per worker</span>
                <input type="number" min={1} max={2147483647} value={muxPerWorkerConnectionsCount}
                  onChange={(event) => { setMuxPerWorkerConnectionsCount(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
                <small>The total selectable pool grows with the configured WaterWall worker count. Default: 2 per worker.</small>
              </label>}
            </>}
            {(peerCarrierMode === "tls" || peerCarrierMode === "reality") && <>
              <label className="datagram-builder-field">
                <span>{peerCarrierMode === "reality" ? "Reality cover-site DNS name (SNI)" : "Server TLS name (SNI)"}</span>
                <input value={peerSni} onChange={(event) => { setPeerSni(event.target.value); clearValidation(); }}
                  placeholder="www.example.net" autoComplete="off" />
                <small>{peerCarrierMode === "reality"
                  ? "A real public TLS website used as RealityServer's separate visitor destination. The Server must be able to reach it on TCP 443; it must not resolve back to this Manager's reverse-peer listener."
                  : "DNS name covered by the Server certificate SAN. The Client uses it for SNI and certificate verification."}</small>
              </label>
              {peerCarrierMode === "tls" && <>
                <label className="datagram-builder-field">
                  <span>Server certificate-chain PEM path</span>
                  <input value={serverCertFile} onChange={(event) => { setServerCertFile(event.target.value); clearValidation(); }}
                    placeholder="/etc/waterwall/fullchain.pem" autoComplete="off" />
                  <small>Path on the Server host. The certificate file itself is not uploaded or copied.</small>
                </label>
                <label className="datagram-builder-field">
                  <span>Server private-key PEM path</span>
                  <input value={serverKeyFile} onChange={(event) => { setServerKeyFile(event.target.value); clearValidation(); }}
                    placeholder="/etc/waterwall/privkey.pem" autoComplete="off" />
                  <small>Path on the Server host. Only this path enters the downloaded config; the private-key file stays on that host.</small>
                </label>
              </>}
            </>}
            <label className="datagram-builder-field">
              <span>Client public IPv4 / CIDR allowlist</span>
              <input value={peerWhitelistInput} onChange={(event) => { setPeerWhitelistInput(event.target.value); clearValidation(); }}
                placeholder="198.51.100.20/32" autoComplete="off" />
              <small>Public egress IP of the Client host, as seen by the Server. A bare IPv4 address is treated as /32.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server user-entry bind address</span>
              <select value={userBindAddress} onChange={(event) => {
                setUserBindAddress(event.target.value as "127.0.0.1" | "0.0.0.0");
                clearValidation();
              }}>
                <option value="127.0.0.1">127.0.0.1 · localhost only (recommended)</option>
                <option value="0.0.0.0">0.0.0.0 · all interfaces</option>
              </select>
              <small>Where users/apps connect on the Server side. This setting does not open a firewall port.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server user-entry TCP port</span>
              <input type="number" min={1} max={65535} value={userPort}
                onChange={(event) => { setUserPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Local user-facing entry. It must differ from the reverse-peer listener port.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Client-side local service address</span>
              <input value={localServiceAddress} onChange={(event) => { setLocalServiceAddress(event.target.value); clearValidation(); }}
                placeholder="127.0.0.1" autoComplete="off" />
              <small>Service reached from the Client host after the reverse link is paired; default is loopback.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Client-side local service TCP port</span>
              <input type="number" min={1} max={65535} value={localServicePort}
                onChange={(event) => { setLocalServicePort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>ReverseServer activation prefix minimum (bytes)</span>
              <input type="number" min={4} max={65536} value={activationMinSize}
                onChange={(event) => { setActivationMinSize(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Default: 64. Includes the four-byte activation header.</small>
            </label>
            <label className="datagram-builder-field">
              <span>ReverseServer activation prefix maximum (bytes)</span>
              <input type="number" min={4} max={65536} value={activationMaxSize}
                onChange={(event) => { setActivationMaxSize(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Default: 1024. Must be at least the minimum.</small>
            </label>
          </div>

          {userBindAddress === "0.0.0.0" && (
            <div className="datagram-builder-note rtmp-plain-warning" role="alert">
              <ShieldAlert size={17} />
              <p><strong>Public listener selected.</strong> The Server user-entry listener will bind to every network interface. Anyone able to reach it may submit connections; use only when the application/service and your host/network access controls are ready.</p>
            </div>
          )}

          <div className="datagram-builder-checks">
            <strong>Generated topology</strong>
            <span>Client: Bridge(local service) ↔ Bridge(reverse) → ReverseClient → {muxEnabled ? "MuxClient → " : ""}{peerCarrierMode === "tls" ? "TlsClient → " : peerCarrierMode === "reality" ? "RealityClient → " : ""}TcpConnector</span>
            <span>Server: peer TcpListener → {peerCarrierMode === "tls" ? "TlsServer → " : peerCarrierMode === "reality" ? "RealityServer → " : ""}{muxEnabled ? "MuxServer → " : ""}ReverseServer → Bridge(reverse) ↔ Bridge(users) ← user TcpListener</span>
            {muxEnabled && <span>Client: ReverseClient → MuxClient ({muxMode}) → shared {peerCarrierMode === "tls" ? "TLS" : peerCarrierMode === "reality" ? "Reality" : "TCP"} parent transport</span>}
            {muxEnabled && <span>Server: peer transport → MuxServer → ReverseServer → Bridge; MuxServer responds to Client keepalive probes.</span>}
            {peerCarrierMode === "reality" && <span>Separate Reality visitor branch: RealityServer.destination → TcpConnector({peerSni || "cover-site"}, 443)</span>}
            <span>ReverseClient and ReverseServer share the 640-byte reverse handshake setting. The optional ReverseClient minimum-unused setting is omitted so WaterWall uses its worker-derived default.</span>
          </div>

          <div className="datagram-builder-actions">
            <button type="button" className="modular-primary" onClick={() => void validateAndGenerate()} disabled={busy}>
              <ShieldCheck size={15} /> {busy ? "Validating both reverse endpoints…" : "Validate and generate both configs"}
            </button>
          </div>
          {error && <div className="modular-error" role="alert"><XCircle size={16} />{error}</div>}

          {report && generated && (
            <div className="datagram-builder-result">
              <InstalledCoreCapabilityNotice validation={report} />
              <div className={report.valid ? "datagram-builder-result-state success" : "datagram-builder-result-state failed"}>
                {report.valid ? <CheckCircle2 size={17} /> : <XCircle size={17} />}
                <strong>{report.valid ? "Both Reverse endpoint graphs are valid" : "Reverse graph pair needs correction"}</strong>
              </div>
              <p>{report.message ?? "The Manager checked both endpoint graphs, Bridge relationships and the declared node pairs."} This is static schema, graph and pair validation—not an installed-Core test or end-to-end connectivity check.</p>
              {pairChecks.length > 0 && <div className="datagram-builder-checks">
                <strong>Reverse compatibility checks</strong>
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
              <div className="datagram-builder-actions">
                <button type="button" className="modular-secondary"
                  onClick={() => downloadConfig("waterwall-reverse-client.json", generated.client)} disabled={!report.valid}>
                  <Download size={15} /> Download Client config
                </button>
                <button type="button" className="modular-secondary"
                  onClick={() => downloadConfig("waterwall-reverse-server.json", generated.server)} disabled={!report.valid}>
                  <Download size={15} /> Download Server config
                </button>
              </div>
              <p className="datagram-builder-security-footnote">These files contain the shared reverse handshake value{peerCarrierMode === "reality" ? " and the shared Reality password" : ""}. Store them privately and do not paste either config into public chats or issue trackers. {peerCarrierMode === "tls" ? "TLS verifies the Server to the Client when its certificate chain and SNI validate; it does not configure client-certificate authentication." : peerCarrierMode === "reality" ? "Reality V2 uses the same generated Reality password on both endpoints; the Client verifies the visitor TLS certificate for the selected SNI." : "Plain TCP provides no peer-link encryption."}</p>
            </div>
          )}
          <TemplateEndpointTransferPanel apiFetch={apiFetch} templateName={"TCP Reverse tunnel"} generated={generated} valid={report?.valid ?? false} />
        </section>
      )}
    </section>
  );
}
