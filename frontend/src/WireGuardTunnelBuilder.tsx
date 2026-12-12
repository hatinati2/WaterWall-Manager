import { useState } from "react";
import { CheckCircle2, Download, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";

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
};
type GeneratedConfigs = { client: EndpointConfig; server: EndpointConfig };
type BuilderReport = {
  valid: boolean;
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
  keyVerification: "browser" | "operator";
};
type Cidr = { address: string; prefix: number; network: number; broadcast: number };

const REDACTED_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const X25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

function decodeWireGuardKey(value: string): Uint8Array | null {
  const normalized = value.trim();
  if (!/^[A-Za-z0-9+/]{43}=$/.test(normalized)) return null;
  try {
    const binary = atob(normalized);
    if (binary.length !== 32) return null;
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch {
    return null;
  }
}

function encodeBase64(value: Uint8Array): string {
  let binary = "";
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function parseIpv4Cidr(value: string): Cidr | null {
  const parts = value.trim().split("/");
  if (parts.length > 2 || !/^(\d{1,3}\.){3}\d{1,3}$/.test(parts[0])) return null;
  const octets = parts[0].split(".").map(Number);
  if (octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  const prefix = parts.length === 1 ? 32 : Number(parts[1]);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const number = octets.reduce((result, part) => ((result << 8) | part) >>> 0, 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (number & mask) >>> 0;
  const inverse = (~mask) >>> 0;
  return { address: parts[0], prefix, network, broadcast: (network | inverse) >>> 0 };
}

function overlaps(left: Cidr, right: Cidr): boolean {
  return left.network <= right.broadcast && right.network <= left.broadcast;
}

function contains(cidr: Cidr, address: string): boolean {
  const host = parseIpv4Cidr(address);
  return Boolean(host && host.network >= cidr.network && host.network <= cidr.broadcast);
}

function validHost(value: string): boolean {
  const host = value.trim();
  return Boolean(host) && !host.includes("://") && !/[\s/?#@]/.test(host)
    && /^[A-Za-z0-9.-]+$/.test(host)
    && host.length <= 253;
}

function validPort(value: number): boolean {
  return Number.isInteger(value) && value >= 1 && value <= 65535;
}

function safeInterfaceName(value: string): boolean {
  return /^[A-Za-z0-9_.-]{1,15}$/.test(value.trim());
}

async function deriveX25519Public(privateKeyBase64: string): Promise<string | null> {
  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) return null;
  const privateBytes = decodeWireGuardKey(privateKeyBase64);
  if (!privateBytes) throw new Error("A WireGuard private key is not canonical Base64 of 32 bytes.");
  try {
    const pkcs8 = new Uint8Array(X25519_PKCS8_PREFIX.length + privateBytes.length);
    pkcs8.set(X25519_PKCS8_PREFIX);
    pkcs8.set(privateBytes, X25519_PKCS8_PREFIX.length);
    const algorithm = { name: "X25519" } as AlgorithmIdentifier;
    const privateKey = await globalThis.crypto.subtle.importKey(
      "pkcs8", pkcs8, algorithm, false, ["deriveBits"],
    );
    const basePoint = new Uint8Array(32);
    basePoint[0] = 9;
    const publicBasePoint = await globalThis.crypto.subtle.importKey(
      "raw", basePoint, algorithm, false, [],
    );
    const publicBytes = await globalThis.crypto.subtle.deriveBits(
      { name: "X25519", public: publicBasePoint } as AlgorithmIdentifier,
      privateKey,
      256,
    );
    return encodeBase64(new Uint8Array(publicBytes));
  } catch {
    // Older or restricted browser implementations may not expose X25519.
    // In that case the operator must confirm the keypairs with local tooling.
    return null;
  }
}

function makeConfigs(input: {
  serverAddress: string;
  serverPort: number;
  clientDeviceName: string;
  serverDeviceName: string;
  clientTunIp: Cidr;
  serverTunIp: Cidr;
  clientAllowedIps: string;
  clientPrivateKey: string;
  clientPublicKey: string;
  serverPrivateKey: string;
  serverPublicKey: string;
  psk: string;
  usePsk: boolean;
  keepalive: number;
  mtu: number;
}): GeneratedConfigs {
  const clientPeer: Record<string, unknown> = {
    publickey: input.serverPublicKey,
    allowedips: input.clientAllowedIps,
    endpoint: input.serverAddress.trim() + ":" + input.serverPort,
    persistentkeepalive: input.keepalive,
  };
  const serverPeer: Record<string, unknown> = {
    publickey: input.clientPublicKey,
    allowedips: input.clientTunIp.address + "/32",
  };
  if (input.usePsk) {
    clientPeer.presharedkey = input.psk;
    serverPeer.presharedkey = input.psk;
  }
  return {
    client: {
      name: "wireguard-packet-client",
      nodes: [
        {
          name: "client-tun",
          type: "TunDevice",
          settings: {
            "device-name": input.clientDeviceName.trim(),
            "device-ip": input.clientTunIp.address + "/" + input.clientTunIp.prefix,
            "device-mtu": input.mtu,
            gso: false,
            "route-table": "off",
            "system-route": false,
          },
          next: "wireguard-client",
        },
        {
          name: "wireguard-client",
          type: "WireGuardClient",
          settings: {
            privatekey: input.clientPrivateKey.trim(),
            mtu: input.mtu,
            peers: [clientPeer],
          },
          next: "udp-carrier",
        },
        {
          name: "udp-carrier",
          type: "UdpConnector",
          settings: { address: input.serverAddress.trim(), port: input.serverPort },
        },
      ],
    },
    server: {
      name: "wireguard-packet-server",
      nodes: [
        {
          name: "udp-listener",
          type: "UdpListener",
          settings: { address: "0.0.0.0", port: input.serverPort },
          next: "wireguard-server",
        },
        {
          name: "wireguard-server",
          type: "WireGuardServer",
          settings: {
            mode: "packet",
            privatekey: input.serverPrivateKey.trim(),
            mtu: input.mtu,
            peers: [serverPeer],
          },
          next: "server-tun",
        },
        {
          name: "server-tun",
          type: "TunDevice",
          settings: {
            "device-name": input.serverDeviceName.trim(),
            "device-ip": input.serverTunIp.address + "/" + input.serverTunIp.prefix,
            "device-mtu": input.mtu,
            gso: false,
            "route-table": "off",
            "system-route": false,
          },
        },
      ],
    },
  };
}

function redactPrivateMaterial(config: EndpointConfig): EndpointConfig {
  const copy = JSON.parse(JSON.stringify(config)) as EndpointConfig;
  for (const node of copy.nodes) {
    if (node.type !== "WireGuardClient" && node.type !== "WireGuardServer") continue;
    node.settings.privatekey = REDACTED_KEY;
    const peers = node.settings.peers;
    if (Array.isArray(peers)) {
      node.settings.peers = peers.map((peer) => {
        if (!peer || typeof peer !== "object") return peer;
        const { presharedkey: _presharedkey, ...safePeer } = peer as Record<string, unknown>;
        return safePeer;
      });
    }
  }
  return copy;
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

export default function WireGuardTunnelBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [mode, setMode] = useState<"packet" | "connection">("packet");
  const [serverAddress, setServerAddress] = useState("");
  const [serverPort, setServerPort] = useState(51820);
  const [clientDeviceName, setClientDeviceName] = useState("ww-client");
  const [serverDeviceName, setServerDeviceName] = useState("ww-server");
  const [clientTunAddress, setClientTunAddress] = useState("10.77.0.2/24");
  const [serverTunAddress, setServerTunAddress] = useState("10.77.0.1/24");
  const [clientAllowedIps, setClientAllowedIps] = useState("10.80.0.0/24");
  const [clientPrivateKey, setClientPrivateKey] = useState("");
  const [clientPublicKey, setClientPublicKey] = useState("");
  const [serverPrivateKey, setServerPrivateKey] = useState("");
  const [serverPublicKey, setServerPublicKey] = useState("");
  const [usePsk, setUsePsk] = useState(false);
  const [psk, setPsk] = useState("");
  const [keepalive, setKeepalive] = useState(25);
  const [mtu, setMtu] = useState(1380);
  const [operatorConfirmedKeys, setOperatorConfirmedKeys] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [generated, setGenerated] = useState<GeneratedConfigs | null>(null);
  const [report, setReport] = useState<BuilderReport | null>(null);

  function clearValidation() {
    setGenerated(null);
    setReport(null);
    setError("");
  }

  async function validateAndGenerate() {
    clearValidation();
    if (!validHost(serverAddress)) {
      setError("Enter the Server hostname or IPv4 address without a URL scheme or port.");
      return;
    }
    if (!validPort(serverPort)) {
      setError("The Server UDP port must be an integer from 1 through 65535.");
      return;
    }
    if (!safeInterfaceName(clientDeviceName) || !safeInterfaceName(serverDeviceName)) {
      setError("Each TUN interface name must contain 1–15 letters, digits, dot, underscore or hyphen.");
      return;
    }
    const clientTun = parseIpv4Cidr(clientTunAddress);
    const serverTun = parseIpv4Cidr(serverTunAddress);
    if (!clientTun || !serverTun || clientTun.prefix === 0 || serverTun.prefix === 0) {
      setError("Enter valid IPv4 TUN addresses in CIDR form, for example 10.77.0.2/24.");
      return;
    }
    if (clientTun.address === serverTun.address
      || !contains(clientTun, serverTun.address)
      || !contains(serverTun, clientTun.address)) {
      setError("Client and Server TUN addresses must be different hosts in the same IPv4 subnet.");
      return;
    }
    const allowedCidrs = clientAllowedIps.split(",").map((item) => item.trim()).filter(Boolean);
    const parsedAllowed = allowedCidrs.map(parseIpv4Cidr);
    if (allowedCidrs.length < 1 || allowedCidrs.length > 16 || parsedAllowed.some((item) => item === null)) {
      setError("Client AllowedIPs must contain 1–16 valid IPv4 CIDRs separated by commas.");
      return;
    }
    const remoteRanges = parsedAllowed as Cidr[];
    if (remoteRanges.some((item, index) => remoteRanges.slice(index + 1).some((other) => overlaps(item, other)))) {
      setError("Client AllowedIPs contains overlapping IPv4 ranges. Make the destination ranges distinct.");
      return;
    }
    if (mtu < 68 || mtu > 65535 || !Number.isInteger(mtu)) {
      setError("MTU must be a whole number from 68 through 65535.");
      return;
    }
    if (keepalive < 0 || keepalive > 65535 || !Number.isInteger(keepalive)) {
      setError("Persistent keepalive must be a whole number from 0 through 65535 seconds.");
      return;
    }
    const clientPrivateBytes = decodeWireGuardKey(clientPrivateKey);
    const clientPublicBytes = decodeWireGuardKey(clientPublicKey);
    const serverPrivateBytes = decodeWireGuardKey(serverPrivateKey);
    const serverPublicBytes = decodeWireGuardKey(serverPublicKey);
    if (!clientPrivateBytes || !clientPublicBytes || !serverPrivateBytes || !serverPublicBytes) {
      setError("Both endpoints need private and public WireGuard keys, each canonical Base64 of exactly 32 bytes.");
      return;
    }
    if (usePsk && !decodeWireGuardKey(psk)) {
      setError("The optional shared preshared key must be canonical Base64 of exactly 32 bytes.");
      return;
    }

    setBusy(true);
    try {
      let keyVerification: "browser" | "operator" = "operator";
      const [derivedClientPublic, derivedServerPublic] = await Promise.all([
        deriveX25519Public(clientPrivateKey),
        deriveX25519Public(serverPrivateKey),
      ]);
      if (derivedClientPublic !== null && derivedServerPublic !== null) {
        if (derivedClientPublic !== clientPublicKey.trim()
          || derivedServerPublic !== serverPublicKey.trim()) {
          throw new Error("A supplied WireGuard public key does not match its private key. Check the local keypair before continuing.");
        }
        keyVerification = "browser";
      } else if (!operatorConfirmedKeys) {
        throw new Error("This HTTP/browser context cannot verify X25519 keypairs. Verify both private/public pairs with trusted local WireGuard tooling, then tick the confirmation box.");
      }

      const candidate = makeConfigs({
        serverAddress,
        serverPort,
        clientDeviceName,
        serverDeviceName,
        clientTunIp: clientTun,
        serverTunIp: serverTun,
        clientAllowedIps: remoteRanges.map((item) => item.address + "/" + item.prefix).join(","),
        clientPrivateKey,
        clientPublicKey,
        serverPrivateKey,
        serverPublicKey,
        psk,
        usePsk,
        keepalive,
        mtu,
      });

      const [clientResponse, serverResponse] = await Promise.all([
        apiFetch("/api/validate/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(redactPrivateMaterial(candidate.client)),
        }),
        apiFetch("/api/validate/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(redactPrivateMaterial(candidate.server)),
        }),
      ]);
      const [clientReport, serverReport] = await Promise.all([
        clientResponse.json() as Promise<GraphReport & { detail?: string }>,
        serverResponse.json() as Promise<GraphReport & { detail?: string }>,
      ]);
      if (!clientResponse.ok || !serverResponse.ok) {
        throw new Error(clientReport.detail ?? serverReport.detail ?? "WireGuard graph validation is unavailable.");
      }
      if (typeof clientReport.valid !== "boolean" || typeof serverReport.valid !== "boolean") {
        throw new Error("The graph validator returned an unexpected response.");
      }
      const errors = [
        ...(clientReport.errors ?? []).map((item) => ({ ...item, path: "Client: " + item.path })),
        ...(serverReport.errors ?? []).map((item) => ({ ...item, path: "Server: " + item.path })),
      ];
      const warnings = [
        ...(clientReport.warnings ?? []).map((item) => ({ ...item, path: "Client: " + item.path })),
        ...(serverReport.warnings ?? []).map((item) => ({ ...item, path: "Server: " + item.path })),
      ];
      setGenerated(candidate);
      setReport({
        valid: clientReport.valid && serverReport.valid && errors.length === 0,
        errors,
        warnings,
        keyVerification,
      });
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The WireGuard endpoint configs could not be validated.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="datagram-builder wireguard-builder" aria-labelledby="wireguard-builder-heading">
      <div className="datagram-builder-heading">
        <div>
          <span className="datagram-builder-eyebrow">GUIDED PACKET / NETWORK TUNNEL</span>
          <h3 id="wireguard-builder-heading">WireGuard tunnel</h3>
          <p>Build a matching WaterWall WireGuard packet-mode Client and Server configuration. This is a Layer-3 packet path, not a TCP stream chain.</p>
        </div>
        <span className="datagram-builder-badge">WIREGUARD · L3</span>
      </div>

      <div className="datagram-protocol-switch" role="group" aria-label="Choose WireGuard mode">
        <button type="button" className={mode === "packet" ? "selected" : ""}
          aria-pressed={mode === "packet"} onClick={() => { setMode("packet"); clearValidation(); }}>
          Packet mode (static peers)
        </button>
        <button type="button" className={mode === "connection" ? "selected" : ""}
          aria-pressed={mode === "connection"} onClick={() => { setMode("connection"); clearValidation(); }}>
          Connection mode (accounts)
        </button>
      </div>

      {mode === "connection" ? (
        <div className="datagram-builder-note" role="note">
          <ShieldAlert size={17} />
          <p>
            <strong>Account-backed mode is intentionally not generated by this guided template.</strong>{" "}
            WaterWall connection mode requires a separately configured AuthenticationClient connected to its AuthenticationServer, an existing account table and the documented password-derived WireGuard client identity. It rejects static peer lists and preshared keys; it is not the packet-mode static-peer design. Use the Advanced Graph Editor and the official account-backed example. This mode is not being approximated with an invented config.
          </p>
        </div>
      ) : (
        <>
          <div className="datagram-builder-note" role="note">
            <ShieldAlert size={17} />
            <p>
              <strong>Packet mode and host-side effects:</strong> this builder only validates and downloads JSON. It does not create TUN interfaces, write Core files, start services, add routes, change forwarding/NAT, or modify firewall rules. When a WaterWall Core is later started with a TunDevice config, Linux TunDevice startup changes <code>rp_filter</code> for all interfaces and the TUN interface; the schema notes this is not restored on stop. Review that behavior and all OS routing/forwarding requirements before any separately authorized activation.
            </p>
          </div>
          <div className="datagram-builder-note" role="note">
            <ShieldCheck size={17} />
            <p>
              <strong>Private-key handling:</strong> real private keys and the optional PSK remain in this browser and in the downloaded endpoint files. The Manager API receives redacted structural configs only; real private keys and the PSK are replaced/removed before validation. Public keys are not secret. Protect both downloaded JSON files as secrets.
            </p>
          </div>
          <div className="datagram-builder-note" role="note">
            <ShieldAlert size={17} />
            <p>
              <strong>HTTP panel warning:</strong> the existing panel remains HTTP-only and HTTP does not encrypt browser traffic. The API validator does not receive private key values, but the keys are entered into this page and included in downloads. Use the panel only through a trusted/private network path; a random URL path is not encryption. This template does not change the panel's HTTP access model.
            </p>
          </div>

          <div className="datagram-builder-fields">
            <label className="datagram-builder-field">
              <span>Server hostname or IPv4 address</span>
              <input value={serverAddress} onChange={(event) => { setServerAddress(event.target.value); clearValidation(); }}
                placeholder="server.example.com" autoComplete="off" />
              <small>Reachable UDP address used by the Client's UdpConnector.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Server UDP port</span>
              <input type="number" min={1} max={65535} value={serverPort}
                onChange={(event) => { setServerPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>Used by the Server UdpListener and Client peer endpoint.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Client TUN interface name</span>
              <input value={clientDeviceName} onChange={(event) => { setClientDeviceName(event.target.value); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>Client TUN IPv4 address / CIDR</span>
              <input value={clientTunAddress} onChange={(event) => { setClientTunAddress(event.target.value); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>Server TUN interface name</span>
              <input value={serverDeviceName} onChange={(event) => { setServerDeviceName(event.target.value); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>Server TUN IPv4 address / CIDR</span>
              <input value={serverTunAddress} onChange={(event) => { setServerTunAddress(event.target.value); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>Client AllowedIPs (remote IPv4 networks)</span>
              <input value={clientAllowedIps} onChange={(event) => { setClientAllowedIps(event.target.value); clearValidation(); }} />
              <small>Comma-separated destinations routed to this peer. The Server peer AllowedIPs is set to the Client TUN address /32.</small>
            </label>
            <label className="datagram-builder-field">
              <span>Inner WireGuard MTU</span>
              <input type="number" min={68} max={65535} value={mtu}
                onChange={(event) => { setMtu(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>Persistent keepalive (seconds)</span>
              <input type="number" min={0} max={65535} value={keepalive}
                onChange={(event) => { setKeepalive(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
              <small>0 disables keepalive. 25 seconds is a common NAT-friendly setting.</small>
            </label>
          </div>

          <div className="datagram-builder-fields">
            <label className="datagram-builder-field">
              <span>Client WireGuard private key (Base64)</span>
              <input type="password" autoComplete="off" value={clientPrivateKey}
                onChange={(event) => { setClientPrivateKey(event.target.value); setOperatorConfirmedKeys(false); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>Client WireGuard public key (Base64)</span>
              <input type="password" autoComplete="off" value={clientPublicKey}
                onChange={(event) => { setClientPublicKey(event.target.value); setOperatorConfirmedKeys(false); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>Server WireGuard private key (Base64)</span>
              <input type="password" autoComplete="off" value={serverPrivateKey}
                onChange={(event) => { setServerPrivateKey(event.target.value); setOperatorConfirmedKeys(false); clearValidation(); }} />
            </label>
            <label className="datagram-builder-field">
              <span>Server WireGuard public key (Base64)</span>
              <input type="password" autoComplete="off" value={serverPublicKey}
                onChange={(event) => { setServerPublicKey(event.target.value); setOperatorConfirmedKeys(false); clearValidation(); }} />
            </label>
          </div>
          <label className="datagram-builder-field">
            <span><input type="checkbox" checked={usePsk} onChange={(event) => { setUsePsk(event.target.checked); clearValidation(); }} /> Use an additional shared preshared key</span>
            <small>Optional. The same 32-byte Base64 key is placed on both static packet-mode peers. Leave disabled unless you have a reason to use it.</small>
          </label>
          {usePsk && (
            <label className="datagram-builder-field">
              <span>Shared WireGuard preshared key (Base64)</span>
              <input type="password" autoComplete="off" value={psk}
                onChange={(event) => { setPsk(event.target.value); clearValidation(); }} />
            </label>
          )}

          {(!globalThis.isSecureContext || !globalThis.crypto?.subtle) && (
            <div className="datagram-builder-note" role="note">
              <ShieldAlert size={17} />
              <p>
                <strong>Browser X25519 verification is unavailable in this HTTP context.</strong>{" "}
                Keep the existing HTTP panel unchanged. Generate each endpoint keypair with trusted local WireGuard tooling, enter the four Base64 values above, and confirm that each public key was derived from its corresponding private key. This panel will not send private keys to the Manager API.
              </p>
            </div>
          )}
          <label className="datagram-builder-field">
            <span>
              <input type="checkbox" checked={operatorConfirmedKeys}
                onChange={(event) => { setOperatorConfirmedKeys(event.target.checked); clearValidation(); }} />
              I have independently verified both private/public key pairs with trusted local tooling (required only when browser X25519 verification is unavailable).
            </span>
          </label>

          <div className="datagram-builder-actions">
            <button type="button" className="modular-primary" onClick={() => void validateAndGenerate()} disabled={busy}>
              <ShieldCheck size={15} /> {busy ? "Validating redacted endpoint graphs…" : "Validate and generate WireGuard configs"}
            </button>
          </div>
          {error && <div className="modular-error" role="alert"><XCircle size={16} />{error}</div>}

          {report && generated && (
            <div className="datagram-builder-result">
              <div className={report.valid ? "datagram-builder-result-state success" : "datagram-builder-result-state failed"}>
                {report.valid ? <CheckCircle2 size={17} /> : <XCircle size={17} />}
                <strong>{report.valid ? "Both WireGuard packet graphs passed structural validation" : "WireGuard packet configuration needs correction"}</strong>
              </div>
              <p>
                The Manager checked each endpoint's schema and graph using redacted structural configs. Real private keys and the optional PSK were not sent to the Manager API. {report.keyVerification === "browser"
                  ? "Both private/public key relationships were verified locally with browser X25519."
                  : "Private/public key relationships were confirmed by the operator and were not cryptographically re-derived in this browser."}
              </p>
              {report.warnings.length > 0 && <div className="modular-issues warning">
                <h4>Warnings</h4>
                {report.warnings.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
              </div>}
              {report.errors.length > 0 && <div className="modular-issues">
                <h4>Validation errors</h4>
                {report.errors.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
              </div>}
              <details className="wireguard-config-preview">
                <summary>Show endpoint config previews (contain private keys)</summary>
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
              </details>
              <div className="datagram-builder-actions">
                <button type="button" className="modular-secondary"
                  onClick={() => downloadConfig("waterwall-wireguard-client.json", generated.client)} disabled={!report.valid}>
                  <Download size={15} /> Download Client config
                </button>
                <button type="button" className="modular-secondary"
                  onClick={() => downloadConfig("waterwall-wireguard-server.json", generated.server)} disabled={!report.valid}>
                  <Download size={15} /> Download Server config
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}
