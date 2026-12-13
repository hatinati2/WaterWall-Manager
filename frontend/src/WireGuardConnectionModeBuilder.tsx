import { useState } from "react";
import { CheckCircle2, Download, RefreshCw, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { InstalledCoreCapabilityNotice } from "./InstalledCoreCapabilityNotice";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type ConfigNode = {
  name: string;
  type: string;
  settings: Record<string, unknown>;
  next?: string;
};
type EndpointConfig = { name: string; nodes: ConfigNode[] };
type UserDatabase = {
  users: Array<{
    id: number;
    name: string;
    password: string;
    "wireguard-allowed-ips": string;
    limit: { ips: number };
  }>;
};
type GeneratedArtifacts = {
  client: EndpointConfig;
  server: EndpointConfig;
  users: UserDatabase;
  keyVerification: "browser" | "operator";
};
type ValidationIssue = { path: string; message: string };
type GraphReport = {
  valid: boolean;
  errors?: ValidationIssue[];
  warnings?: ValidationIssue[];
  detail?: string;
  capability_report?: Record<string, unknown>;
};

const REDACTED_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const REDACTED_AUTH_SECRET = "redacted-control-secret";
const X25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const SHA256_INITIAL = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

type Ipv4Cidr = { address: string; prefix: number; network: number; broadcast: number };

function encodeBase64(value: Uint8Array): string {
  let binary = "";
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary);
}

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

function randomSecret(): string {
  const bytes = new Uint8Array(32);
  if (!globalThis.crypto?.getRandomValues) return "";
  try {
    globalThis.crypto.getRandomValues(bytes);
    return "wwg-" + encodeBase64(bytes).replace(/=/g, "").replaceAll("+", "-").replaceAll("/", "_");
  } catch {
    return "";
  }
}

function rotateRight(value: number, amount: number): number {
  return (value >>> amount) | (value << (32 - amount));
}

/**
 * WaterWall connection mode defines the Client private-key input as the raw
 * SHA-256 digest of the account password, Base64-encoded. This implementation
 * is kept local so the HTTP-only panel does not depend on WebCrypto availability.
 */
function sha256(input: Uint8Array): Uint8Array {
  const bitLength = input.length * 8;
  const paddedLength = Math.ceil((input.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLength);
  padded.set(input);
  padded[input.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLength - 8, Math.floor(bitLength / 0x100000000), false);
  view.setUint32(paddedLength - 4, bitLength >>> 0, false);

  const state = new Uint32Array(SHA256_INITIAL);
  const words = new Uint32Array(64);
  for (let offset = 0; offset < paddedLength; offset += 64) {
    for (let index = 0; index < 16; index += 1) {
      words[index] = view.getUint32(offset + index * 4, false);
    }
    for (let index = 16; index < 64; index += 1) {
      const x = words[index - 15];
      const y = words[index - 2];
      const sigma0 = rotateRight(x, 7) ^ rotateRight(x, 18) ^ (x >>> 3);
      const sigma1 = rotateRight(y, 17) ^ rotateRight(y, 19) ^ (y >>> 10);
      words[index] = (words[index - 16] + sigma0 + words[index - 7] + sigma1) >>> 0;
    }

    let a = state[0];
    let b = state[1];
    let c = state[2];
    let d = state[3];
    let e = state[4];
    let f = state[5];
    let g = state[6];
    let h = state[7];

    for (let index = 0; index < 64; index += 1) {
      const sum1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
      const choose = (e & f) ^ (~e & g);
      const temp1 = (h + sum1 + choose + SHA256_K[index] + words[index]) >>> 0;
      const sum0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (sum0 + majority) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    state[0] = (state[0] + a) >>> 0;
    state[1] = (state[1] + b) >>> 0;
    state[2] = (state[2] + c) >>> 0;
    state[3] = (state[3] + d) >>> 0;
    state[4] = (state[4] + e) >>> 0;
    state[5] = (state[5] + f) >>> 0;
    state[6] = (state[6] + g) >>> 0;
    state[7] = (state[7] + h) >>> 0;
  }

  const digest = new Uint8Array(32);
  const digestView = new DataView(digest.buffer);
  for (let index = 0; index < state.length; index += 1) {
    digestView.setUint32(index * 4, state[index], false);
  }
  return digest;
}

function accountPasswordPrivateKey(password: string): string {
  return encodeBase64(sha256(new TextEncoder().encode(password)));
}

async function deriveX25519Public(privateKeyBase64: string): Promise<string | null> {
  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) return null;
  const privateBytes = decodeWireGuardKey(privateKeyBase64);
  if (!privateBytes) throw new Error("The Server private key must be canonical Base64 of exactly 32 bytes.");
  try {
    const pkcs8 = new Uint8Array(X25519_PKCS8_PREFIX.length + privateBytes.length);
    pkcs8.set(X25519_PKCS8_PREFIX);
    pkcs8.set(privateBytes, X25519_PKCS8_PREFIX.length);
    const algorithm = { name: "X25519" } as AlgorithmIdentifier;
    const privateKey = await globalThis.crypto.subtle.importKey("pkcs8", pkcs8, algorithm, false, ["deriveBits"]);
    const basePoint = new Uint8Array(32);
    basePoint[0] = 9;
    const publicBasePoint = await globalThis.crypto.subtle.importKey("raw", basePoint, algorithm, false, []);
    const publicBytes = await globalThis.crypto.subtle.deriveBits(
      { name: "X25519", public: publicBasePoint } as AlgorithmIdentifier,
      privateKey,
      256,
    );
    return encodeBase64(new Uint8Array(publicBytes));
  } catch {
    return null;
  }
}

function parseIpv4Cidr(value: string, hostWithoutPrefix = false): Ipv4Cidr | null {
  const parts = value.trim().split("/");
  if (parts.length > 2 || (!hostWithoutPrefix && parts.length !== 2)
    || !/^(\d{1,3}\.){3}\d{1,3}$/.test(parts[0])) return null;
  const octets = parts[0].split(".").map(Number);
  if (octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  const prefix = parts.length === 1 ? 32 : Number(parts[1]);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const number = octets.reduce((result, part) => ((result << 8) | part) >>> 0, 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (number & mask) >>> 0;
  const inverse = (~mask) >>> 0;
  return { address: octets.join("."), prefix, network, broadcast: (network | inverse) >>> 0 };
}

function contains(cidr: Ipv4Cidr, address: string): boolean {
  const host = parseIpv4Cidr(address, true);
  return Boolean(host && host.network >= cidr.network && host.network <= cidr.broadcast);
}

function validHost(value: string): boolean {
  const host = value.trim();
  return Boolean(host) && host.length <= 253 && !host.includes("://")
    && !/[\s/?#@:]/.test(host) && /^[A-Za-z0-9.-]+$/.test(host)
    && !host.startsWith(".") && !host.endsWith(".");
}

function validPort(value: number): boolean {
  return Number.isInteger(value) && value >= 1 && value <= 65535;
}

function validInterfaceName(value: string): boolean {
  return /^[A-Za-z0-9_.-]{1,15}$/.test(value.trim());
}

function downloadJson(fileName: string, value: unknown): void {
  const blob = new Blob([JSON.stringify(value, null, 2) + "\n"], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function redactClientConfig(config: EndpointConfig): EndpointConfig {
  const copy = JSON.parse(JSON.stringify(config)) as EndpointConfig;
  const wireguard = copy.nodes.find((node) => node.type === "WireGuardClient");
  if (wireguard) wireguard.settings.privatekey = REDACTED_KEY;
  return copy;
}

function redactServerConfig(config: EndpointConfig): EndpointConfig {
  const copy = JSON.parse(JSON.stringify(config)) as EndpointConfig;
  for (const node of copy.nodes) {
    if (node.type === "WireGuardServer") node.settings.privatekey = REDACTED_KEY;
    if (node.type === "AuthenticationClient") node.settings.secret = REDACTED_AUTH_SECRET;
    if (node.type === "AuthenticationServer") {
      const authClients = node.settings["auth-clients"];
      if (Array.isArray(authClients)) {
        node.settings["auth-clients"] = authClients.map((entry) => {
          if (!entry || typeof entry !== "object" || Array.isArray(entry)) return entry;
          return { ...(entry as Record<string, unknown>), secret: REDACTED_AUTH_SECRET };
        });
      }
    }
  }
  return copy;
}

function makeConfigs(input: {
  serverAddress: string;
  serverPort: number;
  clientDeviceName: string;
  clientTunAddress: string;
  clientAllowedIps: string;
  accountName: string;
  accountPassword: string;
  accountAllowedIps: string;
  serverPrivateKey: string;
  serverPublicKey: string;
  authClientNodeName: string;
  authClientName: string;
  authClientSecret: string;
  mtu: number;
  keepalive: number;
}): { client: EndpointConfig; server: EndpointConfig; users: UserDatabase } {
  const clientPrivateKey = accountPasswordPrivateKey(input.accountPassword);
  const client: EndpointConfig = {
    name: "wireguard-connection-client",
    nodes: [
      {
        name: "tun",
        type: "TunDevice",
        settings: {
          "device-name": input.clientDeviceName.trim(),
          "device-ip": input.clientTunAddress.trim(),
          "device-mtu": input.mtu,
          gso: false,
          "route-table": "off",
          "system-route": false,
        },
        next: "vpn",
      },
      {
        name: "vpn",
        type: "WireGuardClient",
        settings: {
          privatekey: clientPrivateKey,
          mtu: input.mtu,
          peers: [
            {
              publickey: input.serverPublicKey.trim(),
              endpoint: input.serverAddress.trim() + ":" + input.serverPort,
              allowedips: input.clientAllowedIps.trim(),
              persistentkeepalive: input.keepalive,
            },
          ],
        },
        next: "udp",
      },
      {
        name: "udp",
        type: "UdpConnector",
        settings: { address: "dest_context->address", port: "dest_context->port" },
      },
    ],
  };

  const server: EndpointConfig = {
    name: "wireguard-connection-server",
    nodes: [
      {
        name: "udp",
        type: "UdpListener",
        settings: { address: "0.0.0.0", port: input.serverPort },
        next: "vpn",
      },
      {
        name: "vpn",
        type: "WireGuardServer",
        settings: {
          privatekey: input.serverPrivateKey.trim(),
          mode: "connection",
          "auth-client-node-name": input.authClientNodeName,
          mtu: input.mtu,
        },
        next: "inner",
      },
      {
        name: "inner",
        type: "TcpUdpConnector",
        settings: { address: "dest_context->address", port: "dest_context->port" },
      },
      {
        name: input.authClientNodeName,
        type: "AuthenticationClient",
        settings: { name: input.authClientName, secret: input.authClientSecret },
        next: "database",
      },
      {
        name: "database",
        type: "AuthenticationServer",
        settings: {
          "db-path": "wireguard-users.json",
          "file-save-rate-ms": 60000,
          "auth-clients": [
            {
              name: input.authClientName,
              secret: input.authClientSecret,
              "allow-user-pull": true,
              "allow-stats-push": true,
              "allow-user-write": false,
            },
          ],
        },
      },
    ],
  };

  const users: UserDatabase = {
    users: [
      {
        id: 71,
        name: input.accountName.trim(),
        password: input.accountPassword,
        "wireguard-allowed-ips": input.accountAllowedIps.trim(),
        limit: { ips: 1 },
      },
    ],
  };
  return { client, server, users };
}

export default function WireGuardConnectionModeBuilder({ apiFetch }: { apiFetch: ApiFetch }) {
  const [serverAddress, setServerAddress] = useState("");
  const [serverPort, setServerPort] = useState(51820);
  const [clientDeviceName, setClientDeviceName] = useState("ww-client");
  const [clientTunAddress, setClientTunAddress] = useState("10.50.0.5/24");
  const [clientAllowedIps, setClientAllowedIps] = useState("0.0.0.0/0");
  const [mtu, setMtu] = useState(1380);
  const [keepalive, setKeepalive] = useState(25);
  const [accountName, setAccountName] = useState("wireguard-user");
  const [accountPassword, setAccountPassword] = useState(() => randomSecret());
  const [accountAllowedIps, setAccountAllowedIps] = useState("10.50.0.4/30");
  const [serverPrivateKey, setServerPrivateKey] = useState("");
  const [serverPublicKey, setServerPublicKey] = useState("");
  const [operatorConfirmedKeys, setOperatorConfirmedKeys] = useState(false);
  const [authClientNodeName] = useState("accounts");
  const [authClientName] = useState("edge");
  const [authClientSecret, setAuthClientSecret] = useState(() => randomSecret());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [generated, setGenerated] = useState<GeneratedArtifacts | null>(null);
  const [report, setReport] = useState<{
    errors: ValidationIssue[];
    warnings: ValidationIssue[];
    capability_reports: GraphReport[];
  } | null>(null);

  function clearValidation() {
    setGenerated(null);
    setReport(null);
    setError("");
  }

  async function validateAndGenerate() {
    clearValidation();
    if (!validHost(serverAddress)) {
      setError("Enter the Server's reachable hostname or IPv4 address without a URL scheme or port.");
      return;
    }
    if (!validPort(serverPort)) {
      setError("The Server UDP port must be a whole number from 1 through 65535.");
      return;
    }
    if (!validInterfaceName(clientDeviceName)) {
      setError("The Client TUN interface name must contain 1–15 letters, digits, dot, underscore or hyphen.");
      return;
    }
    const clientTun = parseIpv4Cidr(clientTunAddress);
    const accountRange = parseIpv4Cidr(accountAllowedIps);
    if (!clientTun || clientTun.prefix === 0 || !accountRange || accountRange.prefix === 0) {
      setError("Enter a valid IPv4 TUN address and a non-default IPv4 account CIDR.");
      return;
    }
    if (!contains(accountRange, clientTun.address)) {
      setError("The account wireguard-allowed-ips CIDR must include the Client TUN IPv4 address.");
      return;
    }
    const destinations = clientAllowedIps.split(",").map((item) => item.trim()).filter(Boolean);
    const parsedDestinations = destinations.map((item) => parseIpv4Cidr(item));
    if (destinations.length < 1 || destinations.length > 16 || parsedDestinations.some((item) => item === null)) {
      setError("Client remote AllowedIPs must contain 1–16 valid IPv4 CIDRs separated by commas.");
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
    if (!accountName.trim() || accountName.length > 64 || /[\u0000-\u001f\u007f]/.test(accountName)) {
      setError("Enter an account name of 1–64 characters without control characters.");
      return;
    }
    const passwordBytes = new TextEncoder().encode(accountPassword);
    if (passwordBytes.length < 16 || passwordBytes.length > 128) {
      setError("The account password must contain at least 16 UTF-8 bytes and no more than 128.");
      return;
    }
    if (new TextEncoder().encode(authClientSecret).length < 32 || new TextEncoder().encode(authClientSecret).length > 256) {
      setError("Generate a strong AuthenticationClient control secret before continuing.");
      return;
    }
    const serverPrivateBytes = decodeWireGuardKey(serverPrivateKey);
    const serverPublicBytes = decodeWireGuardKey(serverPublicKey);
    if (!serverPrivateBytes || !serverPublicBytes) {
      setError("Enter the Server WireGuard private/public keypair as canonical Base64 of 32 bytes each.");
      return;
    }

    setBusy(true);
    try {
      let keyVerification: "browser" | "operator" = "operator";
      const derivedServerPublic = await deriveX25519Public(serverPrivateKey);
      if (derivedServerPublic !== null) {
        if (derivedServerPublic !== serverPublicKey.trim()) {
          throw new Error("The supplied Server public key does not match its private key.");
        }
        keyVerification = "browser";
      } else if (!operatorConfirmedKeys) {
        throw new Error("This browser context cannot verify X25519. Verify the Server private/public pair with trusted local WireGuard tooling, then confirm below.");
      }

      const candidate = makeConfigs({
        serverAddress,
        serverPort,
        clientDeviceName,
        clientTunAddress,
        clientAllowedIps: destinations.join(","),
        accountName,
        accountPassword,
        accountAllowedIps,
        serverPrivateKey,
        serverPublicKey,
        authClientNodeName,
        authClientName,
        authClientSecret,
        mtu,
        keepalive,
      });

      const [clientResponse, serverResponse] = await Promise.all([
        apiFetch("/api/validate/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(redactClientConfig(candidate.client)),
        }),
        apiFetch("/api/validate/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(redactServerConfig(candidate.server)),
        }),
      ]);
      const [clientReport, serverReport] = await Promise.all([
        clientResponse.json() as Promise<GraphReport>,
        serverResponse.json() as Promise<GraphReport>,
      ]);
      if (!clientResponse.ok || !serverResponse.ok) {
        throw new Error(clientReport.detail ?? serverReport.detail ?? "WireGuard connection-mode graph validation is unavailable.");
      }
      if (typeof clientReport.valid !== "boolean" || typeof serverReport.valid !== "boolean") {
        throw new Error("The Manager graph validator returned an unexpected response.");
      }
      const errors = [
        ...(clientReport.errors ?? []).map((item) => ({ ...item, path: "Client: " + item.path })),
        ...(serverReport.errors ?? []).map((item) => ({ ...item, path: "Server: " + item.path })),
      ];
      const warnings = [
        ...(clientReport.warnings ?? []).map((item) => ({ ...item, path: "Client: " + item.path })),
        ...(serverReport.warnings ?? []).map((item) => ({ ...item, path: "Server: " + item.path })),
      ];
      if (!clientReport.valid || !serverReport.valid || errors.length > 0) {
        setReport({ errors, warnings, capability_reports: [clientReport, serverReport] });
        throw new Error("One or both WireGuard connection-mode graphs need correction.");
      }
      setGenerated({ ...candidate, keyVerification });
      setReport({ errors, warnings, capability_reports: [clientReport, serverReport] });
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The WireGuard connection-mode artifacts could not be generated.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="datagram-builder wireguard-connection-builder" aria-labelledby="wireguard-connection-heading">
      <div className="datagram-builder-heading">
        <div>
          <span className="datagram-builder-eyebrow">ACCOUNT-BACKED IPv4 CONNECTION MODE</span>
          <h3 id="wireguard-connection-heading">WireGuard connection mode</h3>
          <p>Generate a Client TUN endpoint, an account-backed Server exit, and a separate one-account AuthenticationServer database file. This is not static-peer packet mode.</p>
        </div>
        <span className="datagram-builder-badge">WIREGUARD · CONNECTION</span>
      </div>

      <div className="datagram-builder-note" role="note">
        <ShieldAlert size={17} />
        <p>
          <strong>Traffic and topology boundary:</strong> this mode serves unfragmented IPv4 TCP and UDP flows only. It does not carry ICMP, IPv6, or fragmented packets. The Server has no TUN interface and needs no IP forwarding or NAT for this path. Its account service is an in-process AuthenticationClient → AuthenticationServer control chain, separate from the UDP data path. The generated AuthenticationServer uses a new, dedicated relative database filename; do not overwrite or merge it into an existing user database without checking account IDs and non-overlapping WireGuard ranges.
        </p>
      </div>
      <div className="datagram-builder-note" role="note">
        <ShieldCheck size={17} />
        <p>
          <strong>Credential handling:</strong> WaterWall derives the Client WireGuard private-key input as Base64(SHA-256(account password)). The password is placed in the downloaded users database as plaintext; the derived Client key is placed in the Client config. The Server private key and the AuthenticationClient control secret are in the Server config. The Manager API receives only redacted configs; it does not receive the account password, Client derived key, Server private key, or control secret. Protect all three downloads as secrets.
        </p>
      </div>
      <div className="datagram-builder-note" role="note">
        <ShieldAlert size={17} />
        <p>
          <strong>Host and HTTP boundary:</strong> this builder only validates and downloads JSON. It does not write Core files, create the users database, start services, open UDP ports, alter firewall rules or install routes. The Client still uses a Linux TUN device; review the existing TunDevice startup rp_filter behavior before any separately authorized activation. The panel remains HTTP-only and does not encrypt browser traffic; use it only over a trusted private network path.
        </p>
      </div>

      <div className="datagram-builder-fields">
        <label className="datagram-builder-field">
          <span>Server hostname or IPv4 address</span>
          <input value={serverAddress} onChange={(event) => { setServerAddress(event.target.value); clearValidation(); }}
            placeholder="server.example.com" autoComplete="off" />
          <small>Outer WireGuard UDP address that the Client can reach.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Server UDP port</span>
          <input type="number" min={1} max={65535} value={serverPort}
            onChange={(event) => { setServerPort(event.target.value === "" ? 0 : Number(event.target.value)); clearValidation(); }} />
        </label>
        <label className="datagram-builder-field">
          <span>Client TUN interface name</span>
          <input value={clientDeviceName} onChange={(event) => { setClientDeviceName(event.target.value); clearValidation(); }} />
        </label>
        <label className="datagram-builder-field">
          <span>Client TUN IPv4 address / CIDR</span>
          <input value={clientTunAddress} onChange={(event) => { setClientTunAddress(event.target.value); clearValidation(); }} />
          <small>The address must belong to the account's wireguard-allowed-ips range below.</small>
        </label>
        <label className="datagram-builder-field">
          <span>Client remote AllowedIPs (IPv4 destinations)</span>
          <input value={clientAllowedIps} onChange={(event) => { setClientAllowedIps(event.target.value); clearValidation(); }} />
          <small>Comma-separated remote destinations. 0.0.0.0/0 sends all IPv4 destinations into this WireGuard peer; no OS route is installed by this builder.</small>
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
        </label>
      </div>

      <div className="datagram-builder-fields">
        <label className="datagram-builder-field">
          <span>Account name</span>
          <input value={accountName} onChange={(event) => { setAccountName(event.target.value); clearValidation(); }} />
        </label>
        <label className="datagram-builder-field">
          <span>Account password (stored in the Server users database)</span>
          <input type="password" autoComplete="new-password" value={accountPassword}
            onChange={(event) => { setAccountPassword(event.target.value); clearValidation(); }} />
          <small>At least 16 UTF-8 bytes. The Client private-key input is derived locally as Base64(SHA-256(password)).</small>
          <button type="button" className="modular-secondary" onClick={() => { setAccountPassword(randomSecret()); clearValidation(); }}>
            <RefreshCw size={14} /> Generate a new account password
          </button>
        </label>
        <label className="datagram-builder-field">
          <span>Account wireguard-allowed-ips IPv4 CIDR</span>
          <input value={accountAllowedIps} onChange={(event) => { setAccountAllowedIps(event.target.value); clearValidation(); }} />
          <small>This account-owned source range must include the Client TUN address and must not overlap another account in the same database.</small>
        </label>
      </div>

      <div className="datagram-builder-fields">
        <label className="datagram-builder-field">
          <span>Server WireGuard private key (Base64)</span>
          <input type="password" autoComplete="off" value={serverPrivateKey}
            onChange={(event) => { setServerPrivateKey(event.target.value); setOperatorConfirmedKeys(false); clearValidation(); }} />
        </label>
        <label className="datagram-builder-field">
          <span>Server WireGuard public key (Base64)</span>
          <input type="text" autoComplete="off" value={serverPublicKey}
            onChange={(event) => { setServerPublicKey(event.target.value); setOperatorConfirmedKeys(false); clearValidation(); }} />
          <small>This public key is placed in the Client peer. It must match the Server private key.</small>
        </label>
        <label className="datagram-builder-field">
          <span>AuthenticationClient control credential name</span>
          <input value="edge" readOnly />
          <small>The same name is used in AuthenticationServer auth-clients.</small>
        </label>
        <label className="datagram-builder-field">
          <span>AuthenticationClient control secret</span>
          <input type="password" value={authClientSecret} onChange={(event) => { setAuthClientSecret(event.target.value); clearValidation(); }} autoComplete="off" maxLength={256} />
          <small>Generated in this browser and matched in both control nodes. If browser random generation is unavailable, enter at least 32 random UTF-8 bytes (maximum 256). It is not a traffic-user password.</small>
          <button type="button" className="modular-secondary" onClick={() => { setAuthClientSecret(randomSecret()); clearValidation(); }}>
            <RefreshCw size={14} /> Regenerate control secret
          </button>
        </label>
      </div>

      <label className="datagram-builder-field">
        <span>
          <input type="checkbox" checked={operatorConfirmedKeys}
            onChange={(event) => { setOperatorConfirmedKeys(event.target.checked); clearValidation(); }} />
          I have independently verified that the Server public key matches its private key using trusted local WireGuard tooling (required when browser X25519 is unavailable).
        </span>
      </label>

      <div className="datagram-builder-actions">
        <button type="button" className="modular-primary" onClick={() => void validateAndGenerate()} disabled={busy}>
          <ShieldCheck size={15} /> {busy ? "Validating redacted Client and Server graphs…" : "Validate and generate connection-mode files"}
        </button>
      </div>

      {error && <div className="modular-error" role="alert"><XCircle size={16} />{error}</div>}

      {report && (
        <>
          {report.warnings.length > 0 && <div className="modular-issues warning">
            <h4>Validation warnings</h4>
            {report.warnings.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
          </div>}
          {report.errors.length > 0 && <div className="modular-issues">
            <h4>Validation errors</h4>
            {report.errors.map((issue, index) => <div key={issue.path + index}><code>{issue.path}</code><span>{issue.message}</span></div>)}
          </div>}
        </>
      )}

      {generated && (
        <div className="datagram-builder-result">
          <InstalledCoreCapabilityNotice validation={report?.capability_reports ?? []} />
          <div className="datagram-builder-result-state success">
            <CheckCircle2 size={17} />
            <strong>Client graph and account-backed Server graph passed schema/graph validation</strong>
          </div>
          <p>
            The account password was hashed in this browser to create the Client key. {generated.keyVerification === "browser"
              ? "The Server private/public key relationship was verified locally with browser X25519."
              : "The Server private/public key relationship was attested by the operator and was not cryptographically re-derived in this browser."}
          </p>
          <div className="datagram-builder-note" role="note">
            <ShieldAlert size={16} />
            <p>
              The Server config contains the Server private key and a control-plane secret. The users database contains the account password in plaintext. The Client config contains the password-derived WireGuard key. Do not store these files in public repositories, tickets, screenshots or unprotected shared folders.
            </p>
          </div>
          <details className="wireguard-config-preview">
            <summary>Show generated files (contain credentials and keys)</summary>
            <div className="datagram-builder-previews">
              <label className="datagram-builder-preview">
                <span>Client config</span>
                <textarea readOnly rows={14} value={JSON.stringify(generated.client, null, 2)} />
              </label>
              <label className="datagram-builder-preview">
                <span>Server config</span>
                <textarea readOnly rows={18} value={JSON.stringify(generated.server, null, 2)} />
              </label>
              <label className="datagram-builder-preview">
                <span>Server account database</span>
                <textarea readOnly rows={10} value={JSON.stringify(generated.users, null, 2)} />
              </label>
            </div>
          </details>
          <div className="datagram-builder-actions">
            <button type="button" className="modular-secondary"
              onClick={() => downloadJson("waterwall-wireguard-connection-client.json", generated.client)}>
              <Download size={15} /> Download Client config
            </button>
            <button type="button" className="modular-secondary"
              onClick={() => downloadJson("waterwall-wireguard-connection-server.json", generated.server)}>
              <Download size={15} /> Download Server config
            </button>
            <button type="button" className="modular-secondary"
              onClick={() => downloadJson("wireguard-users.json", generated.users)}>
              <Download size={15} /> Download Server users.json
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
