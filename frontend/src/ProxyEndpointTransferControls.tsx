import { useState } from "react";
import { CheckCircle2, Copy, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type TransferResult = {
  code: string;
  role: "client" | "server";
  protocol: string;
  listen_address: string;
  listen_port: number;
  expires_at: number;
  security_note?: string;
};

export default function ProxyEndpointTransferControls({
  apiFetch,
  clientConfig,
  serverConfig,
  pairs,
}: {
  apiFetch: ApiFetch;
  clientConfig: unknown;
  serverConfig: unknown;
  pairs: unknown[];
}) {
  const [busyRole, setBusyRole] = useState<"client" | "server" | "">("");
  const [result, setResult] = useState<TransferResult | null>(null);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  async function createCode(role: "client" | "server") {
    setBusyRole(role);
    setResult(null);
    setError("");
    setCopied(false);
    try {
      const response = await apiFetch("/api/proxy-transfer/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_config: clientConfig,
          server_config: serverConfig,
          pairs,
          role,
        }),
      });
      const payload = await response.json() as TransferResult & { detail?: string };
      if (!response.ok || typeof payload.code !== "string" || !payload.code.startsWith("WWM-PROXY1:")) {
        throw new Error(payload.detail ?? "The one-time endpoint transfer code could not be created.");
      }
      setResult(payload);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The one-time endpoint transfer code could not be created.");
    } finally {
      setBusyRole("");
    }
  }

  async function copyCode() {
    if (!result?.code) return;
    try {
      await navigator.clipboard.writeText(result.code);
      setCopied(true);
      setError("");
    } catch {
      setError("Clipboard access is unavailable. Select the code and copy it manually.");
    }
  }

  return (
    <section className="proxy-transfer-card" aria-label="One-time endpoint transfer">
      <div className="proxy-transfer-heading">
        <div>
          <strong>Transfer one endpoint to the other Manager</strong>
          <p>Generate a separate one-time code for the Client or Server config. The code does not contain the config or its credentials.</p>
        </div>
        <span><ShieldCheck size={16} /> HTTPS · 10 min · one use</span>
      </div>
      <div className="datagram-builder-actions">
        <button type="button" className="modular-secondary" onClick={() => void createCode("client")} disabled={busyRole !== ""}>
          <ShieldCheck size={14} /> {busyRole === "client" ? "Creating Client code…" : "Create Client transfer code"}
        </button>
        <button type="button" className="modular-secondary" onClick={() => void createCode("server")} disabled={busyRole !== ""}>
          <ShieldCheck size={14} /> {busyRole === "server" ? "Creating Server code…" : "Create Server transfer code"}
        </button>
      </div>
      {error && <div className="modular-error" role="alert"><XCircle size={15} />{error}</div>}
      {result && (
        <div className="proxy-transfer-result" role="status">
          <div className="proxy-transfer-result-title">
            <CheckCircle2 size={16} />
            <strong>{result.role === "client" ? "Client" : "Server"} transfer code ready</strong>
            <span>{result.protocol}</span>
          </div>
          <p>
            This code expires at {new Date(result.expires_at * 1000).toLocaleTimeString()} and can be redeemed once.
            Keep the source Manager reachable over HTTPS until the other Manager imports it.
          </p>
          <textarea aria-label="One-time endpoint transfer code" readOnly rows={3} value={result.code} spellCheck={false} />
          <div className="datagram-builder-actions">
            <button type="button" className="modular-secondary" onClick={() => void copyCode()}>
              <Copy size={14} /> {copied ? "Copied" : "Copy one-time code"}
            </button>
          </div>
          <div className="proxy-transfer-warning">
            <ShieldAlert size={15} />
            <span>The code is a temporary bearer credential. Anyone who obtains it may redeem the selected endpoint once. Send it privately; do not paste it into public chats or tickets.</span>
          </div>
          <p className="proxy-transfer-safe-note">{result.security_note}</p>
        </div>
      )}
    </section>
  );
}
