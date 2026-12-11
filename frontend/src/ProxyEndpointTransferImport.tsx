import { useState } from "react";
import { CheckCircle2, FileUp, Info, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type TransferInfo = {
  ready?: boolean;
  role: "client" | "server";
  protocol: string;
  listen_address: string;
  listen_port: number;
  expires_at: number;
  source_manager?: string;
  node_count?: number;
  message?: string;
};
type ImportResult = {
  imported: boolean;
  role: "client" | "server";
  protocol: string;
  config_id: string;
  node_count: number;
  runtime_validation_skipped: boolean;
  message: string;
};

export default function ProxyEndpointTransferImport({ apiFetch }: { apiFetch: ApiFetch }) {
  const [code, setCode] = useState("");
  const [info, setInfo] = useState<TransferInfo | null>(null);
  const [listenPort, setListenPort] = useState(1080);
  const [busy, setBusy] = useState<"inspect" | "import" | "">("");
  const [error, setError] = useState("");
  const [result, setResult] = useState<ImportResult | null>(null);

  function resetResult(nextCode: string) {
    setCode(nextCode);
    setInfo(null);
    setResult(null);
    setError("");
  }

  async function inspectCode() {
    setBusy("inspect");
    setInfo(null);
    setResult(null);
    setError("");
    try {
      const response = await apiFetch("/api/proxy-transfer/code/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: code.trim() }),
      });
      const payload = await response.json() as TransferInfo & { detail?: string };
      if (!response.ok || payload.ready !== true || !["client", "server"].includes(payload.role)) {
        throw new Error(payload.detail ?? "The source endpoint transfer is not available.");
      }
      setInfo(payload);
      setListenPort(payload.listen_port);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The transfer code could not be inspected.");
    } finally {
      setBusy("");
    }
  }

  async function importCode() {
    if (!info) return;
    setBusy("import");
    setError("");
    setResult(null);
    try {
      const response = await apiFetch("/api/proxy-transfer/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: code.trim(), listen_port: listenPort }),
      });
      const payload = await response.json() as ImportResult & { detail?: string; message?: string };
      if (!response.ok || payload.imported !== true) {
        throw new Error(payload.detail ?? payload.message ?? "The endpoint transfer could not be imported.");
      }
      setResult(payload);
      setCode("");
      setInfo(null);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The endpoint transfer could not be imported.");
    } finally {
      setBusy("");
    }
  }

  const expiredAt = info ? new Date(info.expires_at * 1000).toLocaleTimeString() : "";

  return (
    <section className="proxy-transfer-import" aria-label="Import endpoint from another Manager">
      <div className="proxy-transfer-import-heading">
        <div>
          <span className="datagram-builder-eyebrow">ONE-TIME ENDPOINT TRANSFER</span>
          <h3>Import from another Manager</h3>
          <p>Paste a Client or Server transfer code. This Manager retrieves only the selected endpoint over verified HTTPS.</p>
        </div>
        <span className="datagram-builder-badge">WWM-PROXY1</span>
      </div>
      <div className="proxy-transfer-warning">
        <ShieldAlert size={15} />
        <span>The source Manager must remain reachable through its public HTTPS address. Codes expire after up to 10 minutes and can be used once. Never share them publicly.</span>
      </div>
      <label className="datagram-builder-field">
        <span>One-time endpoint transfer code</span>
        <textarea
          aria-label="Paste one-time endpoint transfer code"
          rows={3}
          value={code}
          onChange={(event) => resetResult(event.target.value)}
          placeholder="WWM-PROXY1: paste the code from the other Manager"
          spellCheck={false}
          autoComplete="off"
        />
      </label>
      <div className="datagram-builder-actions">
        <button type="button" className="modular-primary" onClick={() => void inspectCode()} disabled={busy !== "" || !code.trim()}>
          <Info size={14} /> {busy === "inspect" ? "Checking source Manager…" : "Inspect one-time code"}
        </button>
      </div>
      {error && <div className="modular-error" role="alert"><XCircle size={15} />{error}</div>}
      {info && (
        <div className="proxy-transfer-preview">
          <div className="proxy-transfer-result-title">
            <CheckCircle2 size={16} />
            <strong>{info.role === "client" ? "Client endpoint" : "Server endpoint"} available</strong>
            <span>{info.protocol}</span>
          </div>
          <p>{info.node_count} nodes · source expires at {expiredAt}</p>
          <div className="proxy-transfer-meta">
            <span>Local listener on this Manager</span>
            <strong>{info.listen_address}:{info.listen_port}</strong>
          </div>
          <label className="datagram-builder-field">
            <span>Local WaterWall listener port on this Manager</span>
            <input
              type="number"
              min={info.role === "client" ? 1024 : 1}
              max={65535}
              value={listenPort}
              onChange={(event) => setListenPort(event.target.value === "" ? 0 : Number(event.target.value))}
            />
            <small>Only the selected endpoint's local listener port can be changed here. The other Manager's private service destination is not imported.</small>
          </label>
          <div className="datagram-builder-actions">
            <button
              type="button"
              className="modular-primary"
              onClick={() => void importCode()}
              disabled={busy !== "" || !Number.isInteger(listenPort) || listenPort < (info.role === "client" ? 1024 : 1) || listenPort > 65535}
            >
              <FileUp size={14} /> {busy === "import" ? "Redeeming and importing…" : "Redeem code & import this endpoint"}
            </button>
          </div>
          <p className="proxy-transfer-safe-note">The code is consumed only after local graph and listener-port checks pass. Import registers this Manager's selected endpoint but does not start WaterWall Core.</p>
        </div>
      )}
      {result && (
        <div className="proxy-transfer-import-success" role="status">
          <ShieldCheck size={17} />
          <div>
            <strong>{result.role === "client" ? "Client" : "Server"} endpoint imported successfully</strong>
            <p>{result.message} This import does not start or restart WaterWall Core; any current service state is left as-is.</p>
          </div>
        </div>
      )}
    </section>
  );
}
