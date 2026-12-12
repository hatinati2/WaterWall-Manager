import { useEffect, useState } from "react";
import { ArrowDownToLine, FileUp, LoaderCircle, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { saveRemoteExitDraft, type RemoteExitEndpointConfig, type RemoteExitGeneratedConfigs } from "./remoteExitDraft";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;
type ImportedEndpointDraft = {
  endpoint_id: string;
  name: string;
  local_role: "client";
  status: "draft";
  config: RemoteExitEndpointConfig;
};

function isEndpointConfig(value: unknown): value is RemoteExitEndpointConfig {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const candidate = value as Record<string, unknown>;
  return typeof candidate.name === "string"
    && Array.isArray(candidate.nodes)
    && candidate.nodes.every((node) => Boolean(
      node
      && typeof node === "object"
      && !Array.isArray(node)
      && typeof (node as Record<string, unknown>).name === "string"
      && typeof (node as Record<string, unknown>).type === "string",
    ));
}

function downloadClientConfig(name: string, config: RemoteExitEndpointConfig): void {
  const safeName = name.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40)
    || "endpoint";
  const blob = new Blob([JSON.stringify(config, null, 2) + "\n"], { type: "application/json" });
  const href = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = href;
  link.download = `waterwall-${safeName}-client.json`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}

export default function TemplateEndpointTransferPanel({
  apiFetch,
  templateName,
  generated,
  valid,
}: {
  apiFetch: ApiFetch;
  templateName: string;
  generated: RemoteExitGeneratedConfigs | null;
  valid: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [savedDraftId, setSavedDraftId] = useState("");
  const [generatedCode, setGeneratedCode] = useState("");
  const [importCode, setImportCode] = useState("");
  const [importedDraft, setImportedDraft] = useState<ImportedEndpointDraft | null>(null);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  useEffect(() => {
    setSavedDraftId("");
    setGeneratedCode("");
    setMessage("");
  }, [generated, templateName]);

  async function createClientCode() {
    if (!generated || !valid || busy) return;
    setBusy(true);
    setError("");
    setMessage("");
    setGeneratedCode("");
    try {
      let draftId = savedDraftId;
      if (!draftId) {
        const saved = await saveRemoteExitDraft(apiFetch, templateName, generated);
        draftId = saved.tunnel_id;
        setSavedDraftId(draftId);
      }
      const response = await apiFetch("/api/tunnel-bundle/template/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ draft_id: draftId }),
      });
      const payload = await response.json() as {
        code?: string;
        expires_in_seconds?: number;
        message?: string;
        security_note?: string;
        detail?: string;
      };
      if (!response.ok || typeof payload.code !== "string" || !payload.code.startsWith("WWM-TEMPLATE1:")) {
        throw new Error(payload.detail ?? "The Manager could not create a valid Client-only transfer code.");
      }
      setGeneratedCode(payload.code);
      setMessage(
        (payload.message ?? "A Client-only endpoint code was created.") +
        " Declared expiry window: " + String(payload.expires_in_seconds ?? 300) + " seconds. " +
        (payload.security_note ?? "Treat the code as a secret."),
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The Client-only transfer code could not be created.");
    } finally {
      setBusy(false);
    }
  }

  async function importClientCode() {
    if (!importCode.trim() || busy) return;
    setBusy(true);
    setError("");
    setMessage("");
    setImportedDraft(null);
    try {
      const response = await apiFetch("/api/tunnel-bundle/template/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: importCode }),
      });
      const payload = await response.json() as {
        imported?: boolean;
        endpoint_draft?: { endpoint_id?: string; name?: string; local_role?: string; status?: string };
        detail?: string;
        message?: string;
        security_note?: string;
      };
      const endpointId = payload.endpoint_draft?.endpoint_id;
      if (!response.ok || payload.imported !== true || typeof endpointId !== "string") {
        throw new Error(payload.detail ?? "The Client endpoint code was not accepted.");
      }
      setImportCode("");
      setMessage(
        (payload.message ?? "Only the Client endpoint was saved as a local draft.") +
        " No Core configuration or service was changed. " + (payload.security_note ?? ""),
      );
      const detailResponse = await apiFetch("/api/tunnel-endpoints/" + encodeURIComponent(endpointId));
      const detail = await detailResponse.json() as ImportedEndpointDraft & { detail?: string };
      if (
        !detailResponse.ok
        || detail.local_role !== "client"
        || detail.status !== "draft"
        || !isEndpointConfig(detail.config)
      ) {
        throw new Error(detail.detail ?? "The Client draft was saved, but its selected configuration could not be loaded.");
      }
      setImportedDraft(detail);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The Client endpoint code could not be imported.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="modular-save-draft template-endpoint-transfer" aria-label="Client-only endpoint transfer">
      <h4>Transfer only the Client endpoint</h4>
      <p>After the pair validator accepts both graphs, create a Client-only code here. The issuing Manager keeps the full pair in its private design library; only the Client graph is exported in the code.</p>
      <div className="datagram-builder-note" role="note">
        <ShieldAlert size={16} />
        <p>
          The code may contain Client-side passwords, private keys or shared credentials. Base64URL is not encryption. Its SHA-256 checksum is unsigned, so it does not authenticate the sender and a holder can change the payload or declared expiry. The five-minute window is not tamper-proof, and one-use tracking is per receiving Manager only. The HTTP-only panel transmits the code without HTTP encryption; transfer it only over a trusted private network path.
        </p>
      </div>
      <div className="modular-actions">
        <button type="button" className="modular-primary" onClick={() => void createClientCode()} disabled={!generated || !valid || busy}>
          {busy ? <LoaderCircle size={15} className="spin" /> : <ShieldCheck size={15} />}
          {busy ? "Creating Client-only code…" : generatedCode ? "Regenerate Client-only code" : "Create Client-only code"}
        </button>
      </div>
      <label className="advanced-graph-transfer-field">
        Generated WWM-TEMPLATE1 code
        <textarea readOnly value={generatedCode} rows={4} spellCheck={false} placeholder="Validate both endpoints, then create a Client-only code." />
      </label>
      <div className="advanced-graph-section-title">
        <div>
          <h4>Import a Client-only code</h4>
          <p>Import stores only a Client endpoint draft on this Manager. Review and download it before any separate Core registration or activation.</p>
        </div>
      </div>
      <label className="advanced-graph-transfer-field">
        WWM-TEMPLATE1 import code
        <textarea
          value={importCode}
          onChange={(event) => { setImportCode(event.target.value); setError(""); setMessage(""); }}
          rows={4}
          spellCheck={false}
          placeholder="WWM-TEMPLATE1:…"
          disabled={busy}
        />
      </label>
      <div className="modular-actions">
        <button type="button" className="modular-secondary" onClick={() => void importClientCode()} disabled={busy || !importCode.trim()}>
          {busy ? <LoaderCircle size={15} className="spin" /> : <FileUp size={15} />}
          {busy ? "Validating and importing…" : "Validate and import Client endpoint"}
        </button>
        {importedDraft && (
          <button type="button" className="modular-secondary" onClick={() => downloadClientConfig(importedDraft.name, importedDraft.config)}>
            <ArrowDownToLine size={15} /> Download imported Client config
          </button>
        )}
      </div>
      {importedDraft && (
        <p className="modular-message" role="status">
          Imported local Client draft: {importedDraft.name} ({importedDraft.config.nodes.length} nodes). The config is available for download; it has not been registered or activated.
        </p>
      )}
      {error && <p className="modular-error" role="alert"><XCircle size={15} /> {error}</p>}
      {message && <p className="modular-message" role="status">{message}</p>}
    </section>
  );
}
