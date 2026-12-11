import { useCallback, useEffect, useMemo, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock3, Layers3, LoaderCircle, RefreshCw, Rocket, ShieldCheck, XCircle } from "lucide-react";

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;

type TunnelDraft = {
  tunnel_id: string;
  name: string;
  local_role: "client" | "server";
  status: "draft";
  client_node_count: number;
  server_node_count: number;
  design_sha256?: string;
  created_at: number;
  updated_at: number;
};

type PeerProfile = {
  profile_id: string;
  remote_manager_id: string;
  remote_agent_id: string;
  remote_role: "client" | "server";
  host: string;
  port: number;
  server_hostname: string;
  trust_mode: string;
};

type PreparedReceipt = {
  candidate_id?: string;
  generation_id?: string;
  local_role?: string;
  tunnel_count?: number;
  waterwall_version?: string;
  waterwall_binary_sha256?: string;
  manifest_sha256?: string;
  generation_sha256?: string;
  core_config_sha256?: string;
  expires_at?: number;
};

type DeploymentPeer = {
  peer_type: "local" | "remote";
  profile_id?: string | null;
  manager_id?: string | null;
  local_role: "client" | "server";
  state: string;
  commit_attempted?: boolean;
  rollback_state?: string | null;
  lifecycle?: Record<string, unknown>;
  receipt?: PreparedReceipt | null;
  error_code?: string | null;
};

type DeploymentRecord = {
  deployment_protocol_version: number;
  deployment_id: string;
  local_manager_id?: string;
  local_role: "client" | "server";
  state: string;
  phase?: string | null;
  manifest_sha256?: string | null;
  tunnel_count?: number;
  created_at?: number;
  expires_at?: number;
  activated_at?: number | null;
  failure_phase?: string | null;
  failure_code?: string | null;
  peers: DeploymentPeer[];
  pair_error?: string | null;
  cleanup_required?: boolean;
  commit_performed?: boolean;
  rollback_complete?: boolean | null;
  rollback_required?: boolean;
  runtime_validation_required?: boolean;
  runtime_validation_performed?: boolean;
  runtime_validation_scope?: string | null;
  note?: string | null;
};

type Resolution = {
  resolved: boolean;
  local_role: "client" | "server";
  manifest_sha256: string;
  generation_sha256: string;
  tunnel_count: number;
  tunnels: Array<{
    name: string;
    design_sha256: string;
    config_sha256: string;
    node_count: number;
  }>;
  core_files_written: boolean;
  core_service_changed: boolean;
  peer_contacted: boolean;
  runtime_validation_required: boolean;
  runtime_validation_performed: boolean;
};

const STORAGE_KEY = "wwm-last-multi-tunnel-v2-deployment";
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function secureUuidV4(): string {
  const cryptoApi = window.crypto;
  if (!cryptoApi || typeof cryptoApi.getRandomValues !== "function") {
    throw new Error("This browser does not provide a secure random generator. Open the Manager over HTTPS and retry.");
  }
  const bytes = cryptoApi.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join("-");
}

function responseError(payload: unknown, fallback: string): string {
  if (!payload || typeof payload !== "object") return fallback;
  const detail = (payload as { detail?: unknown }).detail;
  if (typeof detail === "string" && detail.trim()) return detail;
  if (detail && typeof detail === "object" && typeof (detail as { message?: unknown }).message === "string") {
    return (detail as { message: string }).message;
  }
  return fallback;
}

function formatTime(epoch?: number | null): string {
  return typeof epoch === "number" && Number.isFinite(epoch)
    ? new Date(epoch * 1000).toLocaleString()
    : "Not reported";
}

function shortId(value?: string | null): string {
  return value ? value.slice(0, 12) + "…" : "Not reported";
}

async function parseResponse<T>(response: Response): Promise<T> {
  return await response.json() as T;
}

function isDeploymentRecord(value: unknown): value is DeploymentRecord {
  return Boolean(
    value && typeof value === "object"
    && typeof (value as DeploymentRecord).deployment_id === "string"
    && typeof (value as DeploymentRecord).state === "string"
  );
}

export default function MultiTunnelDeployment({ apiFetch }: { apiFetch: ApiFetch }) {
  const [drafts, setDrafts] = useState<TunnelDraft[]>([]);
  const [profiles, setProfiles] = useState<PeerProfile[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [peerProfileId, setPeerProfileId] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState("");
  const [loadError, setLoadError] = useState("");
  const [actionError, setActionError] = useState("");
  const [message, setMessage] = useState("");
  const [resolution, setResolution] = useState<Resolution | null>(null);
  const [deployment, setDeployment] = useState<DeploymentRecord | null>(null);

  const selectedProfile = useMemo(
    () => profiles.find((item) => item.profile_id === peerProfileId) ?? null,
    [profiles, peerProfileId],
  );
  // The paired Manager advertises its own endpoint role. This Manager always
  // takes the complementary role; no second manual role choice is required.
  const localRole: "client" | "server" = selectedProfile
    ? selectedProfile.remote_role === "server" ? "client" : "server"
    : "client";
  const matchingProfiles = profiles;

  const eligibleDrafts = useMemo(
    () => drafts.filter((item) => item.local_role === localRole),
    [drafts, localRole],
  );
  const selectedDrafts = useMemo(
    () => selectedIds
      .map((id) => drafts.find((item) => item.tunnel_id === id))
      .filter((item): item is TunnelDraft => Boolean(item && item.local_role === localRole)),
    [drafts, localRole, selectedIds],
  );
  const fingerprintsAreUnique = new Set(selectedDrafts.map((item) => item.design_sha256)).size === selectedDrafts.length;
  const selectedHaveFingerprints = selectedDrafts.every((item) => /^[0-9a-f]{64}$/.test(item.design_sha256 ?? ""));
  const namesAreUnique = new Set(selectedDrafts.map((item) => item.name.trim().toLowerCase())).size === selectedDrafts.length;
  const canPrepare = selectedDrafts.length > 0
    && selectedDrafts.length <= 32
    && selectedDrafts.length === selectedIds.length
    && selectedHaveFingerprints
    && fingerprintsAreUnique
    && namesAreUnique
    && !loading
    && Boolean(matchingProfiles.find((item) => item.profile_id === peerProfileId))
    && !busy;
  const canStartNewPrepare = !deployment || [
    "prepare_failed", "cancelled", "cancelled_after_partial_prepare", "expired", "rolled_back",
  ].includes(deployment.state);

  const refreshInputs = useCallback(async () => {
    setLoading(true);
    setLoadError("");
    try {
      const [draftResponse, profileResponse] = await Promise.all([
        apiFetch("/api/tunnels"),
        apiFetch("/api/agents/outbound-peers"),
      ]);
      const [draftPayload, profilePayload] = await Promise.all([
        parseResponse<{ items?: TunnelDraft[]; detail?: unknown }>(draftResponse),
        parseResponse<{ profiles?: PeerProfile[]; detail?: unknown }>(profileResponse),
      ]);
      if (!draftResponse.ok) throw new Error(responseError(draftPayload, "Saved tunnel library could not be loaded."));
      if (!profileResponse.ok) throw new Error(responseError(profilePayload, "Paired Manager profiles could not be loaded."));
      const nextDrafts = Array.isArray(draftPayload.items) ? draftPayload.items : [];
      const nextProfiles = Array.isArray(profilePayload.profiles) ? profilePayload.profiles : [];
      setDrafts(nextDrafts);
      setProfiles(nextProfiles);
      setSelectedIds((current) => current.filter((id) => nextDrafts.some((item) => item.tunnel_id === id)));
      setPeerProfileId((current) => (
        nextProfiles.some((item) => item.profile_id === current)
          ? current
          : nextProfiles[0]?.profile_id ?? ""
      ));
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : "Multi-tunnel inputs are unavailable.");
    } finally {
      setLoading(false);
    }
  }, [apiFetch]);

  const refreshDeployment = useCallback(async (deploymentId: string) => {
    if (!UUID_PATTERN.test(deploymentId)) return;
    setBusy("status");
    setActionError("");
    try {
      const response = await apiFetch("/api/core/multi-tunnel/deployments/" + encodeURIComponent(deploymentId));
      const payload = await parseResponse<DeploymentRecord & { detail?: unknown }>(response);
      if (!response.ok || !isDeploymentRecord(payload) || payload.deployment_id !== deploymentId) {
        throw new Error(responseError(payload, "The saved multi-tunnel deployment status could not be verified."));
      }
      setDeployment(payload);
      if (payload.state === "active") {
        setMessage("Both endpoint Managers report active services and passed the configured TCP reachability checks.");
      } else if (payload.state === "rollback_required") {
        setActionError("Rollback is incomplete on at least one endpoint. Retry the exact saved generation rollback below.");
      } else if (payload.state === "rolled_back") {
        setMessage("The exact previous generations were restored. Both Manager-owned Core services remain stopped.");
      } else {
        setMessage("");
      }
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Saved deployment status is unavailable.");
    } finally {
      setBusy("");
    }
  }, [apiFetch]);

  useEffect(() => {
    void refreshInputs();
    let savedId = "";
    try {
      savedId = window.localStorage.getItem(STORAGE_KEY) ?? "";
    } catch {
      savedId = "";
    }
    if (UUID_PATTERN.test(savedId)) void refreshDeployment(savedId);
  }, [refreshInputs, refreshDeployment]);

  function toggleDraft(id: string, checked: boolean) {
    setSelectedIds((current) => {
      if (!checked) return current.filter((item) => item !== id);
      if (current.length >= 32 || current.includes(id)) return current;
      return [...current, id];
    });
    setResolution(null);
    setActionError("");
    setMessage("");
  }

  function changePeerProfile(nextProfileId: string) {
    setPeerProfileId(nextProfileId);
    setSelectedIds([]);
    setResolution(null);
    setActionError("");
    setMessage("");
  }

  async function resolveSelection(): Promise<Resolution> {
    if (selectedDrafts.length < 1 || selectedDrafts.length > 32) {
      throw new Error("Select between 1 and 32 saved designs for this endpoint role.");
    }
    if (!selectedHaveFingerprints) {
      throw new Error("One or more saved designs do not have a canonical fingerprint. Refresh the library and try again.");
    }
    if (!fingerprintsAreUnique) {
      throw new Error("Each tunnel in a generation must have a unique design fingerprint.");
    }
    if (!namesAreUnique) {
      throw new Error("Tunnel names must be unique, ignoring letter case, within one generation.");
    }
    const manifest = {
      manifest_version: 1,
      tunnels: selectedDrafts.map((item) => ({
        name: item.name,
        design_sha256: item.design_sha256,
      })),
    };
    const response = await apiFetch("/api/core/tunnels/resolve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ manifest, local_role: localRole }),
    });
    const payload = await parseResponse<Resolution & { detail?: unknown }>(response);
    if (!response.ok || payload.resolved !== true) {
      throw new Error(responseError(payload, "The selected designs could not be resolved on this Manager."));
    }
    return payload;
  }

  async function validateSelection() {
    setBusy("resolve");
    setActionError("");
    setMessage("");
    setResolution(null);
    try {
      const result = await resolveSelection();
      setResolution(result);
      setMessage("All selected designs resolve locally. No Core files were written, no service was changed and no peer was contacted.");
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Local manifest validation failed.");
    } finally {
      setBusy("");
    }
  }

  async function prepareBothEndpoints() {
    if (!canPrepare || !canStartNewPrepare) return;
    setBusy("prepare");
    setActionError("");
    setMessage("");
    setDeployment(null);
    setResolution(null);
    let deploymentId = "";
    try {
      const resolved = await resolveSelection();
      setResolution(resolved);
      deploymentId = secureUuidV4();
      try {
        window.localStorage.setItem(STORAGE_KEY, deploymentId);
      } catch {
        // The encrypted Manager-side recovery record remains authoritative.
      }
      const manifest = {
        manifest_version: 1,
        tunnels: selectedDrafts.map((item) => ({
          name: item.name,
          design_sha256: item.design_sha256,
        })),
      };
      const response = await apiFetch("/api/core/multi-tunnel/deployment/prepare", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          deployment_id: deploymentId,
          manifest,
          local_role: localRole,
          remote_profile_id: peerProfileId,
        }),
      });
      const payload = await parseResponse<DeploymentRecord & { detail?: unknown }>(response);
      if (isDeploymentRecord(payload) && payload.deployment_id === deploymentId) {
        setDeployment(payload);
        if (payload.state === "prepared") {
          setMessage("Both Manager endpoints prepared matching, hash-bound generations. No active Core files or services were changed.");
          setActionError("");
        } else {
          setActionError(responseError(payload, "Both endpoints did not reach the prepared state. Review the peer states before retrying."));
        }
      } else {
        throw new Error(responseError(payload, "The Manager returned an incomplete preparation result."));
      }
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Two-host preparation failed.");
      if (deploymentId) void refreshDeployment(deploymentId);
    } finally {
      setBusy("");
    }
  }

  async function deployPreparedGeneration() {
    if (!deployment || deployment.state !== "prepared" || busy) return;
    const confirmed = window.confirm(
      "LIVE CUTOVER WARNING\n\nDeploy will stop the two selected Manager-owned Core services, commit both exact generations, verify them, activate the Server first and then the Client, and run TCP reachability checks. This can interrupt existing service traffic. If any step fails, the coordinator will attempt exact-generation rollback. Continue only during an approved maintenance window."
    );
    if (!confirmed) return;
    setBusy("deploy");
    setActionError("");
    setMessage("");
    try {
      const response = await apiFetch(
        "/api/core/multi-tunnel/deployments/" + encodeURIComponent(deployment.deployment_id) + "/deploy",
        { method: "POST" },
      );
      const payload = await parseResponse<DeploymentRecord & { detail?: unknown }>(response);
      if (isDeploymentRecord(payload) && payload.deployment_id === deployment.deployment_id) {
        setDeployment(payload);
        if (payload.state === "active") {
          setMessage("Deployment completed. Server was activated before Client; both endpoints passed the configured TCP reachability checks. This is not an application-level Telegram test.");
          setActionError("");
        } else if (payload.state === "rollback_required") {
          setActionError("Deployment failed and at least one endpoint still requires exact-generation rollback. Use the recovery action below.");
        } else if (payload.state === "rolled_back") {
          setActionError("Deployment did not complete. The coordinator reports that both exact generations were rolled back; both services remain stopped.");
        } else {
          setActionError(responseError(payload, "Deployment did not reach the active state."));
        }
      } else {
        throw new Error(responseError(payload, "The Manager returned an incomplete deployment result."));
      }
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Live deployment failed.");
      void refreshDeployment(deployment.deployment_id);
    } finally {
      setBusy("");
    }
  }

  async function rollbackGeneration() {
    if (!deployment || busy) return;
    const confirmed = window.confirm(
      "Roll back only the exact generations recorded for this deployment on both Managers? The Manager-owned Core services will be stopped and left stopped after rollback."
    );
    if (!confirmed) return;
    setBusy("rollback");
    setActionError("");
    setMessage("");
    try {
      const response = await apiFetch(
        "/api/core/multi-tunnel/deployments/" + encodeURIComponent(deployment.deployment_id) + "/rollback",
        { method: "POST" },
      );
      const payload = await parseResponse<DeploymentRecord & { detail?: unknown }>(response);
      if (isDeploymentRecord(payload) && payload.deployment_id === deployment.deployment_id) {
        setDeployment(payload);
        if (payload.state === "rolled_back") {
          setMessage("Exact-generation rollback is confirmed on both endpoint Managers. Both Core services remain stopped.");
          setActionError("");
        } else {
          setActionError(responseError(payload, "Rollback remains incomplete. Retry after the remote Manager is reachable."));
        }
      } else {
        throw new Error(responseError(payload, "The Manager returned an incomplete rollback result."));
      }
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Exact-generation rollback failed.");
    } finally {
      setBusy("");
    }
  }

  async function cancelPreparedGeneration() {
    if (!deployment || busy || deployment.commit_performed) return;
    if (!window.confirm("Cancel only the two exact staged candidates for this deployment? No active Core generation will be changed.")) return;
    setBusy("cancel");
    setActionError("");
    setMessage("");
    try {
      const response = await apiFetch(
        "/api/core/multi-tunnel/deployments/" + encodeURIComponent(deployment.deployment_id) + "/cancel",
        { method: "POST" },
      );
      const payload = await parseResponse<DeploymentRecord & { detail?: unknown }>(response);
      if (isDeploymentRecord(payload) && payload.deployment_id === deployment.deployment_id) {
        setDeployment(payload);
        if (["cancelled", "cancelled_after_partial_prepare", "prepare_failed"].includes(payload.state)) {
          setMessage("Prepared candidates were cancelled or safely expired. No active Core configuration was changed.");
          setActionError("");
        } else {
          setActionError(responseError(payload, "Candidate cleanup is not yet confirmed on every endpoint."));
        }
      } else {
        throw new Error(responseError(payload, "The Manager returned an incomplete cancellation result."));
      }
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Candidate cancellation failed.");
    } finally {
      setBusy("");
    }
  }

  const canCancel = Boolean(
    deployment
    && !deployment.commit_performed
    && ["prepared", "cleanup_required", "cleanup_pending", "partial_outcome_unknown"].includes(deployment.state)
  );
  const canRollback = Boolean(deployment && ["active", "rollback_required", "rollback_in_progress"].includes(deployment.state));
  const canDeploy = deployment?.state === "prepared";

  return (
    <section className="multi-tunnel-deployment" aria-labelledby="multi-tunnel-deployment-title">
      <div className="multi-tunnel-heading">
        <div>
          <div className="multi-tunnel-eyebrow"><Layers3 size={14} /> PROTOCOL V2 · TWO MANAGERS</div>
          <h2 id="multi-tunnel-deployment-title">Multi-Tunnel Deployment</h2>
          <p>Prepare matching saved designs on both Managers, review both receipts, then explicitly confirm the live cutover.</p>
        </div>
        <button type="button" className="multi-tunnel-secondary" onClick={() => void refreshInputs()} disabled={loading || Boolean(busy)}>
          <RefreshCw size={14} className={loading ? "multi-tunnel-spin" : ""} /> Refresh inputs
        </button>
      </div>

      <div className="multi-tunnel-safety-note">
        <ShieldCheck size={18} />
        <div>
          <strong>Prepare is non-disruptive. Deploy is a live cutover.</strong>
          <p>Prepare only stages candidates and compares fingerprints. Deploy can stop both Manager-owned Core services. The existing Telegram tunnel is not changed by this panel unless an operator explicitly deploys a generation that replaces its Manager-owned configuration.</p>
        </div>
      </div>

      {loadError && <div className="multi-tunnel-alert error" role="alert"><XCircle size={16} />{loadError}</div>}

      <div className="multi-tunnel-setup">
        <div className="multi-tunnel-step-heading"><span>1</span><div><h3>Paired Manager and detected endpoint</h3><p>The opposite endpoint role is inferred from the secure pairing; it is no longer selected independently.</p></div></div>
        <div className="multi-tunnel-fields">
          <label>
            Detected role on this Manager
            <input value={selectedProfile ? localRole.toUpperCase() : "PAIR A MANAGER FIRST"} readOnly />
          </label>
          <label>
            Paired Manager
            {matchingProfiles.length <= 1 ? (
              <input
                value={selectedProfile ? selectedProfile.remote_role.toUpperCase() + " endpoint · " + shortId(selectedProfile.remote_manager_id) : "No paired Manager"}
                readOnly
                disabled
              />
            ) : (
              <select value={peerProfileId} onChange={(event) => changePeerProfile(event.target.value)} disabled={loading || Boolean(busy)}>
                <option value="">Select a paired Manager</option>
                {matchingProfiles.map((profile) => (
                  <option value={profile.profile_id} key={profile.profile_id}>
                    {profile.remote_role.toUpperCase()} · {shortId(profile.remote_manager_id)}
                  </option>
                ))}
              </select>
            )}
          </label>
        </div>
        {matchingProfiles.length === 0 && !loading && (
          <p className="multi-tunnel-inline-note">No opposite-role peer profile is available. Pair the two Managers, approve the Agent on the receiving Manager, and grant the required Client or Server deployment role before preparing.</p>
        )}
      </div>

      <div className="multi-tunnel-designs">
        <div className="multi-tunnel-step-heading"><span>2</span><div><h3>Select saved tunnel designs</h3><p>Choose 1–32 drafts assigned to this Manager's selected role. The other Manager must have the exact same names and design fingerprints saved locally.</p></div></div>
        {loading ? (
          <div className="multi-tunnel-empty"><LoaderCircle size={16} className="multi-tunnel-spin" /> Loading private design inventory…</div>
        ) : eligibleDrafts.length === 0 ? (
          <div className="multi-tunnel-empty">No saved drafts are assigned to the {localRole.toUpperCase()} role. Save a design in Advanced Graph Editor first.</div>
        ) : (
          <div className="multi-tunnel-draft-list">
            {eligibleDrafts.map((draft) => {
              const checked = selectedIds.includes(draft.tunnel_id);
              const fingerprintValid = /^[0-9a-f]{64}$/.test(draft.design_sha256 ?? "");
              return (
                <label className={"multi-tunnel-draft-row" + (checked ? " selected" : "")} key={draft.tunnel_id}>
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(event) => toggleDraft(draft.tunnel_id, event.target.checked)}
                    disabled={Boolean(busy) || (!checked && selectedIds.length >= 32)}
                  />
                  <span className="multi-tunnel-draft-main">
                    <strong>{draft.name}</strong>
                    <small>{draft.client_node_count + draft.server_node_count} nodes · updated {formatTime(draft.updated_at)}</small>
                    {fingerprintValid
                      ? <code>{draft.design_sha256}</code>
                      : <small className="multi-tunnel-warning-text">Fingerprint unavailable — refresh after updating this Manager.</small>}
                  </span>
                  <span className="multi-tunnel-role-tag">{draft.local_role.toUpperCase()}</span>
                </label>
              );
            })}
          </div>
        )}
        <div className="multi-tunnel-selection-footer">
          <span>{selectedDrafts.length} / 32 designs selected</span>
          <button type="button" className="multi-tunnel-secondary" onClick={() => { setSelectedIds([]); setResolution(null); }} disabled={selectedIds.length === 0 || Boolean(busy)}>Clear selection</button>
        </div>
        {selectedDrafts.length > 0 && !fingerprintsAreUnique && <p className="multi-tunnel-inline-note warning">Selected designs must have unique fingerprints within one generation.</p>}
        {selectedDrafts.length > 0 && !namesAreUnique && <p className="multi-tunnel-inline-note warning">Selected design names must be unique, ignoring letter case.</p>}
      </div>

      <div className="multi-tunnel-actions">
        <button type="button" className="multi-tunnel-secondary" onClick={() => void validateSelection()} disabled={!canPrepare || busy === "resolve"}>
          {busy === "resolve" ? <LoaderCircle size={15} className="multi-tunnel-spin" /> : <ShieldCheck size={15} />}
          {busy === "resolve" ? "Validating…" : "Validate local selection"}
        </button>
        <button type="button" className="multi-tunnel-primary" onClick={() => void prepareBothEndpoints()} disabled={!canPrepare || !canStartNewPrepare}>
          {busy === "prepare" ? <LoaderCircle size={15} className="multi-tunnel-spin" /> : <Layers3 size={15} />}
          {busy === "prepare" ? "Preparing both Managers…" : "Prepare both endpoints"}
        </button>
      </div>

      {resolution && (
        <div className="multi-tunnel-resolution" role="status">
          <div><CheckCircle2 size={16} /><strong>Local manifest resolved</strong><span>{resolution.tunnel_count} designs · {resolution.local_role.toUpperCase()} generation</span></div>
          <code>Manifest SHA-256 · {resolution.manifest_sha256}</code>
          <code>Generation SHA-256 · {resolution.generation_sha256}</code>
          <p>Read-only resolution only. No Core files written, no service changed, no peer contacted.</p>
        </div>
      )}

      {message && <div className="multi-tunnel-alert success" role="status"><CheckCircle2 size={16} />{message}</div>}
      {actionError && <div className="multi-tunnel-alert error" role="alert"><AlertTriangle size={16} />{actionError}</div>}

      {deployment && (
        <div className="multi-tunnel-deployment-report">
          <div className="multi-tunnel-report-heading">
            <div>
              <div className="multi-tunnel-eyebrow"><Clock3 size={13} /> DEPLOYMENT RECORD · V2</div>
              <h3>Deployment status: <span className={"multi-tunnel-state " + deployment.state}>{deployment.state.replaceAll("_", " ")}</span></h3>
              <p>Created {formatTime(deployment.created_at)} · {deployment.tunnel_count ?? deployment.peers?.[0]?.receipt?.tunnel_count ?? "?"} tunnels · role {deployment.local_role?.toUpperCase()}</p>
            </div>
            <button type="button" className="multi-tunnel-secondary" onClick={() => void refreshDeployment(deployment.deployment_id)} disabled={Boolean(busy)}>
              <RefreshCw size={14} className={busy === "status" ? "multi-tunnel-spin" : ""} /> Refresh status
            </button>
          </div>
          <div className="multi-tunnel-meta-grid">
            <div><span>Deployment ID</span><code>{deployment.deployment_id}</code></div>
            <div><span>Manifest SHA-256</span><code>{deployment.manifest_sha256 ?? "Not reported"}</code></div>
            <div><span>Phase</span><strong>{deployment.phase ?? "Not reported"}</strong></div>
            <div><span>Candidate expiry</span><strong>{formatTime(deployment.expires_at)}</strong></div>
          </div>
          {deployment.failure_phase && <p className="multi-tunnel-inline-note warning">Failure phase: {deployment.failure_phase} · {deployment.failure_code ?? "code not reported"}</p>}
          {deployment.pair_error && <p className="multi-tunnel-inline-note warning">Pair validation issue: {deployment.pair_error}</p>}
          <div className="multi-tunnel-peer-grid">
            {(deployment.peers ?? []).map((peer) => (
              <article className="multi-tunnel-peer-card" key={peer.peer_type + ":" + peer.local_role}>
                <div className="multi-tunnel-peer-heading">
                  <strong>{peer.local_role.toUpperCase()} endpoint</strong>
                  <span className={"multi-tunnel-state " + peer.state}>{(peer.state ?? "unknown").replaceAll("_", " ")}</span>
                </div>
                <small>{peer.peer_type === "local" ? "This Manager" : "Paired Manager"} · {shortId(peer.manager_id)}</small>
                {peer.receipt && (
                  <dl>
                    <div><dt>WaterWall Core</dt><dd>{peer.receipt.waterwall_version ?? "Not reported"}</dd></div>
                    <div><dt>Tunnels</dt><dd>{peer.receipt.tunnel_count ?? "Not reported"}</dd></div>
                    <div><dt>Candidate</dt><dd>{shortId(peer.receipt.candidate_id)}</dd></div>
                    <div><dt>Generation</dt><dd>{shortId(peer.receipt.generation_id)}</dd></div>
                    <div><dt>Binary SHA-256</dt><dd>{shortId(peer.receipt.waterwall_binary_sha256)}</dd></div>
                  </dl>
                )}
                {peer.rollback_state && <small>Rollback: {peer.rollback_state.replaceAll("_", " ")}</small>}
                {peer.error_code && <small className="multi-tunnel-warning-text">Error: {peer.error_code}</small>}
              </article>
            ))}
          </div>
          {canDeploy && (
            <div className="multi-tunnel-cutover-warning">
              <AlertTriangle size={18} />
              <div><strong>Both endpoints are prepared, not running.</strong><p>Deploy is the live cutover boundary. It commits both stopped generations, verifies them, activates Server before Client and then checks TCP reachability.</p></div>
            </div>
          )}
          {deployment.state === "active" && (
            <p className="multi-tunnel-inline-note warning">Health scope: {deployment.runtime_validation_scope ?? "Manager-owned Core service and TCP endpoint reachability only."} This does not prove Telegram or other application traffic works.</p>
          )}
          {(canDeploy || canCancel || canRollback) && (
            <div className="multi-tunnel-actions report-actions">
              {canDeploy && <button type="button" className="multi-tunnel-danger" onClick={() => void deployPreparedGeneration()} disabled={Boolean(busy)}>
                {busy === "deploy" ? <LoaderCircle size={15} className="multi-tunnel-spin" /> : <Rocket size={15} />} {busy === "deploy" ? "Deploying live generation…" : "Confirm live Deploy"}
              </button>}
              {canCancel && <button type="button" className="multi-tunnel-secondary" onClick={() => void cancelPreparedGeneration()} disabled={Boolean(busy)}>
                {busy === "cancel" ? <LoaderCircle size={15} className="multi-tunnel-spin" /> : <XCircle size={15} />} Cancel prepared candidates
              </button>}
              {canRollback && <button type="button" className="multi-tunnel-danger" onClick={() => void rollbackGeneration()} disabled={Boolean(busy)}>
                {busy === "rollback" ? <LoaderCircle size={15} className="multi-tunnel-spin" /> : <RefreshCw size={15} />} {deployment.state === "rollback_required" ? "Retry exact rollback" : "Rollback this generation"}
              </button>}
            </div>
          )}
          <p className="multi-tunnel-footnote">The public deployment record excludes one-time Prepare tokens. A prepared result is not proof of runtime health. A successful health phase checks the Manager-owned service and TCP listeners/connectors without sending application payloads.</p>
        </div>
      )}
    </section>
  );
}
