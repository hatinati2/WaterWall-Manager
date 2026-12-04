import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Download, Play, RefreshCw, RotateCw, Server, ShieldCheck, Square } from "lucide-react";

type CoreStatus = {
  installed: boolean;
  ownership: "manager_owned" | "not_installed";
  architecture: string;
  version: string | null;
  install_path: string | null;
  service: {
    unit: string;
    load_state: string;
    active_state: string;
    sub_state: string;
    enabled: boolean;
    config_ready: boolean;
    config_id: string | null;
    config_role: "client" | "server" | null;
    previous_config_available: boolean;
    previous_config_role: "client" | "server" | null;
    restart_required: boolean;
    main_pid_available: boolean;
  };
  message?: string;
};

type CoreLogs = {
  available: boolean;
  lines: string[];
  message: string | null;
};

function corePanelFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers ?? {});
  const method = (init.method ?? "GET").toUpperCase();
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const csrf = document.cookie
      .split("; ")
      .find((item) => item.startsWith("wwm_csrf="))
      ?.slice("wwm_csrf=".length);
    if (csrf) headers.set("X-CSRF-Token", decodeURIComponent(csrf));
  }
  const basePath = window.location.pathname.replace(/\/+$/, "");
  return fetch(basePath + path, { ...init, headers, credentials: "same-origin" });
}

async function responseError(response: Response, fallback: string): Promise<Error> {
  const payload = await response.json().catch(() => null) as { detail?: string; message?: string } | null;
  return new Error(
    typeof payload?.message === "string"
      ? payload.message
      : typeof payload?.detail === "string"
        ? payload.detail
        : fallback,
  );
}

export default function CoreRuntimePanel() {
  const [status, setStatus] = useState<CoreStatus | null>(null);
  const [logs, setLogs] = useState<CoreLogs | null>(null);
  const [version, setVersion] = useState("latest");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [working, setWorking] = useState("");

  const refresh = useCallback(async (quiet = false) => {
    if (!quiet) setRefreshing(true);
    try {
      const [statusResponse, logsResponse] = await Promise.all([
        corePanelFetch("/api/core/status"),
        corePanelFetch("/api/core/logs?lines=100"),
      ]);
      if (!statusResponse.ok) throw await responseError(statusResponse, "Core status is unavailable.");
      if (!logsResponse.ok) throw await responseError(logsResponse, "Core logs are unavailable.");
      setStatus(await statusResponse.json() as CoreStatus);
      setLogs(await logsResponse.json() as CoreLogs);
      setError("");
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Core management is unavailable.");
    } finally {
      if (!quiet) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void refresh(true);
    const interval = window.setInterval(() => void refresh(true), 5000);
    return () => window.clearInterval(interval);
  }, [refresh]);

  async function installCore() {
    const selected = version.trim() || "latest";
    if (status?.installed && !window.confirm("Install WaterWall " + selected + " in the Manager-owned Core directory? The running service will not be restarted automatically.")) {
      return;
    }
    setWorking("install");
    setError("");
    setNotice("");
    try {
      const response = await corePanelFetch("/api/core/install", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ version: selected }),
      });
      if (!response.ok) throw await responseError(response, "Core installation failed.");
      const result = await response.json() as CoreStatus;
      setStatus(result);
      setNotice(result.message ?? ("WaterWall " + (result.version ?? "") + " installed successfully."));
      await refresh(true);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Core installation failed.");
    } finally {
      setWorking("");
    }
  }

  async function serviceAction(action: "start" | "stop" | "restart") {
    setWorking(action);
    setError("");
    setNotice("");
    try {
      const response = await corePanelFetch("/api/core/service/" + action, { method: "POST" });
      if (!response.ok) throw await responseError(response, "Core " + action + " failed.");
      setStatus(await response.json() as CoreStatus);
      setNotice("Manager-owned WaterWall Core service " + action + " request completed.");
      await refresh(true);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Core " + action + " failed.");
      await refresh(true);
    } finally {
      setWorking("");
    }
  }


  async function rollbackConfig() {
    const previousRole = status?.service.previous_config_role ?? "unknown";
    if (!status?.service.previous_config_available || serviceActive) return;
    if (!window.confirm(
      "Restore the immediately previous Manager-owned " + previousRole +
      " config on this host? The current local config will become the new rollback point. Core will remain stopped."
    )) return;

    setWorking("rollback");
    setError("");
    setNotice("");
    try {
      const response = await corePanelFetch("/api/core/config/rollback", { method: "POST" });
      if (!response.ok) throw await responseError(response, "Config rollback failed.");
      const result = await response.json() as { message?: string };
      setNotice(result.message ?? "Previous Manager-owned config generation restored. Core remains stopped.");
      await refresh(true);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Config rollback failed.");
      await refresh(true);
    } finally {
      setWorking("");
    }
  }

  const installed = status?.installed === true;
  const serviceActive = status?.service.active_state === "active";
  const configReady = status?.service.config_ready === true;

  return (
    <section className="core-runtime-view">
      <div className="core-runtime-heading">
        <div>
          <span className="section-title">MANAGER-OWNED RUNTIME</span>
          <h2>WaterWall Core installation & service</h2>
          <p>Install the official WaterWall binary for this host and control only the dedicated Core instance created by this Manager.</p>
        </div>
        <button className="secondary-button" onClick={() => void refresh()} disabled={refreshing || working !== ""}>
          <RefreshCw size={13} className={refreshing ? "spin" : ""} /> Refresh
        </button>
      </div>

      <div className="core-runtime-boundary">
        <ShieldCheck size={18} />
        <div>
          <strong>Strict ownership boundary</strong>
          <p>This page never scans, imports, adopts, stops or edits other WaterWall binaries, services, ports or configurations. Its only target is <code>waterwall-manager-core.service</code> and the isolated Manager-owned paths.</p>
        </div>
      </div>

      {error && <div className="agent-error" role="alert"><AlertTriangle size={14} /><span>{error}</span></div>}
      {notice && <div className="backup-notice" role="status"><CheckCircle2 size={14} /><span>{notice}</span></div>}

      <div className="core-runtime-install-card">
        <div className="core-runtime-card-heading">
          <div className="core-runtime-icon"><Download size={18} /></div>
          <div>
            <strong>{installed ? "Official Core binary" : "Install official WaterWall Core"}</strong>
            <span>{installed ? ("Installed version " + (status?.version ?? "unknown")) : "No Manager-owned Core binary is installed yet."}</span>
          </div>
        </div>
        <div className="core-runtime-install-controls">
          <label htmlFor="core-version">Release version</label>
          <input
            id="core-version"
            value={version}
            onChange={(event) => setVersion(event.target.value)}
            placeholder="latest or v1.6.2"
            disabled={working !== ""}
          />
          <button className="primary-button" onClick={() => void installCore()} disabled={working !== ""}>
            <Download size={13} /> {working === "install" ? "Installing…" : installed ? "Install / Update Core" : "Install Core"}
          </button>
        </div>
        <p className="core-runtime-help">Use <code>latest</code> or an exact official release tag such as <code>v1.6.2</code>. The helper verifies GitHub's published SHA-256 digest and the ELF architecture before installing. The Core is not started automatically.</p>
      </div>

      {installed && status && (
        <>
          <div className="core-runtime-summary">
            <div><span>Installed version</span><strong>{status.version}</strong></div>
            <div><span>Architecture</span><strong>{status.architecture}</strong></div>
            <div><span>Service</span><strong className={serviceActive ? "is-active" : "is-inactive"}>{status.service.active_state} / {status.service.sub_state}</strong></div>
            <div><span>Enabled at boot</span><strong>{status.service.enabled ? "Yes" : "No"}</strong></div>
          </div>

          <div className="core-runtime-service-card">
            <div className="core-runtime-card-heading">
              <div className="core-runtime-icon"><Server size={18} /></div>
              <div>
                <strong>Dedicated systemd service</strong>
                <span><code>{status.service.unit}</code></span>
              </div>
              <span className={"core-runtime-state " + (serviceActive ? "active" : "inactive")}>{serviceActive ? "Running" : status.service.active_state}</span>
            </div>
            {configReady && (
              <p className="core-runtime-help">
                Registered local endpoint: <strong>{status.service.config_role ?? "unknown role"}</strong>. Registration is bound to this Manager's ownership record.
              </p>
            )}
            {!configReady && (
              <div className="core-runtime-config-gate">
                <AlertTriangle size={15} />
                <span>No Manager-created Core configuration is registered yet. Start and Restart stay disabled until a tunnel configuration created by this panel is deployed. Existing host configs are never imported.</span>
              </div>
            )}
            {status.service.previous_config_available && (
              <div className="core-runtime-config-gate">
                <AlertTriangle size={15} />
                <span>
                  A previous hash-verified Manager-owned {status.service.previous_config_role ?? "endpoint"} config is available.
                  Rollback is local to this Manager and requires Core to be stopped.
                </span>
                <button
                  className="secondary-button"
                  onClick={() => void rollbackConfig()}
                  disabled={working !== "" || serviceActive}
                >
                  {working === "rollback" ? "Restoring…" : "Restore previous config"}
                </button>
              </div>
            )}
            {status.service.restart_required && (
              <div className="core-runtime-config-gate">
                <AlertTriangle size={15} />
                <span>A newer binary is installed. Restart this Manager-owned service during a maintenance window to load it.</span>
              </div>
            )}
            <div className="core-runtime-actions">
              <button className="primary-button" onClick={() => void serviceAction("start")} disabled={working !== "" || serviceActive || !configReady}>
                <Play size={13} /> {working === "start" ? "Starting…" : "Start"}
              </button>
              <button className="secondary-button" onClick={() => void serviceAction("stop")} disabled={working !== "" || !serviceActive}>
                <Square size={13} /> {working === "stop" ? "Stopping…" : "Stop"}
              </button>
              <button className="secondary-button" onClick={() => void serviceAction("restart")} disabled={working !== "" || !serviceActive || !configReady}>
                <RotateCw size={13} /> {working === "restart" ? "Restarting…" : "Restart"}
              </button>
            </div>
          </div>

          <div className="core-runtime-logs-card">
            <div className="core-runtime-logs-heading">
              <div><strong>Service logs</strong><span>Latest bounded and redacted journal output · refreshes every 5 seconds</span></div>
              <button className="secondary-button" onClick={() => void refresh()} disabled={refreshing || working !== ""}>
                <RefreshCw size={12} /> Refresh logs
              </button>
            </div>
            <pre className="core-runtime-logs" aria-label="WaterWall Core service logs">
              {logs?.lines?.length ? logs.lines.join("\n") : "No logs are available for the Manager-owned Core service yet."}
            </pre>
            <p className="core-runtime-help">Log output is limited to 100 lines and common credential fields are redacted before reaching the browser.</p>
          </div>
        </>
      )}

      {!installed && !error && (
        <div className="core-runtime-empty">
          <Server size={22} />
          <strong>No Manager-owned Core installation</strong>
          <p>Installing the binary creates the dedicated service unit and isolated directories only. It does not create tunnel configs, open firewall ports, or touch existing WaterWall installations.</p>
        </div>
      )}
    </section>
  );
}
