import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Download, Play, RefreshCw, Server, Square } from "lucide-react";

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
  const [error, setError] = useState("");
  const [logsError, setLogsError] = useState("");
  const [notice, setNotice] = useState("");
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState("");
  const [showLogs, setShowLogs] = useState(false);

  const refresh = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const response = await corePanelFetch("/api/core/status");
      if (!response.ok) throw await responseError(response, "وضعیت Core دریافت نشد.");
      setStatus(await response.json() as CoreStatus);
      setError("");
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "ارتباط با Core برقرار نشد.");
    } finally {
      if (!quiet) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const interval = window.setInterval(() => void refresh(true), 10000);
    return () => window.clearInterval(interval);
  }, [refresh]);

  async function installCore() {
    setWorking("install");
    setError("");
    setNotice("");
    try {
      const response = await corePanelFetch("/api/core/install", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ version: "latest" }),
      });
      if (!response.ok) throw await responseError(response, "نصب Core ناموفق بود.");
      const result = await response.json() as CoreStatus;
      setStatus(result);
      setNotice(result.message ?? ("WaterWall Core " + (result.version ?? "") + " نصب شد."));
      setLogs(null);
      setLogsError("");
      await refresh(true);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "نصب Core ناموفق بود.");
    } finally {
      setWorking("");
    }
  }

  async function serviceAction(action: "start" | "stop") {
    setWorking(action);
    setError("");
    setNotice("");
    try {
      const response = await corePanelFetch("/api/core/service/" + action, { method: "POST" });
      if (!response.ok) throw await responseError(response, action === "start" ? "شروع Core ناموفق بود." : "توقف Core ناموفق بود.");
      const result = await response.json() as CoreStatus;
      setStatus(result);
      setNotice(action === "start" ? "سرویس Core شروع شد." : "سرویس Core متوقف شد.");
      await refresh(true);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "عملیات Core ناموفق بود.");
      await refresh(true);
    } finally {
      setWorking("");
    }
  }

  async function toggleLogs() {
    if (showLogs) {
      setShowLogs(false);
      return;
    }
    setShowLogs(true);
    if (logs) return;
    setLogsError("");
    try {
      const response = await corePanelFetch("/api/core/logs?lines=60");
      if (!response.ok) throw await responseError(response, "دریافت گزارش‌های Core ناموفق بود.");
      setLogs(await response.json() as CoreLogs);
    } catch (requestError) {
      setLogsError(requestError instanceof Error ? requestError.message : "گزارش‌ها در دسترس نیستند.");
    }
  }

  const installed = status?.installed === true;
  const serviceActive = status?.service.active_state === "active";
  const configReady = status?.service.config_ready === true;

  return (
    <section className="core-runtime-view">
      <div className="core-runtime-heading">
        <div>
          <span className="section-title">WATERWALL CORE</span>
          <h2>موتور اجرای تونل</h2>
          <p>نصب و کنترل نسخه‌ای که همین Manager مالک آن است.</p>
        </div>
        <button className="secondary-button" onClick={() => void refresh()} disabled={loading || working !== ""}>
          <RefreshCw size={13} className={loading ? "spin" : ""} /> تازه‌سازی
        </button>
      </div>

      {error && <div className="agent-error" role="alert"><AlertTriangle size={14} /><span>{error}</span></div>}
      {notice && <div className="backup-notice" role="status"><CheckCircle2 size={14} /><span>{notice}</span></div>}

      {loading && !status && !error && (
        <div className="core-runtime-empty"><Server size={22} /><strong>در حال بررسی وضعیت Core…</strong></div>
      )}

      {!loading && !status && error && (
        <div className="core-runtime-install-card">
          <strong>وضعیت نصب قابل بررسی نیست</strong>
          <p className="core-runtime-help">ابتدا ارتباط پنل با ابزار مدیریتی Core باید درست شود. متن خطای بالا علت را نشان می‌دهد.</p>
          <button className="secondary-button" onClick={() => void refresh()} disabled={working !== ""}>تلاش دوباره</button>
        </div>
      )}

      {status && !installed && (
        <div className="core-runtime-install-card">
          <div className="core-runtime-card-heading">
            <div className="core-runtime-icon"><Download size={18} /></div>
            <div>
              <strong>Core هنوز نصب نشده است</strong>
              <span>نسخه‌ی رسمی متناسب با معماری این سرور نصب می‌شود.</span>
            </div>
          </div>
          <button className="primary-button" onClick={() => void installCore()} disabled={working !== ""}>
            <Download size={13} /> {working === "install" ? "در حال نصب…" : "نصب خودکار Core"}
          </button>
          <p className="core-runtime-help">نصب، فایل اجرایی و سرویس اختصاصی را آماده می‌کند. هیچ سرویس یا تونل دیگری تغییر نمی‌کند.</p>
        </div>
      )}

      {status && installed && (
        <>
          <div className="core-runtime-summary">
            <div><span>نسخه</span><strong>{status.version ?? "نامشخص"}</strong></div>
            <div><span>معماری</span><strong>{status.architecture}</strong></div>
            <div><span>وضعیت سرویس</span><strong className={serviceActive ? "is-active" : "is-inactive"}>{serviceActive ? "در حال اجرا" : "متوقف"}</strong></div>
          </div>

          {!configReady ? (
            <div className="core-runtime-config-gate">
              <AlertTriangle size={16} />
              <span>Core نصب شده است، اما مسیر کامل ساخت و استقرار تونل در پنل هنوز آماده نیست. تا وقتی Manager یک تنظیمات معتبر و متعلق به خودش ثبت نکرده باشد، سرویس عمداً متوقف می‌ماند.</span>
            </div>
          ) : (
            <div className="core-runtime-service-card">
              <div className="core-runtime-card-heading">
                <div className="core-runtime-icon"><Server size={18} /></div>
                <div><strong>سرویس Core</strong><span><code>{status.service.unit}</code></span></div>
                <span className={"core-runtime-state " + (serviceActive ? "active" : "inactive")}>{serviceActive ? "Running" : status.service.active_state}</span>
              </div>
              <div className="core-runtime-actions">
                {serviceActive ? (
                  <button className="secondary-button" onClick={() => void serviceAction("stop")} disabled={working !== ""}>
                    <Square size={13} /> {working === "stop" ? "در حال توقف…" : "توقف"}
                  </button>
                ) : (
                  <button className="primary-button" onClick={() => void serviceAction("start")} disabled={working !== ""}>
                    <Play size={13} /> {working === "start" ? "در حال شروع…" : "شروع Core"}
                  </button>
                )}
              </div>
            </div>
          )}

          <div className="core-runtime-logs-card">
            <button className="secondary-button" onClick={() => void toggleLogs()} disabled={working !== ""}>
              {showLogs ? "بستن گزارش‌ها" : "نمایش گزارش‌های Core"}
            </button>
            {showLogs && (
              <>
                {logsError && <p className="agent-error" role="alert">{logsError}</p>}
                <pre className="core-runtime-logs" aria-label="WaterWall Core service logs">
                  {logs?.lines?.length ? logs.lines.join("\n") : "هنوز گزارشی برای سرویس Core ثبت نشده است."}
                </pre>
              </>
            )}
          </div>
        </>
      )}
    </section>
  );
}
