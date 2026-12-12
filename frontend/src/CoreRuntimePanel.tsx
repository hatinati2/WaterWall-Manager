import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Download, Play, RefreshCw, Server, Square } from "lucide-react";

type CoreStatus = {
  installed: boolean;
  ownership: "manager_owned" | "not_installed";
  architecture: string;
  version: string | null;
  install_path: string | null;
  build_provenance?: {
    version: string;
    architecture: string;
    asset: string;
    archive_sha256: string;
    binary_sha256: string;
  } | null;
  capability_report?: {
    status: "unavailable" | "not_evaluated" | "unknown" | "unsupported" | "supported";
    reason: string | null;
    profile_id: string | null;
    source_repository?: string | null;
    release_tag?: string | null;
    configure_preset?: string | null;
    source_commit: string | null;
    build_recipe_sha256: string | null;
    requested_node_types: string[];
    supported_node_types: string[];
    unsupported_node_types: string[];
    unsupported_reasons?: Record<string, string>;
    unknown_node_types: string[];
  };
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

type RuntimeProbe = {
  status: string;
  binary?: { sha256?: string } | null;
  probe?: { version?: string; status?: string } | null;
  platform?: { system?: string; machine?: string; python_platform?: string } | null;
  errors?: Array<{ code?: string; message?: string }>;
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
  const [buildProbe, setBuildProbe] = useState<RuntimeProbe | null>(null);
  const [buildProbeError, setBuildProbeError] = useState("");
  const [buildProbeLoading, setBuildProbeLoading] = useState(false);

  const refreshBuildFingerprint = useCallback(async () => {
    setBuildProbeLoading(true);
    setBuildProbeError("");
    try {
      const response = await corePanelFetch("/api/runtime/probe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      if (!response.ok) throw await responseError(response, "اثر انگشت فایل Core دریافت نشد.");
      const payload = await response.json() as RuntimeProbe;
      setBuildProbe(payload);
      if (
        payload.status !== "ready"
        || !payload.binary?.sha256
        || !/^[0-9a-f]{64}$/.test(payload.binary.sha256)
      ) {
        setBuildProbeError(
          payload.errors?.[0]?.message ?? "هویت دقیق فایل اجرایی Core فعلاً قابل تأیید نیست.",
        );
      }
    } catch (requestError) {
      setBuildProbe(null);
      setBuildProbeError(requestError instanceof Error ? requestError.message : "هویت دقیق فایل Core دریافت نشد.");
    } finally {
      setBuildProbeLoading(false);
    }
  }, []);

  const refresh = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const response = await corePanelFetch("/api/core/status");
      if (!response.ok) throw await responseError(response, "وضعیت Core دریافت نشد.");
      const nextStatus = await response.json() as CoreStatus;
      setStatus(nextStatus);
      setError("");
      if (nextStatus.installed && !quiet) {
        await refreshBuildFingerprint();
      } else if (!nextStatus.installed) {
        setBuildProbe(null);
        setBuildProbeError("");
      }
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "ارتباط با Core برقرار نشد.");
    } finally {
      if (!quiet) setLoading(false);
    }
  }, [refreshBuildFingerprint]);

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
      await refreshBuildFingerprint();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "نصب Core ناموفق بود.");
    } finally {
      setWorking("");
    }
  }

  async function repairManagerOwnedCore() {
    const confirmed = window.confirm(
      "REPAIR MANAGER-OWNED WATERWALL CORE\n\nThe Manager will install or repair only its isolated Core under /opt/waterwall-manager-core and the dedicated waterwall-manager-core.service unit. Existing WaterWall installations and services will not be adopted, stopped or changed. The dedicated service will be enabled but will not be started. If a reserved path has an ownership conflict, the repair will stop without overwriting it. Continue?"
    );
    if (!confirmed) return;
    await installCore();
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
          {error.includes("The Manager-owned Core binary pointer or unit is unavailable.") && (
            <>
              <button className="primary-button" onClick={() => void repairManagerOwnedCore()} disabled={working !== ""}>
                <Download size={13} /> {working === "install" ? "در حال بازیابی…" : "بازیابی Core اختصاصی Manager"}
              </button>
              <p className="core-runtime-help">این عملیات فقط نسخه و سرویس اختصاصی همین Manager را در مسیرهای خودش ایجاد یا تکمیل می‌کند. سرویس جدید شروع نمی‌شود و نصب‌ها یا سرویس‌های WaterWall موجود دست‌کاری نمی‌شوند. در صورت تعارض مالکیت، عملیات متوقف می‌شود.</p>
            </>
          )}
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

          <section className="core-runtime-fingerprint-card" aria-label="WaterWall Core build fingerprint">
            <div className="core-runtime-fingerprint-heading">
              <div>
                <strong>شناسهٔ دقیق فایل اجرایی Core</strong>
                <span>اثر انگشت SHA-256 همین فایل نصب‌شده در این Manager</span>
              </div>
              <button
                className="secondary-button"
                onClick={() => void refreshBuildFingerprint()}
                disabled={buildProbeLoading || working !== ""}
              >
                <RefreshCw size={13} className={buildProbeLoading ? "spin" : ""} />
                بررسی مجدد
              </button>
            </div>
            {buildProbeLoading && <p className="core-runtime-fingerprint-message">در حال محاسبه و بررسی شناسهٔ فایل…</p>}
            {buildProbe?.status === "ready" && buildProbe.binary?.sha256 && (
              <>
                <code className="core-runtime-fingerprint-hash" aria-label="WaterWall Core binary SHA-256">
                  {buildProbe.binary.sha256}
                </code>
                <div className="core-runtime-fingerprint-meta">
                  <span>نسخه: {buildProbe.probe?.version ?? status.version ?? "نامشخص"}</span>
                  <span>سیستم: {buildProbe.platform?.system ?? "نامشخص"}</span>
                  <span>معماری: {buildProbe.platform?.machine ?? status.architecture}</span>
                </div>
              </>
            )}
            {!buildProbeLoading && buildProbeError && (
              <p className="core-runtime-fingerprint-message" role="status">{buildProbeError}</p>
            )}
            <p className="core-runtime-fingerprint-note">
              این هش، بایت‌های فایل اجرایی را مشخص می‌کند؛ به‌تنهایی اصالت انتشار یا پشتیبانی مستقل هر Node را ثابت نمی‌کند.
            </p>
          </section>

          <section className="core-runtime-fingerprint-card" aria-label="Installed Core node capability">
            <div className="core-runtime-fingerprint-heading">
              <div>
                <strong>پشتیبانی Nodeها در همین Build نصب‌شده</strong>
                <span>مستقل از فهرست مستندات؛ وابسته به شواهد دقیق Artifact و تنظیمات Build</span>
              </div>
              <strong>{
                status.capability_report?.status === "supported" ? "تأیید compile-time" :
                status.capability_report?.status === "unsupported" ? "دارای Node ناسازگار" :
                status.capability_report?.status === "not_evaluated" ? "هنوز ارزیابی نشده" : "نامشخص"
              }</strong>
            </div>
            {status.capability_report?.status === "supported" && (
              <p className="core-runtime-fingerprint-message" role="status">
                تمام Nodeهای این گراف در پروفایل Build دقیق همین Artifact از نظر کامپایل و لینک‌شدن وجود دارند.
              </p>
            )}
            {status.capability_report?.status === "unsupported" && (
              <div className="core-runtime-fingerprint-message" role="alert">
                <p>این Build برخی Nodeهای گراف را پشتیبانی نمی‌کند: {status.capability_report.unsupported_node_types.join(", ")}.</p>
                {status.capability_report.unsupported_node_types.map((nodeType) => (
                  <p key={nodeType} className="core-runtime-fingerprint-note">
                    {nodeType}: {status.capability_report?.unsupported_reasons?.[nodeType] ?? "در این Build پشتیبانی نمی‌شود"}
                  </p>
                ))}
              </div>
            )}
            {status.capability_report?.status === "unknown" && (
              <p className="core-runtime-fingerprint-message" role="alert">
                برای این ترکیب دقیق نسخه، معماری، Artifact و SHA-256 پروفایل ممیزی‌شده وجود ندارد. Start، Restart و Activation جدید مسدود می‌شوند؛ سرویس در حال اجرای فعلی خودکار متوقف یا تغییر داده نمی‌شود.
              </p>
            )}
            {(!status.capability_report || status.capability_report.status === "not_evaluated") && (
              <p className="core-runtime-fingerprint-message">
                هنوز گراف متعلق به Manager برای ارزیابی انتخاب نشده است. هنگام طراحی یا آماده‌سازی گراف می‌توان گزارش دقیق Nodeهای آن را دریافت کرد.
              </p>
            )}
            {status.capability_report?.unknown_node_types?.length ? (
              <p className="core-runtime-fingerprint-note">
                Nodeهای بدون مدرک: {status.capability_report.unknown_node_types.join(", ")}
              </p>
            ) : null}
            {status.capability_report?.profile_id && (
              <p className="core-runtime-fingerprint-note">
                پروفایل: {status.capability_report.profile_id} · Release: {status.capability_report.release_tag ?? "نامشخص"} · Preset: {status.capability_report.configure_preset ?? "نامشخص"} · Source: {status.capability_report.source_commit ?? "نامشخص"}
              </p>
            )}
            <p className="core-runtime-fingerprint-note">
              این گزارش فقط وجود Node در Build را از روی سورس و تنظیمات کامپایل اثبات می‌کند؛ پذیرش کانفیگ، Start موفق، Handshake، اتصال انتهابه‌انتها یا ترافیک کاربردی را ثابت نمی‌کند.
            </p>
          </section>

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
