import type { ReactNode } from "react";

type CapabilityReport = {
  status?: "unavailable" | "not_evaluated" | "unknown" | "unsupported" | "supported";
  reason?: string | null;
  profile_id?: string | null;
  release_tag?: string | null;
  configure_preset?: string | null;
  source_commit?: string | null;
  requested_node_types?: string[];
  supported_node_types?: string[];
  unsupported_node_types?: string[];
  unsupported_reasons?: Record<string, string>;
  unknown_node_types?: string[];
};

function reasonLabel(reason: string): string {
  switch (reason) {
    case "input_placeholder_not_runnable":
      return "این Node فقط ورودی موقت است و باید پیش از اجرا با ورودی واقعی جایگزین شود.";
    case "official_cmake_option_default_off":
      return "گزینهٔ کامپایل این Node در تنظیمات رسمی این Build به‌صورت پیش‌فرض خاموش است.";
    case "removed_in_v1.6.3_release":
      return "این Node در Release موردنظر حذف شده است؛ جایگزین آن لزوماً رفتار کاملاً یکسانی ندارد.";
    case "legacy_node_replaced_by_wireguard_client_server":
      return "این نام قدیمی است و در نسخهٔ فعلی با WireGuardClient / WireGuardServer جایگزین شده است.";
    default:
      return reason;
  }
}

export function InstalledCoreCapabilityNotice({ validation }: { validation: unknown }): ReactNode {
  if (!validation || typeof validation !== "object") return null;
  const outer = validation as {
    capability_report?: CapabilityReport;
    capability_reports?: unknown[];
    activation_allowed?: boolean;
  };
  const sources = Array.isArray(validation)
    ? validation
    : Array.isArray(outer.capability_reports)
      ? outer.capability_reports
      : [validation];
  const reports = sources
    .filter((source): source is Record<string, unknown> => Boolean(source) && typeof source === "object")
    .map((source) => {
      const wrapped = source as { capability_report?: CapabilityReport };
      return wrapped.capability_report ?? source as CapabilityReport;
    })
    .filter((item): item is CapabilityReport => Boolean(item && item.status));
  if (reports.length === 0) return null;

  const status: CapabilityReport["status"] = reports.some((item) => item.status === "unsupported")
    ? "unsupported"
    : reports.some((item) => item.status === "unknown")
      ? "unknown"
      : reports.some((item) => item.status === "unavailable")
        ? "unavailable"
        : reports.every((item) => item.status === "supported")
          ? "supported"
          : "not_evaluated";
  const report: CapabilityReport = {
    ...reports[0],
    status,
    requested_node_types: [...new Set(reports.flatMap((item) => item.requested_node_types ?? []))].sort(),
    supported_node_types: [...new Set(reports.flatMap((item) => item.supported_node_types ?? []))].sort(),
    unsupported_node_types: [...new Set(reports.flatMap((item) => item.unsupported_node_types ?? []))].sort(),
    unknown_node_types: [...new Set(reports.flatMap((item) => item.unknown_node_types ?? []))].sort(),
    unsupported_reasons: Object.assign({}, ...reports.map((item) => item.unsupported_reasons ?? {})),
  };

  const label = report.status === "supported"
    ? "پشتیبانی Compile-time تأیید شد"
    : report.status === "unsupported"
      ? "Node ناسازگار با Build نصب‌شده"
      : report.status === "unavailable"
        ? "Core متعلق به این Manager در دسترس نیست"
        : report.status === "not_evaluated"
          ? "قابلیت‌ها هنوز ارزیابی نشده‌اند"
          : "پشتیبانی Build نامشخص است";

  return (
    <section
      className="datagram-builder-note"
      role={report.status === "supported" ? "status" : "alert"}
      aria-label="Installed WaterWall Core capability report"
    >
      <div>
        <strong>{label}</strong>
        {report.profile_id && (
          <p>
            {report.profile_id}
            {report.release_tag ? ` · ${report.release_tag}` : ""}
            {report.configure_preset ? ` · ${report.configure_preset}` : ""}
          </p>
        )}
        {report.status === "unsupported" && report.unsupported_node_types?.length ? (
          <div className="modular-issues">
            <strong>Nodeهای مسدودشده</strong>
            {report.unsupported_node_types.map((nodeType) => (
              <div key={nodeType}>
                <code>{nodeType}</code>
                <span>{reasonLabel(report.unsupported_reasons?.[nodeType] ?? "این Node در Build دقیق نصب‌شده پشتیبانی نمی‌شود.")}</span>
              </div>
            ))}
          </div>
        ) : null}
        {report.status === "unknown" && report.unknown_node_types?.length ? (
          <p>Nodeهای بدون مدرک: {report.unknown_node_types.join(", ")}</p>
        ) : null}
        {report.status === "unavailable" && (
          <p>بدون Core نصب‌شده و تحت مالکیت همین Manager، پشتیبانی هیچ Nodeای تأیید نمی‌شود.</p>
        )}
        {report.status === "supported" && (
          <p>تمام Nodeهای این گراف در Artifact دقیق این Manager طبق پروفایل ممیزی‌شده لینک شده‌اند.</p>
        )}
        {report.status === "unknown" && (
          <p>تا زمان وجود پروفایل دقیق، Activation جدید در Root Helper مسدود می‌ماند؛ سرویس‌های در حال اجرا خودکار تغییر نمی‌کنند.</p>
        )}
        {report.status !== "not_evaluated" && (
          <p>
            این فقط مدرک وجود Node در Build است؛ پذیرش کانفیگ، Start موفق، Handshake، اتصال انتهابه‌انتها یا ترافیک کاربردی را ثابت نمی‌کند.
          </p>
        )}
      </div>
    </section>
  );
}
