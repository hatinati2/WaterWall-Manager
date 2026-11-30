import { useEffect, useState } from "react";
import {
  Activity, ArrowRight, Blocks, Cable, CircleHelp, Cpu, GitBranch,
  Globe, LockKeyhole, Network, Server, ShieldCheck, TerminalSquare
} from "lucide-react";

type Health = {
  status: string;
  service: string;
  version: string;
  stage: string;
};

const sections = [
  { icon: Activity, title: "Dashboard", detail: "Host health and tunnel overview" },
  { icon: Server, title: "Servers", detail: "Local host and paired agents" },
  { icon: GitBranch, title: "Tunnel Builder", detail: "Visual chains and expert JSON" },
  { icon: Blocks, title: "Node Catalog", detail: "Documented WaterWall nodes" },
  { icon: Network, title: "Monitoring", detail: "Traffic, resources and logs" },
  { icon: TerminalSquare, title: "Configuration", detail: "Validated configs and history" },
];

export default function App() {
  const [health, setHealth] = useState<Health | null>(null);
  const [apiError, setApiError] = useState("");

  useEffect(() => {
    fetch("/api/health")
      .then(async (response) => {
        if (!response.ok) throw new Error(`API returned ${response.status}`);
        return (await response.json()) as Health;
      })
      .then(setHealth)
      .catch((error: unknown) =>
        setApiError(error instanceof Error ? error.message : "API unavailable"),
      );
  }, []);

  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Cable size={21} /></div>
          <div><strong>WaterWall</strong><span>MANAGER</span></div>
        </div>
        <div className="side-label">CONTROL PANEL</div>
        <nav>
          {sections.map((item, index) => {
            const Icon = item.icon;
            return (
              <button className={`nav-item ${index === 0 ? "active" : ""}`} key={item.title}>
                <Icon size={18} />
                <span>{item.title}</span>
                {index === 0 && <span className="nav-dot" />}
              </button>
            );
          })}
        </nav>
        <div className="sidebar-bottom">
          <div className="secure-line"><ShieldCheck size={16} /> Single-admin design</div>
          <div className="version">Foundation v0.1.0</div>
        </div>
      </aside>

      <section className="content">
        <header className="topbar">
          <div className="breadcrumb">Workspace <ArrowRight size={13} /> <b>Overview</b></div>
          <div className="top-actions">
            <span className="mode"><Globe size={14} /> HTTP panel mode</span>
            <button className="icon-button" aria-label="Help"><CircleHelp size={18} /></button>
            <div className="avatar">A</div>
          </div>
        </header>

        <div className="page">
          <div className="page-heading">
            <div>
              <div className="eyebrow">NETWORK CONTROL CENTER</div>
              <h1>Overview</h1>
              <p>Manage WaterWall hosts, chains and runtime health.</p>
            </div>
            <button className="primary-button" disabled>
              <GitBranch size={16} /> Create tunnel <span className="soon">COMING SOON</span>
            </button>
          </div>

          <div className="notice">
            <LockKeyhole size={18} />
            <div>
              <strong>Foundation build — setup is not enabled yet</strong>
              <p>Authentication, deployment and live tunnel controls are not implemented in this scaffold. Do not expose this development UI to the public internet.</p>
            </div>
          </div>

          <div className="section-title"><span>LOCAL HOST</span><i /></div>
          <div className="stats-grid">
            <article className="stat-card">
              <div className="stat-top"><span>API STATUS</span><Activity size={17} /></div>
              <div className="stat-value">{health?.status === "ok" ? "Online" : "—"}</div>
              <div className="stat-foot">{health ? "Local API responding" : apiError || "Waiting for API"}</div>
            </article>
            <article className="stat-card">
              <div className="stat-top"><span>WATERWALL CORE</span><Network size={17} /></div>
              <div className="stat-value muted-value">Not probed</div>
              <div className="stat-foot">Runtime discovery is planned</div>
            </article>
            <article className="stat-card">
              <div className="stat-top"><span>CPU / MEMORY</span><Cpu size={17} /></div>
              <div className="stat-value muted-value">—</div>
              <div className="stat-foot">Metrics adapter not connected</div>
            </article>
          </div>

          <div className="section-title"><span>MANAGEMENT MODULES</span><i /></div>
          <div className="module-grid">
            {sections.slice(1).map((item) => {
              const Icon = item.icon;
              return (
                <article className="module-card" key={item.title}>
                  <div className="module-icon"><Icon size={19} /></div>
                  <div><strong>{item.title}</strong><p>{item.detail}</p></div>
                  <span className="planned">PLANNED</span>
                </article>
              );
            })}
          </div>
        </div>
      </section>
    </main>
  );
}
