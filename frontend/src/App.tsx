import { useEffect, useMemo, useState } from "react";
import {
  Activity, ArrowRight, Blocks, Cable, CircleHelp, Cpu, Database,
  GitBranch, Globe, LockKeyhole, Network, Server, ShieldCheck,
  SlidersHorizontal
} from "lucide-react";

type Health = {
  status: string;
  service: string;
  version: string;
  stage: string;
};

type CatalogNode = {
  type: string;
  family: string;
  paired_node: string | null;
  description: string;
  common_placement: string;
  documentation_url: string;
  schema_status: string;
  runtime_support: string;
};

type CatalogResponse = {
  items: CatalogNode[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
};

const sections = [
  { icon: Activity, title: "Dashboard", detail: "Host health and tunnel overview" },
  { icon: Server, title: "Servers", detail: "Local host and paired agents" },
  { icon: GitBranch, title: "Tunnel Builder", detail: "Visual chains and expert JSON" },
  { icon: Blocks, title: "Node Catalog", detail: "Documented WaterWall nodes" },
  { icon: SlidersHorizontal, title: "Core Settings", detail: "Workers, memory, DNS and logs" },
  { icon: Network, title: "Monitoring & Logs", detail: "Traffic, resources and runtime logs" },
  { icon: Database, title: "Backups", detail: "Snapshots, diffs and rollback" },
];

function App() {
  const [health, setHealth] = useState<Health | null>(null);
  const [apiError, setApiError] = useState("");
  const [catalogNodes, setCatalogNodes] = useState<CatalogNode[]>([]);
  const [catalogTotal, setCatalogTotal] = useState(0);
  const [catalogLoading, setCatalogLoading] = useState(true);
  const [catalogError, setCatalogError] = useState("");
  const [activePage, setActivePage] = useState("Dashboard");
  const [query, setQuery] = useState("");
  const [family, setFamily] = useState("all");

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

  useEffect(() => {
    fetch("/api/catalog/nodes?page_size=100")
      .then(async (response) => {
        if (!response.ok) throw new Error(`Catalog API returned ${response.status}`);
        return (await response.json()) as CatalogResponse;
      })
      .then((payload) => {
        setCatalogNodes(payload.items);
        setCatalogTotal(payload.total);
      })
      .catch((error: unknown) =>
        setCatalogError(error instanceof Error ? error.message : "Catalog unavailable"),
      )
      .finally(() => setCatalogLoading(false));
  }, []);

  const families = useMemo(
    () => [...new Set(catalogNodes.map((node) => node.family))].sort(),
    [catalogNodes],
  );
  const filteredNodes = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return catalogNodes.filter((node) => {
      const matchesFamily = family === "all" || node.family === family;
      const matchesQuery =
        !normalized ||
        node.type.toLowerCase().includes(normalized) ||
        node.family.toLowerCase().includes(normalized) ||
        node.description.toLowerCase().includes(normalized) ||
        node.common_placement.toLowerCase().includes(normalized) ||
        (node.paired_node ?? "").toLowerCase().includes(normalized);
      return matchesFamily && matchesQuery;
    });
  }, [catalogNodes, family, query]);

  const selectedSection = sections.find((section) => section.title === activePage);

  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Cable size={21} /></div>
          <div><strong>WaterWall</strong><span>MANAGER</span></div>
        </div>
        <div className="side-label">CONTROL PANEL</div>
        <nav>
          {sections.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.title;
            return (
              <button
                className={`nav-item ${active ? "active" : ""}`}
                key={item.title}
                onClick={() => setActivePage(item.title)}
                aria-current={active ? "page" : undefined}
              >
                <Icon size={18} />
                <span>{item.title}</span>
                {active && <span className="nav-dot" />}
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
          <div className="breadcrumb">Workspace <ArrowRight size={13} /> <b>{activePage}</b></div>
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
              <h1>{activePage === "Dashboard" ? "Overview" : activePage}</h1>
              <p>{selectedSection?.detail}</p>
            </div>
            {activePage === "Dashboard" && (
              <button className="primary-button" disabled>
                <GitBranch size={16} /> Create tunnel <span className="soon">COMING SOON</span>
              </button>
            )}
          </div>

          <div className="notice">
            <LockKeyhole size={18} />
            <div>
              <strong>Foundation build — setup is not enabled yet</strong>
              <p>Authentication, live tunnel deployment and host controls are not implemented in this scaffold. Do not expose this development UI to the public internet.</p>
            </div>
          </div>

          {activePage === "Dashboard" && (
            <>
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
                    <button className="module-card" key={item.title} onClick={() => setActivePage(item.title)}>
                      <div className="module-icon"><Icon size={19} /></div>
                      <div><strong>{item.title}</strong><p>{item.detail}</p></div>
                      <span className="planned">PLANNED</span>
                    </button>
                  );
                })}
              </div>
            </>
          )}

          {activePage === "Node Catalog" && (
            <>
              <div className="catalog-summary">
                <div><strong>{catalogTotal}</strong><span>documented node types</span></div>
                <div><strong>{families.length}</strong><span>node families</span></div>
                <div><strong>{catalogNodes.filter((node) => node.paired_node).length}</strong><span>paired node roles</span></div>
              </div>
              <div className="catalog-toolbar">
                <input
                  aria-label="Search node catalog"
                  placeholder="Search node name, family or pair..."
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                />
                <select aria-label="Filter node family" value={family} onChange={(event) => setFamily(event.target.value)}>
                  <option value="all">All families</option>
                  {families.map((item) => <option value={item} key={item}>{item}</option>)}
                </select>
                <span className="result-count">{filteredNodes.length} / {catalogTotal}</span>
              </div>
              <div className="catalog-grid">
                {catalogLoading && <div className="empty-state">Loading official catalog…</div>}
                {catalogError && <div className="empty-state">Catalog API unavailable: {catalogError}</div>}
                {!catalogLoading && !catalogError && filteredNodes.map((node) => (
                  <article className="node-card" key={node.type}>
                    <div className="node-card-top">
                      <strong>{node.type}</strong>
                      <span className="schema-pending">{node.schema_status.replaceAll("-", " ").toUpperCase()}</span>
                    </div>
                    <div className="node-family">{node.family}</div>
                    <p className="node-description">{node.description}</p>
                    {node.paired_node && <div className="node-pair">Paired with <b>{node.paired_node}</b></div>}
                    <a href={node.documentation_url} target="_blank" rel="noreferrer">Official node reference <ArrowRight size={12} /></a>
                  </article>
                ))}
                {!catalogLoading && !catalogError && filteredNodes.length === 0 && <div className="empty-state">No nodes match this filter.</div>}
              </div>
              <p className="catalog-footnote">
                Inventory is sourced from the official WaterWall documentation. A node is not ready for visual configuration or deployment until its exact settings schema and support by the installed core are verified.
              </p>
            </>
          )}

          {activePage !== "Dashboard" && activePage !== "Node Catalog" && (
            <div className="planned-page">
              <div className="planned-page-icon"><Blocks size={25} /></div>
              <h2>{activePage} module</h2>
              <p>This module is in the implementation roadmap. Its controls will be enabled only after the backend, validation rules and safety checks are ready.</p>
              {activePage === "Core Settings" && <a href="https://github.com/hatinati2/WaterWall-Manager/blob/main/docs/CORE-SETTINGS.md" target="_blank" rel="noreferrer">Read the core settings coverage <ArrowRight size={13} /></a>}
            </div>
          )}
        </div>
      </section>
    </main>
  );
}

export default App;
