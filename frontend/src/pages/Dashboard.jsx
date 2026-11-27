import { useEffect, useState } from "react";
import { workspaceRequest } from "../services/api";
import { externalProviderName } from "../services/external-analysis";
import { PRODUCT_DESCRIPTION } from "../brand";

const severityNames = ["minimal", "low", "medium", "high", "critical"];
const indicatorNames = { ips: "IP addresses", urls: "URLs", domains: "Domains" };

const providerNames = {
  static: "Static analysis", threat_intelligence: "Threat intelligence",
  ghidra: "Ghidra", advanced_static: "Advanced static analysis", dynamic: "Dynamic Adapter", ai: "AI reports",
};

function Distribution({ values }) {
  const total = Object.values(values).reduce((sum, value) => sum + value, 0);
  return <ul className="distribution">{Object.entries(values).map(([label, value]) => (
    <li key={label}>
      <span>{indicatorNames[label] ?? (label[0].toUpperCase() + label.slice(1).replaceAll("_", " "))}</span>
      <span className="distribution-track" aria-hidden="true"><i className={label} style={{ width: total ? (100 * value / total) + "%" : "0%" }} /></span>
      <strong>{value}</strong>
    </li>
  ))}</ul>;
}

export default function Dashboard({ revision, onOpen, onProviders }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);

  useEffect(() => {
    let current = true;
    workspaceRequest("/workspace")
      .then((next) => { if (current) { setData(next); onProviders?.(next.providers); setError(""); } })
      .catch((failure) => { if (current) setError(failure.message); });
    return () => { current = false; };
  }, [revision, reload, onProviders]);

  const statuses = data?.analysis_status || {};
  const iocs = data?.ioc_categories || {};
  const metrics = [
    ["Samples analyzed", data?.analyzed_samples, "Unique samples with static results"],
    ["Completed jobs", statuses.completed ?? 0, "Completed analysis stages"],
    ["Queued or running", (statuses.queued ?? 0) + (statuses.running ?? 0), "Jobs awaiting results"],
    ["IOC observations", Object.values(iocs).reduce((sum, value) => sum + value, 0), "Persisted indicator records"],
  ];
  return (
    <section id="workspace" className="workspace-section" aria-labelledby="workspace-title">
      <header className="workspace-heading">
        <div><p className="workspace-kicker">Analyst console</p><h1 id="workspace-title">Investigation workspace</h1>
          <p>{PRODUCT_DESCRIPTION}</p></div>
        <a className="workspace-primary" href="#new-analysis">New analysis <span aria-hidden="true">↗</span></a>
      </header>
      {error && <div className="workspace-notice" role="alert">Dashboard data is unavailable. {error} <button type="button" onClick={() => setReload(reload + 1)}>Retry</button></div>}
      {!data && !error && <p className="workspace-muted" role="status">Loading workspace totals…</p>}
      <div className="workspace-metrics">
        {metrics.map(([label, value, description]) => <article key={label} className="workspace-card workspace-metric">
          <h2>{label}</h2><strong>{data ? value.toLocaleString() : "—"}</strong><p>{description}</p>
        </article>)}
      </div>
      <div className="dashboard-grid">
        <section className="workspace-card" aria-labelledby="risk-title">
          <div className="section-heading"><h2 id="risk-title">Static risk distribution</h2><span className="workspace-tag">Static evidence</span></div>
          <p className="workspace-muted">{data?.risk_coverage.scored ?
            data.risk_coverage.scored + " scored of " + data.risk_coverage.considered + " recent static results" :
            "Static risk appears after results are available."}</p>
          {data && <Distribution values={Object.fromEntries(severityNames.map((key) => [key, data.risk_distribution[key] || 0]))} />}
        </section>
        <section className="workspace-card" aria-labelledby="providers-title">
          <div className="section-heading"><h2 id="providers-title">Providers</h2>{data && <span className="workspace-tag">{data.profile === "cloud" ? "Hosted demo" : "Local profile"}</span>}</div>
          <ul className="provider-list">
            {Object.entries(data?.providers || {}).filter(([key]) => key !== "hybrid_analysis").map(([key, provider]) => {
              const name = key === "dynamic" && externalProviderName(provider.provider);
              return <li key={key}>
              <span>{providerNames[key] ?? key}{name && " · " + name}</span>
              <span className={"workspace-status " + provider.status}>{provider.status === "available" ?
                (provider.evidence === "synthetic" ? "Synthetic only" : "Available") :
                provider.provider === "disabled" || provider.status === "disabled" ? "Disabled" : "Unavailable"}</span>
            </li>;})}
          </ul>
        </section>
        <section className="workspace-card" aria-labelledby="recent-title">
          <div className="section-heading"><h2 id="recent-title">Recent investigations</h2><button type="button" className="workspace-quiet-button" onClick={() => setReload(reload + 1)}>Refresh</button></div>
          {data?.recent.length ? <div className="workspace-scroll"><table className="workspace-table">
            <thead><tr><th scope="col">Sample</th><th scope="col">Stage</th><th scope="col">Status</th><th scope="col">Created</th></tr></thead>
            <tbody>{data.recent.map((entry) => <tr key={entry.id}>
              <td><button type="button" className="workspace-link" onClick={() => onOpen(entry.id)}>{entry.filename}</button></td>
              <td>{entry.execution_mode === "synthetic" ? "Synthetic" : entry.execution_mode === "external" ? "External" : entry.analysis_type}</td><td><span className={"workspace-status " + entry.status}>{entry.status}</span></td>
              <td>{entry.created_at ? new Date(entry.created_at).toLocaleString() : "Unavailable"}</td>
            </tr>)}</tbody></table></div> :
            <p className="workspace-empty">{data ? "No investigations yet. Choose a harmless demo fixture or upload a file to start." : "Investigation history is pending."}</p>}
        </section>
        <section className="workspace-card" aria-labelledby="indicators-title">
          <div className="section-heading"><h2 id="indicators-title">IOC categories</h2><span className="workspace-tag">Extracted</span></div>
          {Object.keys(iocs).length ? <Distribution values={iocs} /> :
            <p className="workspace-empty">Categories appear when analyses extract indicators.</p>}
          {statuses.failed > 0 && <p className="workspace-muted">Failed jobs: {statuses.failed}</p>}
        </section>
      </div>
    </section>
  );
}
