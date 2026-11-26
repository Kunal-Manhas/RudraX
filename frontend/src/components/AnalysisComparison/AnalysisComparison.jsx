import { useState } from "react";
import { compareAnalyses } from "../../services/api";

function formatDelta(value) {
  if (value == null) return "Unavailable";
  if (value > 0) return `+${value}`;
  return String(value);
}

function ChangeList({ title, items, getLabel, emptyLabel }) {
  return (
    <div className="comparison-change-group">
      <h4>{title} <span>{items.length}</span></h4>
      {items.length === 0 ? (
        <p className="comparison-empty">{emptyLabel}</p>
      ) : (
        <ul>
          {items.map((item, index) => (
            <li key={`${getLabel(item)}-${index}`}>{getLabel(item)}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

function isHashMismatchError(errorMessage) {
  const message = String(errorMessage || "").toLowerCase();
  return (
    message.includes("different samples") ||
    (message.includes("sha-256") &&
      (message.includes("must match") || message.includes("same sample")))
  );
}

const verificationBadgeStyles = {
  verified: {
    color: "#86efac",
    borderColor: "#16a34a",
    backgroundColor: "rgba(22, 163, 74, 0.12)",
  },
  mismatch: {
    color: "#fca5a5",
    borderColor: "#dc2626",
    backgroundColor: "rgba(220, 38, 38, 0.12)",
  },
  checking: {
    color: "#93c5fd",
    borderColor: "#2563eb",
    backgroundColor: "rgba(37, 99, 235, 0.12)",
  },
  idle: {
    color: "#cbd5e1",
    borderColor: "#64748b",
    backgroundColor: "rgba(100, 116, 139, 0.12)",
  },
};

export default function AnalysisComparison() {
  const [baselineId, setBaselineId] = useState("");
  const [currentId, setCurrentId] = useState("");
  const [comparison, setComparison] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [verificationStatus, setVerificationStatus] = useState("idle");

  function handleAnalysisIdChange(setter, value) {
    setter(value);
    // A previous result must not remain marked as verified after either ID changes.
    setComparison(null);
    setError("");
    setVerificationStatus("idle");
  }

  async function handleCompare(event) {
    event.preventDefault();
    setError("");
    setComparison(null);
    setVerificationStatus("idle");

    if (!baselineId.trim() || !currentId.trim()) {
      setError("Enter both analysis IDs.");
      return;
    }

    setLoading(true);
    setVerificationStatus("checking");
    try {
      const data = await compareAnalyses(
        baselineId.trim(),
        currentId.trim()
      );

      // Only display a successful comparison when the backend explicitly confirms
      // that the two analyses have the same SHA-256 hash.
      if (data?.comparison_scope?.same_sha256_verified !== true) {
        setVerificationStatus("idle");
        setError(
          "The comparison response did not confirm matching SHA-256 hashes. No comparison results were displayed."
        );
        return;
      }

      setComparison(data);
      setVerificationStatus("verified");
    } catch (err) {
      const message = err.message || "Could not compare analyses.";
      setError(message);
      setVerificationStatus(isHashMismatchError(message) ? "mismatch" : "idle");
    } finally {
      setLoading(false);
    }
  }

  const changes = comparison?.changes;
  const riskDelta = changes?.risk_score_delta;
  const riskDeltaLabel = riskDelta == null
    ? "Unavailable"
    : riskDelta > 0
      ? `Increased by ${riskDelta}`
      : riskDelta < 0
        ? `Decreased by ${Math.abs(riskDelta)}`
        : "Unchanged";

  const badgeLabels = {
    idle: "Not verified",
    checking: "Verifying SHA-256...",
    verified: "SHA-256 verified",
    mismatch: "SHA-256 mismatch",
  };

  function iocLabel(item) {
    return `${item.ioc_type}: ${item.value}`;
  }

  function findingLabel(item) {
    return `${item.category || "finding"} / ${item.indicator || item.name || "unnamed"}`;
  }

  function correlationLabel(item) {
    return item.name || item.behavior || item.rule || item.description || "Unnamed correlation";
  }

  return (
    <section className="analysis-comparison no-print">
      <div className="analysis-comparison-heading">
        <div>
          <p className="comparison-eyebrow">INVESTIGATION WORKFLOW</p>
          <h2>Analysis Comparison</h2>
          <p>Compare two completed static analyses of the same sample.</p>
        </div>
        <span
          className={`comparison-scope-badge comparison-scope-badge--${verificationStatus}`}
          style={verificationBadgeStyles[verificationStatus]}
          role="status"
          aria-live="polite"
        >
          {badgeLabels[verificationStatus]}
        </span>
      </div>

      <form className="comparison-form" onSubmit={handleCompare}>
        <label>
          Baseline analysis ID
          <input
            value={baselineId}
            onChange={(event) => handleAnalysisIdChange(setBaselineId, event.target.value)}
            placeholder="Earlier analysis UUID"
            spellCheck="false"
            required
          />
        </label>
        <label>
          Current analysis ID
          <input
            value={currentId}
            onChange={(event) => handleAnalysisIdChange(setCurrentId, event.target.value)}
            placeholder="Latest analysis UUID"
            spellCheck="false"
            required
          />
        </label>
        <button type="submit" disabled={loading}>
          {loading ? "Comparing..." : "Compare analyses"}
        </button>
      </form>

      {error && <p className="comparison-error" role="alert">{error}</p>}

      {comparison && changes && (
        <div className="comparison-results">
          <div className="comparison-sample-card">
            <div>
              <span>Sample</span>
              <strong>{comparison.sample.filename}</strong>
            </div>
            <div>
              <span>SHA-256</span>
              <code>{comparison.sample.sha256}</code>
            </div>
            <p>Both analyses have matching SHA-256 hashes.</p>
          </div>

          <div className="comparison-risk-grid">
            <article>
              <span>Baseline risk</span>
              <strong>{comparison.baseline.risk?.score ?? "N/A"}<small>/100</small></strong>
              <em>{comparison.baseline.risk?.severity || "Not scored"}</em>
            </article>
            <article>
              <span>Current risk</span>
              <strong>{comparison.current.risk?.score ?? "N/A"}<small>/100</small></strong>
              <em>{comparison.current.risk?.severity || "Not scored"}</em>
            </article>
            <article>
              <span>Risk score change</span>
              <strong>{formatDelta(riskDelta)}</strong>
              <em>{riskDeltaLabel}</em>
            </article>
          </div>

          <div className="comparison-count-grid">
            <div><span>Baseline IOCs</span><strong>{comparison.baseline.ioc_count}</strong></div>
            <div><span>Current IOCs</span><strong>{comparison.current.ioc_count}</strong></div>
            <div><span>Added IOCs</span><strong>{changes.iocs.added.length}</strong></div>
            <div><span>Removed IOCs</span><strong>{changes.iocs.removed.length}</strong></div>
          </div>

          <div className="comparison-section">
            <h3>IOC changes</h3>
            <div className="comparison-change-grid">
              <ChangeList title="Added" items={changes.iocs.added} getLabel={iocLabel} emptyLabel="No new indicators." />
              <ChangeList title="Removed" items={changes.iocs.removed} getLabel={iocLabel} emptyLabel="No indicators removed." />
              <ChangeList title="Unchanged" items={changes.iocs.unchanged} getLabel={iocLabel} emptyLabel="No unchanged indicators." />
            </div>
          </div>

          <div className="comparison-section">
            <h3>Finding changes</h3>
            <div className="comparison-change-grid">
              <ChangeList title="Added" items={changes.findings.added} getLabel={findingLabel} emptyLabel="No new findings." />
              <ChangeList title="Removed" items={changes.findings.removed} getLabel={findingLabel} emptyLabel="No findings removed." />
              <ChangeList title="Changed" items={changes.findings.changed} getLabel={(item) => `${findingLabel(item.after)} (details changed)`} emptyLabel="No finding details changed." />
            </div>
          </div>

          <div className="comparison-section">
            <h3>Correlation changes</h3>
            <div className="comparison-change-grid">
              <ChangeList title="Added" items={changes.correlations.added} getLabel={correlationLabel} emptyLabel="No new correlations." />
              <ChangeList title="Removed" items={changes.correlations.removed} getLabel={correlationLabel} emptyLabel="No correlations removed." />
              <ChangeList title="Changed" items={changes.correlations.changed} getLabel={(item) => `${correlationLabel(item.after)} (details changed)`} emptyLabel="No correlation details changed." />
            </div>
          </div>

          <p className="comparison-disclaimer">
            This comparison is based on static-analysis results and persisted IOC records. A change in score or indicators is not, by itself, a malware verdict. No sample execution or VirusTotal lookup is performed by this comparison.
          </p>
        </div>
      )}
    </section>
  );
}
