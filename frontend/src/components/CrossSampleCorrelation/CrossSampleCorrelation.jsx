import { useState } from "react";
import { findRelatedSamples } from "../../services/api";

function IndicatorList({ indicators }) {
  if (!indicators.length) {
    return <p className="comparison-empty">No shared indicators.</p>;
  }

  return (
    <ul className="cross-sample-indicator-list">
      {indicators.map((indicator, index) => (
        <li key={`${indicator.ioc_type}-${indicator.value}-${index}`}>
          <strong>{indicator.ioc_type}:</strong> {indicator.value}
        </li>
      ))}
    </ul>
  );
}

export default function CrossSampleCorrelation() {
  const [analysisId, setAnalysisId] = useState("");
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  function handleIdChange(value) {
    setAnalysisId(value);
    setData(null);
    setError("");
  }

  async function handleSearch(event) {
    event.preventDefault();
    setData(null);
    setError("");

    if (!analysisId.trim()) {
      setError("Enter a completed static analysis ID.");
      return;
    }

    setLoading(true);
    try {
      const result = await findRelatedSamples(analysisId.trim(), 20);
      setData(result);
    } catch (err) {
      setError(err.message || "Could not search for related samples.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="analysis-comparison cross-sample-correlation no-print">
      <div className="analysis-comparison-heading">
        <div>
          <p className="comparison-eyebrow">THREAT INVESTIGATION</p>
          <h2>Cross-Sample Threat Correlation</h2>
          <p>Find other completed static analyses that share persisted indicators with a sample.</p>
        </div>
        <span className="comparison-scope-badge cross-sample-scope-badge">
          Database evidence only
        </span>
      </div>

      <form className="comparison-form cross-sample-form" onSubmit={handleSearch}>
        <label>
          Source analysis ID
          <input
            value={analysisId}
            onChange={(event) => handleIdChange(event.target.value)}
            placeholder="Completed static analysis UUID"
            spellCheck="false"
            required
          />
        </label>
        <button type="submit" disabled={loading}>
          {loading ? "Searching..." : "Find related samples"}
        </button>
      </form>

      {error && <p className="comparison-error" role="alert">{error}</p>}

      {data && (
        <div className="cross-sample-results">
          <div className="comparison-sample-card cross-sample-source-card">
            <div>
              <span>Source sample</span>
              <strong>{data.source.sample.filename}</strong>
            </div>
            <div>
              <span>Source SHA-256</span>
              <code>{data.source.sample.sha256}</code>
            </div>
            <div>
              <span>Persisted IOCs</span>
              <strong>{data.source.ioc_count}</strong>
            </div>
            <p>
              Found {data.total_related_samples} other sample(s) with at least one exact shared indicator.
            </p>
          </div>

          {data.results.length === 0 ? (
            <div className="comparison-change-group cross-sample-empty">
              <h4>No related samples found</h4>
              <p className="comparison-empty">
                No other completed static analysis currently shares an IOC type and normalized value with this source analysis.
              </p>
            </div>
          ) : (
            <div className="cross-sample-match-grid">
              {data.results.map((match) => (
                <article
                  className="comparison-change-group cross-sample-match-card"
                  key={match.sample.sample_id}
                >
                  <div className="cross-sample-match-heading">
                    <div>
                      <h3>{match.sample.filename}</h3>
                      <code>{match.sample.sha256}</code>
                    </div>
                    <strong>{match.shared_ioc_count} shared</strong>
                  </div>
                  <p className="cross-sample-match-meta">
                    {match.sample.file_type || "Unknown type"}
                    {match.sample.size != null ? ` · ${match.sample.size} bytes` : ""}
                  </p>
                  <div className="cross-sample-evidence-title">Shared indicators</div>
                  <IndicatorList indicators={match.shared_iocs} />
                  <p className="cross-sample-provenance">
                    Evidence found in {match.matched_analysis_ids.length} completed static analysis(es).
                  </p>
                </article>
              ))}
            </div>
          )}

          <p className="comparison-disclaimer">
            Correlation uses persisted IOC records and exact matches on IOC type plus normalized value. Same-hash samples are excluded. No sample is executed and no VirusTotal lookup is performed. Shared indicators are leads for manual investigation, not proof of a common malware family or campaign.
          </p>
        </div>
      )}
    </section>
  );
}
