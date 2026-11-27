import { useEffect, useState } from "react";
import { formatBehaviorRisk, getProviderStage } from "../services/api";
import { describeExternalStage, externalProviderName, hasVerifiedTaskEvidence } from "../services/external-analysis";
const unavailable = {
  verification_required: "Provider permissions and the approved fixture must be verified first.",
  permission_denied: "The provider account lacks the required permission.",
  environment_unavailable: "The configured sandbox environment is unavailable.",
  authentication_failed: "The provider rejected its credential.",
  daily_quota: "The provider quota is exhausted.",
  rate_limited: "The provider is rate-limiting requests.",
  submission_uncertain: "The provider receipt was uncertain. RudraX did not repeat the submission.",
  terminal_timeout: "The job exceeded the polling deadline.",
};

export default function AnalysisProviders({ analysisId }) {
  const [reputation, setReputation] = useState(null);
  const [external, setExternal] = useState(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    let timer;
    let polls = 0;

    async function loadExternal() {
      try {
        const data = await getProviderStage(analysisId, "external");
        if (!active) return;
        setExternal(data);
        if (["queued", "running"].includes(data.status) && polls++ < 60) {
          timer = setTimeout(loadExternal, 20000);
        }
      } catch (err) {
        if (active) setError(err.message);
      }
    }

    getProviderStage(analysisId, "reputation")
      .then((data) => { if (active) setReputation(data); })
      .catch((err) => { if (active) setError(err.message); });
    loadExternal();
    return () => { active = false; clearTimeout(timer); };
  }, [analysisId, external?.id]);

  async function lookup() {
    setError("");
    setBusy("reputation");
    try {
      setReputation(await getProviderStage(analysisId, "reputation", { method: "POST" }));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy("");
    }
  }

  async function submit(event) {
    event.preventDefault();
    const body = new FormData(event.currentTarget);
    setError("");
    setBusy("external");
    try {
      const data = await getProviderStage(analysisId, "external", { method: "POST", body });
      setExternal((prior) => ({ id: data.id, status: "queued", provider: prior?.provider }));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy("");
    }
  }

  const evidence = external?.evidence;
  const stage = describeExternalStage(external);
  const issue = external?.error_code || external?.availability;
  return (
    <section className="results">
      <h2>Optional analysis stages</h2>
      <p>VirusTotal hash reputation: {reputation?.status || "Loading"}</p>
      {reputation?.error_code && <p>{reputation.error_code.replaceAll("_", " ")}</p>}
      {reputation?.status === "unknown" && <p>No VirusTotal report exists for this hash. Reputation is unknown.</p>}
      {["failed", "unavailable"].includes(reputation?.status) && <p>Reputation evidence is unavailable.</p>}
      {reputation?.status === "completed" && (
        <p>
          Malicious detections: {reputation.reputation?.last_analysis_stats?.malicious ?? "N/A"}
          {" · "} Suspicious: {reputation.reputation?.last_analysis_stats?.suspicious ?? "N/A"}
        </p>
      )}
      <button type="button" disabled={Boolean(busy) || reputation?.status === "unavailable"} onClick={lookup}>
        Look up SHA-256
      </button>
      <p role="status">{stage.label}{stage.throughAdapter ? " via Dynamic Adapter" : ""}: {stage.status}</p>
      {issue && unavailable[issue] && <p>{unavailable[issue]}</p>}
      {external?.error_code && !unavailable[issue] && <p>{external.error_code.replaceAll("_", " ")}</p>}
      {stage.consent && (
        <form onSubmit={submit}>
          <label>
            Approved harmless PE fixture
            <input type="file" name="file" accept=".exe,.dll" required />
          </label>
          <label>
            <input type="checkbox" name="consent" value={stage.consent} required />
            I authorize sending this approved, non-confidential fixture to {stage.label}. The file and report
            may be public and retained by the provider.
          </label>
          <button type="submit" disabled={Boolean(busy)}>Submit approved fixture to {stage.label}</button>
        </form>
      )}
      <ExternalEvidence evidence={evidence} risk={external?.risk} />
      {error && <p role="alert">{error}</p>}
    </section>
  );
}

export function ExternalEvidence({ evidence, risk }) {
  if (!evidence) return null;
  const provenance = evidence.provenance;
  const verified = hasVerifiedTaskEvidence(evidence);
  return (
  <div>
    <p>{verified ? "Verified provider task observations" : "Partial provider evidence"}</p>
    {evidence.coverage === "summary_only" && provenance?.identity_verified === true &&
      <p>The provider summary matched the sample. Runtime attribution is unavailable.</p>}
    <p>Behavior risk: {formatBehaviorRisk(risk).score}</p>
    <p>
      Provider: {externalProviderName(provenance?.provider) || "External sandbox"}
      {provenance?.sample_id && " · Sample " + provenance.sample_id}
      {provenance?.task_id && " · " + provenance.task_id}
    </p>
    {(provenance?.completed || provenance?.started) && <p>Provider timestamp: {provenance.completed || provenance.started}</p>}
    {provenance?.provider === "triage" && /^https:\/\/tria\.ge\/[A-Za-z0-9-]+\/behavioral[0-9]+$/.test(provenance?.report_url || "") && (
      <a href={provenance.report_url} target="_blank" rel="noreferrer">Open provider report</a>
    )}
    <details>
      <summary>Normalized evidence</summary>
      <pre>{JSON.stringify({
        processes: evidence.processes?.slice(0, 20), files: evidence.files?.slice(0, 20),
        network: evidence.network?.slice(0, 20), dns: evidence.dns?.slice(0, 20),
        registry: evidence.registry, classifications: evidence.classifications,
        correlations: evidence.correlations, providerReportedIndicators: evidence.reported_iocs,
        providerReportedTotals: evidence.reported_totals,
      }, null, 2)}</pre>
    </details>
  </div>
  );
}
