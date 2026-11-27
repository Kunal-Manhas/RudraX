import { useEffect, useState } from "react";
import { formatBehaviorRisk, getProviderStage } from "../services/api";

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
      setExternal({ id: data.id, status: "queued" });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy("");
    }
  }

  const evidence = external?.evidence;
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
      <p>External sandbox: {external?.status || "Loading"}</p>
      {external?.error_code && <p>{external.error_code.replaceAll("_", " ")}</p>}
      {external?.eligible && (
        <form onSubmit={submit}>
          <label>
            Approved harmless PE fixture
            <input type="file" name="file" accept=".exe,.dll" required />
          </label>
          <label>
            <input type="checkbox" name="consent" value="triage-public-v1" required />
            I own or am authorized to share this non-confidential fixture. Triage will make the file
            and report public. I understand I cannot delete the public submission.
          </label>
          <button type="submit" disabled={Boolean(busy)}>Submit approved fixture to Triage</button>
        </form>
      )}
      <ExternalEvidence evidence={evidence} risk={external?.risk} />
      {error && <p role="alert">{error}</p>}
    </section>
  );
}

export function ExternalEvidence({ evidence, risk }) {
  if (!evidence) return null;
  return (
  <div>
    <p>{evidence.coverage === "partial" ? "Partial provider evidence" : "Verified provider evidence"}</p>
    <p>Behavior risk: {formatBehaviorRisk(risk).score}</p>
    <p>
      Provider: Triage · Sample {evidence.provenance?.sample_id}
      {evidence.provenance?.task_id && " · " + evidence.provenance.task_id}
    </p>
    {evidence.provenance?.report_url && (
      <a href={evidence.provenance.report_url} target="_blank" rel="noreferrer">Open provider report</a>
    )}
    <details>
      <summary>Normalized evidence</summary>
      <pre>{JSON.stringify({
        processes: evidence.processes?.slice(0, 20), files: evidence.files?.slice(0, 20),
        network: evidence.network?.slice(0, 20), dns: evidence.dns?.slice(0, 20),
        registry: evidence.registry, classifications: evidence.classifications,
        correlations: evidence.correlations,
      }, null, 2)}</pre>
    </details>
  </div>
  );
}
