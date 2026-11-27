import { useEffect, useState } from "react";
import { investigationReportRequest } from "../services/api";
import { downloadReport } from "../services/report-export";

const STATUS = { pending: "Queued", processing: "Generating", completed: "Ready", failed: "AI report failed" };
const REASONS = {
  daily_quota: "The daily AI request quota was reached.",
  rate_limited: "The provider rate-limited the request.",
  provider_unavailable: "The selected provider is unavailable.",
  model_unavailable: "The configured model was not available to the provider.",
  request_rejected: "The provider rejected the request.",
  authentication_failed: "The provider rejected authentication.",
  invalid_response: "The model response did not pass evidence validation.",
  interrupted: "Generation was interrupted.",
  timeout: "The provider request timed out.",
  input_limit: "The evidence exceeded the configured input budget.",
  response_limit: "The provider response exceeded the size limit.",
  queue_full: "The reporting queue is full.",
};

function accessKey() {
  const storageKey = "investigation-report-access-v1";
  const prior = sessionStorage.getItem(storageKey);
  if (prior && /^[0-9a-f]{64}$/.test(prior)) return prior;
  const next = [...crypto.getRandomValues(new Uint8Array(32))]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
  sessionStorage.setItem(storageKey, next);
  return next;
}

export default function InvestigationReports({ analysisId }) {
  const [key] = useState(accessKey);
  const [availability, setAvailability] = useState(null);
  const [job, setJob] = useState(null);
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const active = ["pending", "processing"].includes(job?.status);

  useEffect(() => {
    let current = true;
    investigationReportRequest(analysisId, key, "/latest")
      .then((value) => { if (current) { setAvailability(value.availability); setJob(value.job); } })
      .catch((err) => { if (current) setError(err.message); });
    return () => { current = false; };
  }, [analysisId, key]);

  const jobId = job?.id;
  useEffect(() => {
    if (!active || !jobId) return;
    let current = true;
    let timer;
    let polls = 0;
    async function poll() {
      try {
        const latest = await investigationReportRequest(analysisId, key, "/" + encodeURIComponent(jobId));
        if (!current) return;
        setJob(latest);
        if (["pending", "processing"].includes(latest.status) && ++polls < 75) {
          timer = setTimeout(poll, 5000);
        }
      } catch (err) {
        if (current) setError(err.message);
      }
    }
    timer = setTimeout(poll, 5000);
    return () => { current = false; clearTimeout(timer); };
  }, [active, analysisId, jobId, key]);

  async function generate(external, regenerate = false) {
    setBusy(true);
    setError("");
    try {
      setJob(await investigationReportRequest(analysisId, key, "", {
        method: "POST",
        body: { external, consent: external && consent,
                ...(regenerate ? { regeneration: crypto.randomUUID() } : {}) },
      }));
      if (external) setConsent(false);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const report = job?.report;
  const aiAvailable = availability?.status === "available";
  const disabled = busy || active || availability === null;

  return (
    <section className="results">
      <h2>Investigation report</h2>
      <p>
        {aiAvailable
          ? `AI provider: ${availability.provider} · ${availability.model}`
          : "Deterministic reporting is available. External AI is unavailable."}
      </p>
      <button type="button" disabled={disabled} onClick={() => generate(false)}>
        Generate evidence report
      </button>
      {aiAvailable && (
        <>
          <label>
            <input type="checkbox" checked={consent} onChange={(event) => setConsent(event.target.checked)} />
            I authorize sharing the bounded evidence summary with {availability.provider}.
            The provider may retain this data under its terms.
          </label>
          <button type="button" disabled={disabled || !consent} onClick={() => generate(true)}>
            Generate AI report
          </button>
          {job && (
            <button type="button" disabled={disabled || !consent} onClick={() => generate(true, true)}>
              Request fresh AI interpretation
            </button>
          )}
        </>
      )}
      {job && <p role="status">{STATUS[job.status] || job.status}</p>}
      {job?.error_code && <p>{REASONS[job.error_code] || "AI reporting is unavailable."} The evidence report is available.</p>}
      {error && <p role="alert">{error}</p>}
      {report && (
        <>
          <p>{report.source === "ai_assisted" ? "AI-assisted interpretation" : "Deterministic evidence report"}</p>
          <button type="button" onClick={() => downloadReport(report, "json")}>Download JSON</button>
          <button type="button" onClick={() => downloadReport(report, "html")}>Download printable HTML</button>
          {report.sections.map((section) => (
            <details key={section.title} open={section.title === "Executive summary" ? true : undefined}>
              <summary>{section.title}</summary>
              <ul>{section.lines.map((line) => <li key={line}>{line}</li>)}</ul>
              <p>Evidence references: {section.evidence_refs.join(", ") || "None"}</p>
            </details>
          ))}
        </>
      )}
    </section>
  );
}
