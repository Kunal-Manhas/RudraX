const providers = new Map([
  ["triage", { label: "Hatching Triage", consent: "triage-public-v1" }],
  ["hybrid_analysis", { label: "Hybrid Analysis", consent: "hybrid-analysis-public-v1" }],
]);

export function externalProviderName(provider) {
  return providers.get(provider)?.label;
}

export function describeExternalStage(stage) {
  const provider = stage?.provider || (stage?.eligible ? "triage" : null);
  const { label, consent } = providers.get(provider) || {};
  const status = stage?.availability === "disabled" ? "disabled" : stage?.status || "Loading";
  return {
    label: label || "External sandbox",
    throughAdapter: Boolean(label),
    status: status.replaceAll("_", " "),
    consent: status === "not_requested" && stage?.eligible && consent &&
      (!stage.consent || stage.consent === consent) ? consent : null,
  };
}

export function hasVerifiedTaskEvidence(evidence) {
  return evidence?.evidence_verified === true && evidence.coverage === "task_report";
}
