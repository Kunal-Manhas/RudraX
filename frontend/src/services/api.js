const API_BASE = "/api/v1";

export async function getGhidraEvidence(analysisId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}/evidence`
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message ||
            `Request failed (${response.status})`
    );
  }

  return data;
}

export async function getStaticAnalysis(analysisId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}/static`
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message ||
            `Request failed (${response.status})`
    );
  }

  return data;
}

export async function getRiskAssessment(analysisId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}/risk`
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message ||
            `Request failed (${response.status})`
    );
  }

  return data;
}

export async function getDynamicBehavior(analysisId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}/behavior`
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message ||
            `Request failed (${response.status})`
    );
  }

  return data;
}

export async function getBehaviorRisk(analysisId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}/behavior-risk`
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message ||
            `Request failed (${response.status})`
    );
  }

  return data;
}

export async function getDynamicAnalysis(analysisId) {
  const { behavior } = await getDynamicBehavior(analysisId);
  const riskRequest = behavior
    ? getBehaviorRisk(analysisId)
        .then((data) => data?.risk ?? null)
        .catch(() => null)
    : Promise.resolve(null);

  return { behavior: behavior ?? null, riskRequest };
}

export function formatBehaviorRisk(risk) {
  const assessed =
    risk?.status === "assessed" && Number.isFinite(risk.score);

  return {
    score: assessed ? `${risk.score} / 100` : "N/A",
    severity:
      assessed && typeof risk.severity === "string" && risk.severity
        ? risk.severity.charAt(0).toUpperCase() + risk.severity.slice(1)
        : "N/A",
    findings: assessed && Array.isArray(risk.findings) ? risk.findings : [],
  };
}

export async function getAnalysisStatus(analysisId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}`
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message ||
            `Request failed (${response.status})`
    );
  }

  return data;
}

export async function getAnalysisReport(analysisId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(
      analysisId
    )}/report`
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message ||
            `Request failed (${response.status})`
    );
  }

  return data;
}

export async function getAnalysisIOCs(analysisId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}/iocs`
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message ||
            `Request failed (${response.status})`
    );
  }

  return data;
}

export async function enrichAnalysisIOC(analysisId, iocId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}/iocs/${encodeURIComponent(iocId)}/enrich`,
    {
      method: "POST",
    }
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message ||
            `Request failed (${response.status})`
    );
  }

  return data;
}

export async function compareAnalyses(baselineId, currentId) {
  const params = new URLSearchParams({
    baseline_id: baselineId,
    current_id: currentId,
  });

  const response = await fetch(
    `${API_BASE}/comparisons/analyses?${params.toString()}`
  );
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message || `Request failed (${response.status})`
    );
  }

  return data;
}

export async function findRelatedSamples(analysisId, limit = 20) {
  const params = new URLSearchParams({ limit: String(limit) });
  const response = await fetch(
    `${API_BASE}/comparisons/samples/${encodeURIComponent(analysisId)}/related?${params.toString()}`
  );
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : data.detail?.message || `Request failed (${response.status})`
    );
  }

  return data;
}
