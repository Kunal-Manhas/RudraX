const API_BASE = "/api/v1";

export async function getGhidraEvidence(analysisId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}/evidence`
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      data.detail || `Request failed (${response.status})`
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
      data.detail || `Request failed (${response.status})`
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
      data.detail || `Request failed (${response.status})`
    );
  }

  return data;
}

export async function getAnalysisStatus(analysisId) {
  const response = await fetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}`
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      data.detail || `Request failed (${response.status})`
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
      data.detail ||
        `Request failed (${response.status})`
    );
  }

  return data;
}