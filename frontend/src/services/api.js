const API_BASE = "/api/v1";
const origin = import.meta.env?.VITE_API_ORIGIN || "";
let accessToken = "";

export const cloudMode = Boolean(origin);

let workspaceKey;

export function getWorkspaceKey() {
  if (workspaceKey) return workspaceKey;
  const stored = sessionStorage.getItem("malware-workspace-key");
  workspaceKey = /^[a-f0-9]{64}$/.test(stored || "") ? stored : [...crypto.getRandomValues(new Uint8Array(32))]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
  sessionStorage.setItem("malware-workspace-key", workspaceKey);
  return workspaceKey;
}

export function setCloudAccessToken(token) {
  accessToken = token;
}

export function makeApiFetch(apiOrigin, getToken, getWorkspace = () => null) {
  const backend = apiOrigin ? new URL(apiOrigin) : null;
  if (backend && (backend.protocol !== "https:" || backend.username ||
      backend.password || backend.pathname !== "/" || backend.search || backend.hash)) {
    throw new Error("VITE_API_ORIGIN must be an HTTPS origin.");
  }
  return (path, options = {}) => {
    if (!path.startsWith(API_BASE + "/")) throw new Error("Invalid API path.");
    const headers = new Headers(options.headers);
    if (backend && getToken()) {
      headers.set("Authorization", "Bearer " + getToken());
      const workspace = getWorkspace();
      if (workspace) headers.set("X-Workspace-Access", workspace);
    }
    return fetch((backend?.origin || "") + path, {
      ...options,
      headers,
      redirect: "error",
      signal: options.signal ?? AbortSignal.timeout(90000),
    });
  };
}

export const apiFetch = makeApiFetch(origin, () => accessToken, getWorkspaceKey);

export async function checkCloudAccess(response) {
  if (response.status === 401 || response.status === 403) return "denied";
  if (!response.ok) return "unavailable";
  const data = await response.json().catch(() => null);
  return data?.profile === "cloud" && data.providers?.static?.provider === "python" ? "ready" : "unavailable";
}

export async function workspaceRequest(path, options) {
  const response = await apiFetch(API_BASE + path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Workspace request failed.");
  return data;
}

export async function getProviderStage(analysisId, stage, options) {
  if (!["reputation", "external"].includes(stage)) throw new Error("Unknown analysis stage.");
  const response = await apiFetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}/${stage}`,
    options,
  );
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(typeof data.detail === "string" ? data.detail : `Request failed (${response.status})`);
  }
  return data;
}

export async function investigationReportRequest(analysisId, access, suffix, options = {}) {
  const response = await apiFetch(
    `${API_BASE}/analyses/${encodeURIComponent(analysisId)}/investigation-reports${suffix}`,
    {
      method: options.method || "GET",
      headers: {
        "X-Report-Access": access,
        ...(options.body ? { "Content-Type": "application/json" } : {}),
      },
      body: options.body ? JSON.stringify(options.body) : undefined,
    },
  );
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(typeof data.detail === "string" ? data.detail : `Report request failed (${response.status}).`);
  }
  return data;
}

export async function getGhidraEvidence(analysisId) {
  const response = await apiFetch(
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
  const response = await apiFetch(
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
  const response = await apiFetch(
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
  const response = await apiFetch(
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
  const response = await apiFetch(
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
  const response = await apiFetch(API_BASE + "/analyses/" + encodeURIComponent(analysisId));
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(
      typeof data.detail === "string" ? data.detail : "Status request failed (" + response.status + ")."
    );
    error.status = response.status;
    throw error;
  }

  return data;
}

export async function getAnalysisReport(analysisId) {
  const response = await apiFetch(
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
  const response = await apiFetch(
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
  const response = await apiFetch(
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

  const response = await apiFetch(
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
  const response = await apiFetch(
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
