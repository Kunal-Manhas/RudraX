import { useEffect, useState } from "react";
import {
  getAnalysisStatus,
  getGhidraEvidence,
  getStaticAnalysis,
  getRiskAssessment,
  getAnalysisReport,
} from "../services/api";
import FileUpload from "../components/FileUpload/FileUpload";

export default function Analysis() {
  const [sample, setSample] = useState(null);
  const [analysisId, setAnalysisId] = useState("");
  const [result, setResult] = useState(null);
  const [resultType, setResultType] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [risk, setRisk] = useState(null);
  const [startingAnalysis, setStartingAnalysis] =
    useState(false);

  const [analysisStatus, setAnalysisStatus] =
    useState("");
  const [analysisType, setAnalysisType] =
    useState("");

  const [report, setReport] = useState(null);
  const [reportLoading, setReportLoading] =
    useState(false);

  const [functionSearch, setFunctionSearch] =
    useState("");
  const [importSearch, setImportSearch] =
    useState("");
  const [stringSearch, setStringSearch] =
    useState("");

  /*
   * ======================================================
   * SAMPLE
   * ======================================================
   */

  function handleUploadSuccess(uploadedSample) {
    setSample(uploadedSample);

    setAnalysisId("");
    setResult(null);
    setResultType("");
    setError("");
    setRisk(null);
    setReport(null);

    setAnalysisStatus("");
    setAnalysisType("");

    setFunctionSearch("");
    setImportSearch("");
    setStringSearch("");
  }

  /*
   * ======================================================
   * CREATE ANALYSIS
   * ======================================================
   */

  async function createAnalysis(type) {
    if (!sample?.id) {
      setError("Upload a sample first.");
      return;
    }

    setStartingAnalysis(true);
    setError("");

    setAnalysisId("");
    setResult(null);
    setResultType("");
    setRisk(null);
    setReport(null);

    setAnalysisStatus("");
    setAnalysisType(type);

    try {
      const response = await fetch(
        `/api/v1/analyses/?sample_id=${encodeURIComponent(
          sample.id
        )}&analysis_type=${encodeURIComponent(type)}`,
        {
          method: "POST",
        }
      );

      const data = await response
        .json()
        .catch(() => ({}));

      if (!response.ok) {
        throw new Error(
          typeof data.detail === "string"
            ? data.detail
            : data.detail?.message ||
                "Could not start analysis."
        );
      }

      const newAnalysisId =
        data?.analysis?.id;

      if (!newAnalysisId) {
        throw new Error(
          "Analysis was created, but the backend did not return an analysis ID."
        );
      }

      if (newAnalysisId === sample.id) {
        throw new Error(
          "Backend returned the sample ID instead of an analysis ID."
        );
      }

      setAnalysisId(newAnalysisId);

      setAnalysisStatus(
        data.analysis.status || "queued"
      );

      setAnalysisType(
        data.analysis.analysis_type || type
      );
    } catch (err) {
      setError(
        err.message ||
          "Could not start analysis."
      );

      setAnalysisStatus("failed");
    } finally {
      setStartingAnalysis(false);
    }
  }

  /*
   * ======================================================
   * LOAD GHIDRA
   * ======================================================
   */

  async function loadGhidraResult(id) {
    setLoading(true);
    setError("");

    try {
      const data =
        await getGhidraEvidence(id);

      setResult(data.evidence);
      setResultType("ghidra");
      setRisk(null);

      setFunctionSearch("");
      setImportSearch("");
      setStringSearch("");
    } catch (err) {
      setError(
        err.message ||
          "Could not retrieve Ghidra analysis."
      );
    } finally {
      setLoading(false);
    }
  }

  /*
   * ======================================================
   * LOAD STATIC
   * ======================================================
   */

  async function loadStaticResult(id) {
    setLoading(true);
    setError("");

    try {
      const data =
        await getStaticAnalysis(id);

      const riskData =
        await getRiskAssessment(id);

      setResult(data.result);
      setResultType("static");
      setRisk(riskData.risk);

      setFunctionSearch("");
      setImportSearch("");
      setStringSearch("");
    } catch (err) {
      setError(
        err.message ||
          "Could not retrieve static analysis."
      );
    } finally {
      setLoading(false);
    }
  }

  /*
   * ======================================================
   * GENERATE REPORT
   * ======================================================
   */

  async function generateReport() {
    if (!analysisId.trim()) {
      setError("Enter an analysis ID.");
      return;
    }

    const id = analysisId.trim();

    setReportLoading(true);
    setError("");

    try {
      const data =
        await getAnalysisReport(id);

      if (!data.report) {
        throw new Error(
          "The backend did not return a report."
        );
      }

      setReport(data.report);
    } catch (err) {
      setError(
        err.message ||
          "Could not generate investigation report."
      );
    } finally {
      setReportLoading(false);
    }
  }

  /*
   * ======================================================
   * MANUAL SEARCH
   * ======================================================
   */

  async function handleSearch(event) {
    event.preventDefault();

    if (!analysisId.trim()) {
      setError("Enter an analysis ID.");
      return;
    }

    const id = analysisId.trim();

    setError("");
    setResult(null);
    setResultType("");
    setRisk(null);
    setReport(null);

    try {
      const statusData =
        await getAnalysisStatus(id);

      const status = String(
        statusData.status || ""
      ).toLowerCase();

      setAnalysisStatus(status);

      setAnalysisType(
        statusData.analysis_type || ""
      );

      if (status === "completed") {
        if (
          statusData.analysis_type === "static"
        ) {
          await loadStaticResult(id);
        } else if (
          statusData.analysis_type === "ghidra"
        ) {
          await loadGhidraResult(id);
        } else {
          setError(
            "Analysis completed, but its analysis type is unknown."
          );
        }

        return;
      }

      if (status === "failed") {
        setError("The analysis job failed.");
        return;
      }

      setError(
        `Analysis is currently ${
          status || "in progress"
        }. Please wait for completion.`
      );
    } catch (err) {
      setError(
        err.message ||
          "Could not retrieve analysis status."
      );
    }
  }

  /*
   * ======================================================
   * MANUAL STATIC LOAD
   * ======================================================
   */

  async function loadStaticAnalysis() {
    if (!analysisId.trim()) {
      setError("Enter an analysis ID.");
      return;
    }

    const id = analysisId.trim();

    setError("");
    setResult(null);
    setResultType("");
    setRisk(null);
    setReport(null);

    try {
      const statusData =
        await getAnalysisStatus(id);

      const status = String(
        statusData.status || ""
      ).toLowerCase();

      setAnalysisStatus(status);

      setAnalysisType(
        statusData.analysis_type || ""
      );

      if (status === "failed") {
        setError("The analysis job failed.");
        return;
      }

      if (status !== "completed") {
        setError(
          `Analysis is currently ${
            status || "in progress"
          }. Please wait for completion.`
        );

        return;
      }

      if (
        statusData.analysis_type !== "static"
      ) {
        setError(
          "This analysis ID is not a static analysis."
        );

        return;
      }

      await loadStaticResult(id);
    } catch (err) {
      setError(
        err.message ||
          "Could not retrieve static analysis."
      );
    }
  }

  /*
   * ======================================================
   * JOB MONITOR
   * ======================================================
   */

  useEffect(() => {
    if (!analysisId.trim()) {
      return undefined;
    }

    let cancelled = false;
    let intervalId = null;
    let checking = false;

    const id = analysisId.trim();

    async function checkAnalysis() {
      if (cancelled || checking) {
        return;
      }

      checking = true;

      try {
        const data =
          await getAnalysisStatus(id);

        if (cancelled) {
          return;
        }

        const status = String(
          data.status || ""
        ).toLowerCase();

        setAnalysisStatus(status);

        setAnalysisType(
          data.analysis_type || ""
        );

        if (status === "completed") {
          if (intervalId) {
            clearInterval(intervalId);
            intervalId = null;
          }

          if (
            data.analysis_type === "static"
          ) {
            await loadStaticResult(id);
          } else if (
            data.analysis_type === "ghidra"
          ) {
            await loadGhidraResult(id);
          } else {
            setError(
              "Analysis completed, but its analysis type is unknown."
            );
          }

          return;
        }

        if (status === "failed") {
          if (intervalId) {
            clearInterval(intervalId);
            intervalId = null;
          }

          setLoading(false);

          setError(
            "The analysis job failed. Check the backend worker logs for details."
          );
        }
      } catch (err) {
        if (!cancelled) {
          setError(
            err.message ||
              "Could not check analysis status."
          );
        }
      } finally {
        checking = false;
      }
    }

    checkAnalysis();

    intervalId = setInterval(
      checkAnalysis,
      2000
    );

    return () => {
      cancelled = true;

      if (intervalId) {
        clearInterval(intervalId);
      }
    };
  }, [analysisId]);

  /*
   * ======================================================
   * STATUS
   * ======================================================
   */

  function getStatusLabel(status) {
    switch (status) {
      case "queued":
        return "Queued";

      case "running":
        return "Running";

      case "completed":
        return "Completed";

      case "failed":
        return "Failed";

      default:
        return status
          ? status.charAt(0).toUpperCase() +
              status.slice(1)
          : "Waiting";
    }
  }

  function renderAnalysisStatus() {
    if (!analysisId || !analysisStatus) {
      return null;
    }

    const status =
      analysisStatus.toLowerCase();

    const isQueued =
      status === "queued" ||
      status === "running" ||
      status === "completed";

    const isRunning =
      status === "running" ||
      status === "completed";

    const isCompleted =
      status === "completed";

    return (
      <section
        className={`analysis-status-card status-${status}`}
      >
        <div className="analysis-status-header">
          <div>
            <h2>Analysis Status</h2>

            <p>
              {analysisType === "static"
                ? "Static analysis job"
                : analysisType === "ghidra"
                ? "Ghidra analysis job"
                : "Analysis job"}
            </p>
          </div>

          <span className="analysis-status-badge">
            {getStatusLabel(status)}
          </span>
        </div>

        <div className="analysis-status-progress">
          <div
            className={`status-step ${
              isQueued ? "active" : ""
            }`}
          >
            <span>1</span>
            <strong>Queued</strong>
          </div>

          <div className="status-line" />

          <div
            className={`status-step ${
              isRunning ? "active" : ""
            }`}
          >
            <span>2</span>
            <strong>Running</strong>
          </div>

          <div className="status-line" />

          <div
            className={`status-step ${
              isCompleted ? "active" : ""
            }`}
          >
            <span>3</span>
            <strong>Completed</strong>
          </div>
        </div>

        {status === "queued" && (
          <p className="analysis-status-message">
            Analysis is queued and waiting for
            the worker.
          </p>
        )}

        {status === "running" && (
          <p className="analysis-status-message">
            Analysis is currently running.
            Results will load automatically when
            processing is complete.
          </p>
        )}

        {status === "completed" && (
          <p className="analysis-status-message">
            Analysis completed. Results have been
            loaded automatically.
          </p>
        )}

        {status === "failed" && (
          <p className="analysis-status-message">
            Analysis failed. Check the worker
            logs for more information.
          </p>
        )}
      </section>
    );
  }

  /*
   * ======================================================
   * REPORT
   * ======================================================
   */

  function renderInvestigationReport() {
    if (!report) {
      return null;
    }

    const sampleData =
      report.sample || {};

    const hashes =
      report.hashes || {};

    const reportRisk =
      report.risk || {};

    const findings = Array.isArray(
      report.findings
    )
      ? report.findings
      : [];

    const correlations =
      Array.isArray(report.correlations)
        ? report.correlations
        : [];

    const iocs =
      report.iocs &&
      typeof report.iocs === "object"
        ? report.iocs
        : {};

    const staticSummary =
      report.static_summary || {};

    const severity =
      reportRisk.severity || "unknown";

    const severityLabel =
      severity.charAt(0).toUpperCase() +
      severity.slice(1);

    return (
      <section className="investigation-report">
        <div className="report-header">
          <div>
            <h2>
              Investigation Report
            </h2>

            <p>
              Report version{" "}
              {report.report_version ||
                "1.0"}
            </p>
          </div>

          <span
            className={`report-severity severity-${severity}`}
          >
            {severityLabel}
          </span>
        </div>

        {/* SAMPLE */}

        <div className="report-block">
          <h3>Sample Information</h3>

          <div className="report-grid">
            <div>
              <span>Filename</span>
              <strong>
                {sampleData.filename ||
                  "N/A"}
              </strong>
            </div>

            <div>
              <span>Size</span>
              <strong>
                {sampleData.size != null
                  ? `${sampleData.size.toLocaleString()} bytes`
                  : "N/A"}
              </strong>
            </div>

            <div>
              <span>File Type</span>
              <strong>
                {sampleData.file_type ||
                  "N/A"}
              </strong>
            </div>

            <div>
              <span>MIME Type</span>
              <strong>
                {sampleData.mime_type ||
                  "N/A"}
              </strong>
            </div>

            <div>
              <span>Entropy</span>
              <strong>
                {sampleData.entropy ??
                  "N/A"}
              </strong>
            </div>
          </div>
        </div>

        {/* HASHES */}

        <div className="report-block">
          <h3>Hashes</h3>

          <div className="report-hashes">
            <div>
              <span>MD5</span>
              <code>
                {hashes.md5 || "N/A"}
              </code>
            </div>

            <div>
              <span>SHA-1</span>
              <code>
                {hashes.sha1 || "N/A"}
              </code>
            </div>

            <div>
              <span>SHA-256</span>
              <code>
                {hashes.sha256 || "N/A"}
              </code>
            </div>
          </div>
        </div>

        {/* RISK */}

        <div className="report-block">
          <h3>Risk Assessment</h3>

          <div className="report-risk-grid">
            <div className="report-risk-score">
              <span>Risk Score</span>

              <strong>
                {reportRisk.score ?? 0}
                <small>/100</small>
              </strong>
            </div>

            <div>
              <span>Severity</span>

              <strong>
                {severityLabel}
              </strong>
            </div>
          </div>

          {reportRisk.assessment && (
            <p className="report-description">
              {reportRisk.assessment}
            </p>
          )}
        </div>

        {/* FINDINGS */}

        <div className="report-block">
          <h3>
            Findings ({findings.length})
          </h3>

          {findings.length === 0 ? (
            <p className="report-empty">
              No findings were recorded.
            </p>
          ) : (
            <div className="report-list">
              {findings.map(
                (finding, index) => (
                  <div
                    className="report-list-item"
                    key={`finding-${index}`}
                  >
                    <div>
                      <strong>
                        {finding.indicator ||
                          "Unknown indicator"}
                      </strong>

                      <p>
                        {finding.description ||
                          "No description available."}
                      </p>
                    </div>

                    {finding.points > 0 && (
                      <span>
                        +{finding.points}
                      </span>
                    )}
                  </div>
                )
              )}
            </div>
          )}
        </div>

        {/* CORRELATIONS */}

        <div className="report-block">
          <h3>
            Correlated Indicators (
            {correlations.length})
          </h3>

          {correlations.length === 0 ? (
            <p className="report-empty">
              No correlated indicators were
              detected.
            </p>
          ) : (
            <div className="report-list">
              {correlations.map(
                (correlation, index) => (
                  <div
                    className="report-list-item report-correlation"
                    key={`correlation-${index}`}
                  >
                    <div>
                      <strong>
                        {String(
                          correlation.name ||
                            "Unknown correlation"
                        ).replaceAll(
                          "_",
                          " "
                        )}
                      </strong>

                      <p>
                        {correlation.description ||
                          "No description available."}
                      </p>

                      {Array.isArray(
                        correlation.indicators
                      ) &&
                        correlation.indicators
                          .length > 0 && (
                          <div className="report-chips">
                            {correlation.indicators.map(
                              (
                                indicator,
                                indicatorIndex
                              ) => (
                                <span
                                  key={`${indicator}-${indicatorIndex}`}
                                >
                                  {indicator}
                                </span>
                              )
                            )}
                          </div>
                        )}
                    </div>

                    <span>
                      {String(
                        correlation.severity ||
                          "unknown"
                      ).toUpperCase()}
                    </span>
                  </div>
                )
              )}
            </div>
          )}
        </div>

        {/* IOCs */}

        <div className="report-block">
          <h3>IOC Summary</h3>

          <div className="report-ioc-grid">
            {[
              ["URLs", iocs.urls],
              ["IP Addresses", iocs.ips],
              ["Domains", iocs.domains],
              [
                "File Paths",
                iocs.file_paths,
              ],
              [
                "Registry Keys",
                iocs.registry_keys,
              ],
              ["Commands", iocs.commands],
              ["Emails", iocs.emails],
            ].map(([label, values]) => (
              <div key={label}>
                <span>{label}</span>

                <strong>
                  {Array.isArray(values)
                    ? values.length
                    : 0}
                </strong>
              </div>
            ))}
          </div>
        </div>

        {/* STATIC SUMMARY */}

        <div className="report-block">
          <h3>Static Analysis Summary</h3>

          <div className="report-grid">
            <div>
              <span>Strings</span>

              <strong>
                {staticSummary.strings ??
                  0}
              </strong>
            </div>

            <div>
              <span>PE Present</span>

              <strong>
                {staticSummary.pe_present
                  ? "Yes"
                  : "No"}
              </strong>
            </div>

            <div>
              <span>Imports Analyzed</span>

              <strong>
                {staticSummary.imports_analyzed ??
                  0}
              </strong>
            </div>
          </div>
        </div>

        {/* CONCLUSION */}

        <div className="report-block report-conclusion">
          <h3>Conclusion</h3>

          <p>
            {report.conclusion ||
              "No conclusion available."}
          </p>
        </div>
      </section>
    );
  }

  /*
   * ======================================================
   * RISK
   * ======================================================
   */

  function renderRiskAssessment() {
    if (!risk) {
      return null;
    }

    const findings = Array.isArray(
      risk.findings
    )
      ? risk.findings
      : [];

    const correlations = Array.isArray(
      risk.correlations
    )
      ? risk.correlations
      : [];

    const iocCounts =
      risk.ioc_counts &&
      typeof risk.ioc_counts === "object"
        ? risk.ioc_counts
        : {};

    const severityLabel = risk.severity
      ? risk.severity.charAt(0).toUpperCase() +
        risk.severity.slice(1)
      : "Unknown";

    return (
      <section className="risk-assessment">
        <h2>Risk Assessment</h2>

        <div className="risk-summary">
          <div className="risk-card">
            <strong>Risk Score</strong>
            <span>
              {risk.score ?? 0} / 100
            </span>
          </div>

          <div className="risk-card">
            <strong>Severity</strong>
            <span>{severityLabel}</span>
          </div>

          <div className="risk-card">
            <strong>Imports Analyzed</strong>
            <span>
              {risk.imports_analyzed ?? 0}
            </span>
          </div>
        </div>

        <div className="risk-ioc-summary">
          <h3>IOC Summary</h3>

          {Object.keys(iocCounts).length ===
          0 ? (
            <p>
              No IOC categories were detected.
            </p>
          ) : (
            <div className="risk-ioc-grid">
              {Object.entries(
                iocCounts
              ).map(
                ([category, count]) => (
                  <div
                    className="risk-ioc-item"
                    key={category}
                  >
                    <strong>
                      {category.replaceAll(
                        "_",
                        " "
                      )}
                    </strong>

                    <span>{count}</span>
                  </div>
                )
              )}
            </div>
          )}
        </div>

        <div className="risk-findings">
          <h3>Findings</h3>

          {findings.length === 0 ? (
            <p>
              No risk indicators detected.
            </p>
          ) : (
            <div className="risk-finding-list">
              {findings.map(
                (finding, index) => (
                  <div
                    className="risk-finding"
                    key={`${
                      finding.indicator ||
                      "finding"
                    }-${index}`}
                  >
                    <div className="risk-finding-content">
                      <div className="risk-finding-header">
                        <strong>
                          {finding.indicator ||
                            "Unknown indicator"}
                        </strong>

                        {finding.points > 0 && (
                          <span className="risk-points">
                            +{finding.points}
                          </span>
                        )}
                      </div>

                      <p>
                        {finding.description ||
                          "No description available."}
                      </p>
                    </div>
                  </div>
                )
              )}
            </div>
          )}
        </div>

        <div className="risk-correlations">
          <div className="risk-correlations-header">
            <div>
              <h3>
                Correlated Indicators
              </h3>

              <p>
                Related static indicators
                identified together during
                analysis.
              </p>
            </div>

            <span className="risk-correlation-count">
              {correlations.length}
            </span>
          </div>

          {correlations.length === 0 ? (
            <div className="risk-correlation-empty">
              No correlated indicators were
              detected.
            </div>
          ) : (
            <div className="risk-correlation-list">
              {correlations.map(
                (correlation, index) => (
                  <div
                    className={`risk-correlation-card correlation-${String(
                      correlation.severity ||
                        "unknown"
                    ).toLowerCase()}`}
                    key={`${
                      correlation.name ||
                      "correlation"
                    }-${index}`}
                  >
                    <div className="risk-correlation-top">
                      <div>
                        <h4>
                          {String(
                            correlation.name ||
                              "Unknown correlation"
                          ).replaceAll(
                            "_",
                            " "
                          )}
                        </h4>

                        <span className="risk-correlation-type">
                          {correlation.type ||
                            "static correlation"}
                        </span>
                      </div>

                      <span className="risk-correlation-severity">
                        {String(
                          correlation.severity ||
                            "unknown"
                        ).toUpperCase()}
                      </span>
                    </div>

                    {Array.isArray(
                      correlation.indicators
                    ) &&
                      correlation.indicators
                        .length > 0 && (
                        <div className="risk-correlation-indicators">
                          {correlation.indicators.map(
                            (
                              indicator,
                              index
                            ) => (
                              <span
                                className="risk-indicator-chip"
                                key={`${indicator}-${index}`}
                              >
                                {indicator}
                              </span>
                            )
                          )}
                        </div>
                      )}

                    <p className="risk-correlation-description">
                      {correlation.description ||
                        "No description available."}
                    </p>
                  </div>
                )
              )}
            </div>
          )}
        </div>

        {risk.assessment && (
          <div className="risk-assessment-note">
            <h3>Assessment</h3>

            <p>{risk.assessment}</p>
          </div>
        )}
      </section>
    );
  }

  /*
   * ======================================================
   * FUNCTIONS
   * ======================================================
   */

  function renderFunctions(items = []) {
    const filteredItems =
      items.filter((item) =>
        (item.name || "")
          .toLowerCase()
          .includes(
            functionSearch.toLowerCase()
          )
      );

    return (
      <section>
        <h2>
          Functions (
          {filteredItems.length} /{" "}
          {items.length})
        </h2>

        <input
          type="text"
          className="evidence-search-input"
          placeholder="Search functions..."
          value={functionSearch}
          onChange={(event) =>
            setFunctionSearch(
              event.target.value
            )
          }
        />

        {!filteredItems.length ? (
          <p>
            No matching functions found.
          </p>
        ) : (
          <div className="evidence-table-wrapper">
            <table className="evidence-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Entry Point</th>
                  <th>Type</th>
                </tr>
              </thead>

              <tbody>
                {filteredItems.map(
                  (item, index) => (
                    <tr key={index}>
                      <td>
                        {item.name ?? "N/A"}
                      </td>

                      <td>
                        {item.entry_point ??
                          "N/A"}
                      </td>

                      <td>
                        {item.is_external
                          ? "External"
                          : item.is_thunk
                          ? "Thunk"
                          : "Function"}
                      </td>
                    </tr>
                  )
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>
    );
  }

  /*
   * ======================================================
   * IMPORTS
   * ======================================================
   */

  function renderImports(items = []) {
    const filteredItems =
      items.filter((item) =>
        (item.name || "")
          .toLowerCase()
          .includes(
            importSearch.toLowerCase()
          )
      );

    return (
      <section>
        <h2>
          Imports (
          {filteredItems.length} /{" "}
          {items.length})
        </h2>

        <input
          type="text"
          className="evidence-search-input"
          placeholder="Search imports..."
          value={importSearch}
          onChange={(event) =>
            setImportSearch(
              event.target.value
            )
          }
        />

        {!filteredItems.length ? (
          <p>
            No matching imports found.
          </p>
        ) : (
          <div className="evidence-table-wrapper">
            <table className="evidence-table">
              <thead>
                <tr>
                  <th>Symbol</th>
                  <th>Address</th>
                </tr>
              </thead>

              <tbody>
                {filteredItems.map(
                  (item, index) => (
                    <tr key={index}>
                      <td>
                        {item.name ?? "N/A"}
                      </td>

                      <td>
                        {item.address ?? "N/A"}
                      </td>
                    </tr>
                  )
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>
    );
  }

  /*
   * ======================================================
   * STRINGS
   * ======================================================
   */

  function renderStrings(items = []) {
    const normalizedItems =
      items.map((item) => {
        if (typeof item === "string") {
          return {
            value: item,
            address: null,
          };
        }

        return item;
      });

    const filteredItems =
      normalizedItems.filter((item) =>
        (item.value || "")
          .toLowerCase()
          .includes(
            stringSearch.toLowerCase()
          )
      );

    return (
      <section>
        <h2>
          Strings (
          {filteredItems.length} /{" "}
          {normalizedItems.length})
        </h2>

        <input
          type="text"
          className="evidence-search-input"
          placeholder="Search strings..."
          value={stringSearch}
          onChange={(event) =>
            setStringSearch(
              event.target.value
            )
          }
        />

        {!filteredItems.length ? (
          <p>
            No matching strings found.
          </p>
        ) : (
          <div className="evidence-table-wrapper">
            <table className="evidence-table">
              <thead>
                <tr>
                  <th>Address</th>
                  <th>String</th>
                </tr>
              </thead>

              <tbody>
                {filteredItems.map(
                  (item, index) => (
                    <tr key={index}>
                      <td>
                        {item.address ?? "N/A"}
                      </td>

                      <td className="evidence-string">
                        {item.value ??
                          String(item)}
                      </td>
                    </tr>
                  )
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>
    );
  }

  /*
   * ======================================================
   * HASHES
   * ======================================================
   */

  function renderHashes(hashes = {}) {
    return (
      <section>
        <h2>File Hashes</h2>

        <div className="evidence-table-wrapper">
          <table className="evidence-table">
            <tbody>
              <tr>
                <th>MD5</th>
                <td>
                  {hashes.md5 ?? "N/A"}
                </td>
              </tr>

              <tr>
                <th>SHA-1</th>
                <td>
                  {hashes.sha1 ?? "N/A"}
                </td>
              </tr>

              <tr>
                <th>SHA-256</th>
                <td>
                  {hashes.sha256 ?? "N/A"}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    );
  }

  /*
   * ======================================================
   * IOCS
   * ======================================================
   */

  function renderIOCs(iocs = {}) {
    const categories = [
      ["URLs", iocs.urls],
      ["IP Addresses", iocs.ips],
      ["Domains", iocs.domains],
      ["File Paths", iocs.file_paths],
      [
        "Registry Keys",
        iocs.registry_keys,
      ],
      ["Commands", iocs.commands],
      ["Emails", iocs.emails],
    ];

    return (
      <section>
        <h2>
          Indicators of Compromise
        </h2>

        {categories.map(
          ([label, values]) => {
            const items = Array.isArray(
              values
            )
              ? values
              : [];

            return (
              <div
                key={label}
                className="ioc-group"
              >
                <h3>
                  {label} ({items.length})
                </h3>

                {items.length === 0 ? (
                  <p>
                    No{" "}
                    {label.toLowerCase()}{" "}
                    detected.
                  </p>
                ) : (
                  <ul>
                    {items.map(
                      (value, index) => (
                        <li key={index}>
                          <code>
                            {value}
                          </code>
                        </li>
                      )
                    )}
                  </ul>
                )}
              </div>
            );
          }
        )}
      </section>
    );
  }

  /*
   * ======================================================
   * STATIC
   * ======================================================
   */

  function renderStaticResult(data) {
    const strings =
      data.strings?.values || [];

    return (
      <div className="results">
        <section>
          <h2>
            Static Analysis Overview
          </h2>

          <p>
            <strong>Filename:</strong>{" "}
            {data.filename ?? "N/A"}
          </p>

          <p>
            <strong>Size:</strong>{" "}
            {data.size != null
              ? `${data.size.toLocaleString()} bytes`
              : "N/A"}
          </p>

          <p>
            <strong>File Type:</strong>{" "}
            {data.file_type ?? "N/A"}
          </p>

          <p>
            <strong>MIME Type:</strong>{" "}
            {data.mime_type ?? "N/A"}
          </p>

          <p>
            <strong>Entropy:</strong>{" "}
            {data.entropy ?? "N/A"}
          </p>

          <p>
            <strong>Strings:</strong>{" "}
            {data.strings?.count ??
              strings.length}
          </p>
        </section>

        {renderHashes(data.hashes)}

        {renderIOCs(data.iocs)}

        {data.pe && (
          <section>
            <h2>PE Analysis</h2>

            <pre>
              {JSON.stringify(
                data.pe,
                null,
                2
              )}
            </pre>
          </section>
        )}

        {renderStrings(strings)}
      </div>
    );
  }

  /*
   * ======================================================
   * GHIDRA
   * ======================================================
   */

  function renderGhidraResult(data) {
    return (
      <div className="results">
        <section>
          <h2>Program Details</h2>

          <p>
            <strong>Program:</strong>{" "}
            {data.program_name ?? "N/A"}
          </p>

          <p>
            <strong>Format:</strong>{" "}
            {data.executable_format ??
              "N/A"}
          </p>

          <p>
            <strong>Language:</strong>{" "}
            {data.language ?? "N/A"}
          </p>
        </section>

        {renderFunctions(
          data.functions
        )}

        {renderImports(data.imports)}

        {renderStrings(data.strings)}
      </div>
    );
  }

  /*
   * ======================================================
   * PAGE
   * ======================================================
   */

  return (
    <main className="analysis-page">
      <header>
        <h1>
          Malware Analysis Platform
        </h1>

        <p>
          Upload samples and inspect static
          analysis and Ghidra evidence
        </p>
      </header>

      <FileUpload
        onUploadSuccess={
          handleUploadSuccess
        }
      />

      {sample && (
        <section className="sample-details">
          <h2>Uploaded Sample</h2>

          <p>
            <strong>Filename:</strong>{" "}
            {sample.filename}
          </p>

          <p>
            <strong>Sample ID:</strong>{" "}
            {sample.id}
          </p>

          <p>
            <strong>SHA-256:</strong>{" "}
            {sample.sha256}
          </p>

          <div>
            <button
              type="button"
              onClick={() =>
                createAnalysis("static")
              }
              disabled={
                startingAnalysis
              }
            >
              {startingAnalysis
                ? "Starting..."
                : "Start Static Analysis"}
            </button>

            {sample &&
  /\.(c|cc|cpp|cxx|h|hpp|py|js|jsx|ts|tsx|java|go|rs|php|rb|sh|ps1|bat|cmd|txt|md)$/i.test(
    sample.filename || ""
  ) ? (
    <button
      type="button"
      disabled
      title="Ghidra analysis requires a compiled binary"
    >
      Ghidra Unavailable — Binary Required
    </button>
  ) : (
    <button
      type="button"
      onClick={() =>
        createAnalysis("ghidra")
      }
      disabled={
        startingAnalysis
      }
    >
      {startingAnalysis
        ? "Starting..."
        : "Start Ghidra Analysis"}
    </button>
  )}
          </div>
        </section>
      )}

      {analysisId && (
        <section className="analysis-details">
          <h2>
            Analysis Job Created
          </h2>

          <p>
            <strong>
              Analysis ID:
            </strong>{" "}
            {analysisId}
          </p>

          <p>
            Use this ID to load the completed
            analysis result.
          </p>
        </section>
      )}

      {renderAnalysisStatus()}

      <section className="evidence-search">
        <h2>
          Load Existing Analysis
        </h2>

        <form onSubmit={handleSearch}>
          <label htmlFor="analysis-id">
            Analysis ID
          </label>

          <input
            id="analysis-id"
            value={analysisId}
            onChange={(event) =>
              setAnalysisId(
                event.target.value
              )
            }
            placeholder="Enter analysis UUID"
            required
          />

          <div>
            <button
              type="submit"
              disabled={loading}
            >
              {loading
                ? "Loading..."
                : "Load Ghidra Evidence"}
            </button>

            <button
              type="button"
              onClick={
                loadStaticAnalysis
              }
              disabled={loading}
            >
              {loading
                ? "Loading..."
                : "Load Static Analysis"}
            </button>

            <button
              type="button"
              onClick={generateReport}
              disabled={
                reportLoading ||
                loading ||
                analysisStatus !==
                  "completed"
              }
            >
              {reportLoading
                ? "Generating..."
                : "Generate Investigation Report"}
            </button>
          </div>
        </form>
      </section>

      {error && (
        <p
          role="alert"
          className="error"
        >
          {error}
        </p>
      )}

      {renderInvestigationReport()}

      {resultType === "static" &&
        renderRiskAssessment()}

      {result &&
        resultType === "static" &&
        renderStaticResult(result)}

      {result &&
        resultType === "ghidra" &&
        renderGhidraResult(result)}
    </main>
  );
}