import { useEffect, useRef, useState } from "react";
import {
  apiFetch,
  workspaceRequest,
  cloudMode,
  getAnalysisStatus,
  getGhidraEvidence,
  getStaticAnalysis,
  getRiskAssessment,
  getAnalysisReport,
  getDynamicAnalysis,
  formatBehaviorRisk,
  getAnalysisIOCs,
  enrichAnalysisIOC,
} from "../services/api";
import Dashboard from "./Dashboard";
import { PRODUCT_NAME, PRODUCT_TAGLINE } from "../brand";
import rudraxLogo from "../assets/rudrax.svg";
import FileUpload from "../components/FileUpload/FileUpload";
import AnalysisProviders, { ExternalEvidence } from "../components/AnalysisProviders";
import AdvancedStatic from "../components/AdvancedStatic";
import InvestigationReports from "../components/InvestigationReports";
import AnalysisComparison from "../components/AnalysisComparison/AnalysisComparison";
import CrossSampleCorrelation from "../components/CrossSampleCorrelation/CrossSampleCorrelation";

function virusTotalLink(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password &&
      ["virustotal.com", "www.virustotal.com"].includes(url.hostname) ? url.href : null;
  } catch {
    return null;
  }
}

export default function Analysis() {
  const [section, setSection] = useState("Overview");
  const [lookupId, setLookupId] = useState("");
  const [pollRevision, refreshPoll] = useState(0);
  const [sample, setSample] = useState(null);
  const [providers, setProviders] = useState({});
  const [analysisId, setAnalysisId] = useState("");
  const currentAnalysis = useRef("");
  const [result, setResult] = useState(null);
  const [resultType, setResultType] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [risk, setRisk] = useState(null);
  const [dynamicResult, setDynamicResult] = useState(null);
  const [behaviorRisk, setBehaviorRisk] = useState(null);
  const [startingAnalysis, setStartingAnalysis] =
    useState(false);

  const [analysisStatus, setAnalysisStatus] =
    useState("");
  const [analysisType, setAnalysisType] =
    useState("");

  const [report, setReport] = useState(null);
  const [reportLoading, setReportLoading] =
    useState(false);

  // Persisted IOC and threat-intelligence state
  const [analysisIOCs, setAnalysisIOCs] = useState([]);
  const [iocLoading, setIocLoading] = useState(false);
  const [iocError, setIocError] = useState("");
  const [enrichingIOCs, setEnrichingIOCs] = useState({});
  const [iocCacheFlags, setIocCacheFlags] = useState({});

  const [functionSearch, setFunctionSearch] =
    useState("");
  const [importSearch, setImportSearch] =
    useState("");
  const [stringSearch, setStringSearch] =
    useState("");

  useEffect(() => {
    if (!dynamicResult) return;

    let active = true;
    dynamicResult.riskRequest.then((risk) => {
      if (active) setBehaviorRisk(risk);
    });

    return () => {
      active = false;
    };
  }, [dynamicResult]);

  /*
   * ======================================================
   * SAMPLE
   * ======================================================
   */

  function openAnalysis(id) {
    if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(id)) {
      setError("Enter a valid analysis UUID.");
      return;
    }
    setLookupId(id);
    setError("");
    if (id !== analysisId) {
      setResult(null);
      setRisk(null);
      setDynamicResult(null);
      setBehaviorRisk(null);
      setReport(null);
      setResultType("");
      setAnalysisStatus("");
      setAnalysisType("");
      setAnalysisIOCs([]);
      setIocError("");
      setEnrichingIOCs({});
      setIocCacheFlags({});
      currentAnalysis.current = id;
      setLoading(false);
      setIocLoading(false);
      setReportLoading(false);
      setAnalysisId(id);
    } else {
      refreshPoll((revision) => revision + 1);
    }
    setSection("Overview");
    document.getElementById("current-investigation")?.scrollIntoView({ block: "start" });
  }

  async function loadDemoBehavior() {
    setStartingAnalysis(true);
    try {
      const next = await workspaceRequest("/analyses/" + encodeURIComponent(analysisId) + "/demo-behavior", { method: "POST" });
      openAnalysis(next.id);
      setSection("Dynamic evidence");
    } catch (failure) {
      setError(failure.message);
    } finally {
      setStartingAnalysis(false);
    }
  }

  function handleUploadSuccess(uploadedSample) {
    setSample(uploadedSample);
    setLoading(false);
    setLookupId("");
    setSection("Overview");

    currentAnalysis.current = "";
    setReportLoading(false);
    setAnalysisId("");
    setResult(null);
    setResultType("");
    setError("");
    setRisk(null);
    setDynamicResult(null);
    setBehaviorRisk(null);
    setReport(null);

    setAnalysisStatus("");
    setAnalysisType("");

    setFunctionSearch("");
    setImportSearch("");
    setStringSearch("");

    setAnalysisIOCs([]);
    setIocLoading(false);
    setIocError("");
    setEnrichingIOCs({});
    setIocCacheFlags({});
  }

  /*
   * ======================================================
   * CREATE ANALYSIS
   * ======================================================
   */

  async function createAnalysis(type, executionMode = null) {
    if (cloudMode && type !== "static") {
      setError("This analysis provider is unavailable in the cloud demo.");
      return;
    }
    if (!sample?.id) {
      setError("Upload a sample first.");
      return;
    }

    setStartingAnalysis(true);
    setError("");

    currentAnalysis.current = "";
    setReportLoading(false);
    setAnalysisId("");
    setResult(null);
    setResultType("");
    setRisk(null);
    setDynamicResult(null);
    setBehaviorRisk(null);
    setReport(null);

    setAnalysisStatus("");
    setAnalysisType(type);

    setAnalysisIOCs([]);
    setIocLoading(false);
    setIocError("");
    setEnrichingIOCs({});
    setIocCacheFlags({});

    try {
      const params = new URLSearchParams({
        sample_id: String(sample.id),
        analysis_type: type,
      });

      // Dynamic analysis explicitly requests synthetic mode.
      if (type === "dynamic") {
        params.set(
          "execution_mode",
          executionMode || "synthetic"
        );
      }

      const response = await apiFetch(
        `/api/v1/analyses/?${params.toString()}`,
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

      const newAnalysisId = data?.analysis?.id;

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

      currentAnalysis.current = newAnalysisId;
      setAnalysisId(newAnalysisId);
      setLookupId(newAnalysisId);
      setSection(type === "dynamic" ? "Dynamic evidence" : type === "ghidra" ? "Static analysis" : "Overview");
      document.getElementById("current-investigation")?.scrollIntoView({ block: "start" });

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

  async function loadGhidraResult(id, isCurrent) {
    setLoading(true);
    setError("");

    try {
      const data =
        await getGhidraEvidence(id);

      if (!isCurrent()) return;
      setResult(data.evidence);
      setResultType("ghidra");
      setRisk(null);

      setFunctionSearch("");
      setImportSearch("");
      setStringSearch("");
    } catch (err) {
      if (!isCurrent()) return;
      setError(
        err.message ||
          "Could not retrieve Ghidra analysis."
      );
    } finally {
      if (isCurrent()) setLoading(false);
    }
  }

  /*
   * ======================================================
   * IOC THREAT INTELLIGENCE
   * ======================================================
   */

  // Fetch IOCs already persisted by the backend.
  // This GET request does not contact VirusTotal.
  async function loadAnalysisIOCs(id, isCurrent) {
    if (!id) {
      setAnalysisIOCs([]);
      return;
    }

    setIocLoading(true);
    setIocError("");

    try {
      const data = await getAnalysisIOCs(id);

      if (!isCurrent()) return;
      setAnalysisIOCs(
        Array.isArray(data.iocs) ? data.iocs : []
      );
      setIocCacheFlags({});
    } catch (err) {
      if (!isCurrent()) return;
      setAnalysisIOCs([]);
      setIocError(
        err.message || "Could not retrieve stored IOCs."
      );
    } finally {
      if (isCurrent()) setIocLoading(false);
    }
  }

  // VirusTotal lookup happens only after an explicit user click.
  async function handleIOCEnrichment(iocId) {
    const currentAnalysisId = analysisId.trim();

    if (!currentAnalysisId || !iocId) {
      setIocError("A valid analysis ID and IOC are required.");
      return;
    }

    setEnrichingIOCs((previous) => ({
      ...previous,
      [iocId]: true,
    }));
    setIocError("");

    try {
      const data = await enrichAnalysisIOC(
        currentAnalysisId,
        iocId
      );

      if (data.ioc) {
        setAnalysisIOCs((previous) =>
          previous.map((ioc) =>
            ioc.id === iocId ? data.ioc : ioc
          )
        );
      }

      setIocCacheFlags((previous) => ({
        ...previous,
        [iocId]: Boolean(data.cached),
      }));
    } catch (err) {
      setIocError(
        err.message || "IOC enrichment failed."
      );
    } finally {
      setEnrichingIOCs((previous) => ({
        ...previous,
        [iocId]: false,
      }));
    }
  }

  /*
   * ======================================================
   * LOAD STATIC
   * ======================================================
   */

  async function loadStaticResult(id, isCurrent) {
    setLoading(true);
    setError("");

    try {
      const data =
        await getStaticAnalysis(id);

      const riskData =
        await getRiskAssessment(id);

      if (!isCurrent()) return;
      setResult({ ...data.result, syntheticDemoAvailable: data.synthetic_demo_available !== false });
      setResultType("static");
      setRisk(riskData.risk);

      // IOC retrieval is independent; an IOC API error must not
      // prevent the static analysis results from being displayed.
      await loadAnalysisIOCs(id, isCurrent);

      setFunctionSearch("");
      setImportSearch("");
      setStringSearch("");
    } catch (err) {
      if (!isCurrent()) return;
      setError(
        err.message ||
          "Could not retrieve static analysis."
      );
    } finally {
      if (isCurrent()) setLoading(false);
    }
  }

  /*
   * ======================================================
   * LOAD DYNAMIC BEHAVIOR
   * ======================================================
   */

  async function loadDynamicResult(id, isCurrent) {
    setLoading(true);
    setError("");

    try {
      const dynamicResult = await getDynamicAnalysis(id);

      if (!isCurrent()) return;
      setBehaviorRisk(null);
      setDynamicResult(dynamicResult);
      setResult(null);
      setResultType("dynamic");
      setRisk(null);

      setFunctionSearch("");
      setImportSearch("");
      setStringSearch("");
    } catch (err) {
      if (!isCurrent()) return;
      setError(
        err.message ||
          "Could not retrieve dynamic behavior analysis."
      );
    } finally {
      if (isCurrent()) setLoading(false);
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

      if (currentAnalysis.current !== id) return;
      if (!data.report) {
        throw new Error(
          "The backend did not return a report."
        );
      }

      // Fill report metadata from the active request when the backend
      // response does not include it. The timestamp records when this
      // report snapshot was retrieved in the UI.
      const reportPayload = data.report;
      setReport({
        ...reportPayload,
        analysis_id: reportPayload.analysis_id || id,
        generated_at:
          reportPayload.generated_at ||
          reportPayload.created_at ||
          new Date().toLocaleString(),
      });
    } catch (err) {
      if (currentAnalysis.current === id) {
        setError(err.message || "Could not generate investigation report.");
      }
    } finally {
      if (currentAnalysis.current === id) setReportLoading(false);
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
    let checks = 0;

    const id = analysisId.trim();

    async function checkAnalysis() {
      if (cancelled || checking) {
        return;
      }

      if (++checks > 60) {
        clearInterval(intervalId);
        setError("Automatic polling paused. Open this investigation again to refresh its status.");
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

        setError("");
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
            await loadStaticResult(id, () => !cancelled);
          } else if (
            data.analysis_type === "ghidra"
          ) {
            await loadGhidraResult(id, () => !cancelled);
          } else if (
            data.analysis_type === "dynamic"
          ) {
            await loadDynamicResult(id, () => !cancelled);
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
            "The analysis job failed. Retry the upload or start another permitted stage."
          );
        }
      } catch (err) {
        if (!cancelled) {
          if ([400, 401, 403, 404, 422].includes(err.status)) clearInterval(intervalId);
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
      cloudMode ? 5000 : 2000
    );

    return () => {
      cancelled = true;

      if (intervalId) {
        clearInterval(intervalId);
      }
    };
  }, [analysisId, pollRevision]);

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
                : analysisType === "dynamic"
                ? "Dynamic evidence job"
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

  function exportInvestigationReport() {
    if (!report) {
      setError("Generate an investigation report before exporting.");
      return;
    }

    // Opens the browser's native print dialog. Choose "Save as PDF"
    // as the destination to create a PDF without an extra dependency.
    window.print();
  }

  function renderInvestigationReport() {
    if (!report) {
      return null;
    }

    if (report.report_type === "external_dynamic") {
      return (
        <section className="results">
          <h2>External sandbox report</h2>
          <ExternalEvidence evidence={report.evidence} risk={report.risk} />
        </section>
      );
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

    // Threat-intelligence results are a persisted report snapshot.
    // Generating the report again after enrichment refreshes this data.
    const threatIntelligence =
      report.threat_intelligence &&
      typeof report.threat_intelligence === "object"
        ? report.threat_intelligence
        : {};

    const threatIndicators = Array.isArray(
      threatIntelligence.indicators
    )
      ? threatIntelligence.indicators
      : [];

    const staticSummary =
      report.static_summary || {};

    const isDynamicReport =
      report.report_type === "dynamic";

    const dynamicSummary =
      report.dynamic_summary || {};

    const executions = Array.isArray(
      dynamicSummary.execution
    )
      ? dynamicSummary.execution
      : [];

    const processes = Array.isArray(
      dynamicSummary.processes
    )
      ? dynamicSummary.processes
      : [];

    const files = Array.isArray(
      dynamicSummary.files
    )
      ? dynamicSummary.files
      : [];

    const networkEvents = Array.isArray(
      dynamicSummary.network
    )
      ? dynamicSummary.network
      : [];

    const severity =
      reportRisk.severity || "unknown";

    const severityLabel =
      severity.charAt(0).toUpperCase() +
      severity.slice(1);

    return (
      <section className="investigation-report">
        <style>{`
          @page {
            size: A4;
            margin: 14mm;
          }

          @media print {
            /*
             * Remove non-report UI from the print flow.
             * visibility:hidden alone preserves layout space and can
             * create trailing blank pages in the generated PDF.
             */
            body * {
              visibility: hidden !important;
            }

            /*
             * Remove unrelated application elements from the print layout
             * entirely. Absolute positioning can still enlarge the printed
             * document's scroll area and create a trailing blank page.
             * Keep only the report and the ancestor chain that contains it.
             */
            body *:not(.investigation-report):not(.investigation-report *):not(:has(.investigation-report)) {
              display: none !important;
            }

            body,
            html,
            #root,
            body *:has(.investigation-report) {
              height: auto !important;
              min-height: 0 !important;
              max-height: none !important;
              overflow: visible !important;
              position: static !important;
            }

            .investigation-report,
            .investigation-report * {
              visibility: visible !important;
            }

            /*
             * Expand the report and its containing layout to the full
             * printable A4 width. The previous screen container width
             * was constraining the PDF to a narrow column.
             */
            body:has(.investigation-report),
            #root:has(.investigation-report) {
              width: 100% !important;
              max-width: none !important;
              margin: 0 !important;
              padding: 0 !important;
            }

            body:has(.investigation-report) *:has(.investigation-report) {
              width: 100% !important;
              max-width: none !important;
              margin-left: 0 !important;
              margin-right: 0 !important;
              box-sizing: border-box !important;
            }

            .investigation-report {
              break-after: auto !important;
              page-break-after: auto !important;
              position: relative !important;
              display: block !important;
              left: auto !important;
              top: auto !important;
              width: 100% !important;
              max-width: none !important;
              min-width: 0 !important;
              margin: 0 !important;
              padding: 0 !important;
              color: #111 !important;
              background: #fff !important;
              border: 0 !important;
              border-radius: 0 !important;
              box-shadow: none !important;
              font-size: 9.5pt !important;
              line-height: 1.35 !important;
              overflow: visible !important;
              -webkit-print-color-adjust: exact;
              print-color-adjust: exact;
            }

            .investigation-report *,
            .investigation-report *::before,
            .investigation-report *::after {
              box-sizing: border-box !important;
              min-width: 0 !important;
              color: #111 !important;
              background-color: #fff !important;
              border-color: #bbb !important;
              box-shadow: none !important;
              text-shadow: none !important;
            }

            /* Use page width instead of the narrow mobile/screen layout. */
            .investigation-report .report-grid {
              display: grid !important;
              grid-template-columns: repeat(3, minmax(0, 1fr)) !important;
              gap: 8px !important;
              width: 100% !important;
            }

            .investigation-report .report-risk-grid {
              display: grid !important;
              grid-template-columns: repeat(2, minmax(0, 1fr)) !important;
              gap: 8px !important;
              width: 100% !important;
            }

            /* Fit the ten VirusTotal counters into two compact rows. */
            .investigation-report .report-threat-intel-summary .report-grid {
              display: grid !important;
              grid-template-columns: repeat(5, minmax(0, 1fr)) !important;
              gap: 6px !important;
              width: 100% !important;
            }

            .investigation-report .report-threat-intel-summary .report-grid > div {
              padding: 7px 8px !important;
            }

            .investigation-report .report-threat-intel-summary .report-grid span {
              margin-bottom: 3px !important;
              font-size: 7pt !important;
            }

            .investigation-report .report-threat-intel-summary .report-grid strong {
              font-size: 11pt !important;
            }

            .investigation-report .report-ioc-grid {
              display: grid !important;
              grid-template-columns: repeat(3, minmax(0, 1fr)) !important;
              gap: 8px !important;
              width: 100% !important;
            }

            .investigation-report .report-hashes {
              display: grid !important;
              grid-template-columns: repeat(3, minmax(0, 1fr)) !important;
              gap: 8px !important;
              width: 100% !important;
            }

            .investigation-report .report-hashes > div,
            .investigation-report .report-grid > div,
            .investigation-report .report-risk-grid > div,
            .investigation-report .report-ioc-grid > div {
              width: 100% !important;
              max-width: none !important;
              overflow-wrap: anywhere !important;
              word-break: break-word !important;
            }

            .investigation-report .report-hashes code {
              display: block !important;
              white-space: pre-wrap !important;
              overflow-wrap: anywhere !important;
              word-break: break-all !important;
              font-size: 8pt !important;
            }

            .investigation-report .report-block {
              width: 100% !important;
              max-width: none !important;
              margin-top: 7px !important;
              margin-bottom: 7px !important;
            }

            .investigation-report .report-header {
              display: flex !important;
              width: 100% !important;
              align-items: flex-start !important;
              justify-content: space-between !important;
              gap: 12px !important;
            }

            .investigation-report * {
              overflow-wrap: anywhere;
            }

            .investigation-report .report-export-button {
              display: none !important;
            }

            .investigation-report h2,
            .investigation-report h3 {
              break-after: avoid-page;
              page-break-after: avoid;
            }

            .investigation-report .report-grid > div,
            .investigation-report .report-risk-grid > div,
            .investigation-report .report-ioc-grid > div,
            .investigation-report .report-hashes > div,
            .investigation-report .report-list-item,
            .investigation-report table,
            .investigation-report tr {
              break-inside: avoid-page;
              page-break-inside: avoid;
            }

            .investigation-report .report-block {
              break-inside: auto;
              page-break-inside: auto;
            }

            .investigation-report > :last-child,
            .investigation-report .report-conclusion {
              break-after: auto !important;
              page-break-after: auto !important;
            }

            .investigation-report pre,
            .investigation-report code {
              white-space: pre-wrap !important;
              overflow-wrap: anywhere !important;
              word-break: break-word !important;
            }

            /*
             * Keep the report footer with the final report content.
             * The previous avoid rule pushed the small footer onto a new page
             * when the conclusion used most of the remaining page height.
             */
            .investigation-report .report-conclusion {
              margin-top: 7px !important;
              padding: 12px !important;
            }

            .investigation-report .report-footer {
              margin-top: 4px !important;
              padding-top: 6px !important;
              break-inside: auto !important;
              page-break-inside: auto !important;
            }
          }
        `}</style>

        <div className="report-cover">
          <div className="report-brand-row">
            <img className="rudrax-report-mark" src={rudraxLogo} alt="" />
            <span className="report-brand-name">{PRODUCT_NAME}</span>
            <span className="report-confidentiality">TECHNICAL ANALYSIS</span>
          </div>

          <div className="report-header">
            <div className="report-title-group">
              <p className="report-eyebrow">
                {isDynamicReport ? "CONTROLLED SANDBOX RECORD" : "STATIC ANALYSIS"}
              </p>
              <h2>Investigation Report</h2>
              <p className="report-version">
                Report version {report.report_version || "1.0"}
              </p>
            </div>

            <div className="report-header-actions">
              <span className={`report-severity severity-${severity}`}>
                {isDynamicReport ? "Synthetic Test" : severityLabel}
              </span>
              <button
                type="button"
                className="report-export-button"
                onClick={exportInvestigationReport}
                title="Print or save this investigation report as PDF"
              >
                Export PDF
              </button>
            </div>
          </div>

          <div className="report-meta-strip">
            <div>
              <span>Analysis ID</span>
              <strong>{report.analysis_id || "Not provided"}</strong>
            </div>
            <div>
              <span>Sample</span>
              <strong>{sampleData.filename || "N/A"}</strong>
            </div>
            <div>
              <span>Report generated</span>
              <strong>{report.generated_at || report.created_at || "Timestamp not provided"}</strong>
            </div>
          </div>
        </div>

        <div className="report-overview">
          <div className="report-overview-heading">
            <div>
              <span className="report-eyebrow">AT A GLANCE</span>
              <h3>Investigation Overview</h3>
            </div>
            <span className="report-overview-type">
              {isDynamicReport ? "SYNTHETIC EVIDENCE" : "STATIC EVIDENCE"}
            </span>
          </div>
          <div className="report-overview-grid">
            <div className="report-overview-item">
              <span>Risk score</span>
              <strong>{isDynamicReport ? "N/A" : `${reportRisk.score ?? 0}/100`}</strong>
            </div>
            <div className="report-overview-item">
              <span>Severity</span>
              <strong>{isDynamicReport ? "N/A" : severityLabel}</strong>
            </div>
            <div className="report-overview-item">
              <span>Findings</span>
              <strong>{isDynamicReport ? "N/A" : findings.length}</strong>
            </div>
            <div className="report-overview-item">
              <span>Correlations</span>
              <strong>{correlations.length}</strong>
            </div>
          </div>
          <p className="report-overview-note">
            {isDynamicReport
              ? "This report documents controlled synthetic sandbox activity. The uploaded sample was not executed."
              : "This report summarizes observable static indicators and supporting evidence. A low score or absence of findings is not proof that a file is benign."}
          </p>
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

        {/* SYNTHETIC DYNAMIC EVIDENCE */}

        {isDynamicReport && (
          <div className="report-block">
            <h3>Synthetic Sandbox Evidence</h3>

            <p>
              <strong>Execution Mode:</strong> Synthetic
            </p>

            <p>
              <strong>Environment:</strong>{" "}
              {dynamicSummary.environment || "N/A"}
            </p>

            <p>
              <strong>Sample Transferred:</strong>{" "}
              {dynamicSummary.sample_transferred === true
                ? "Yes"
                : "No / Not confirmed"}
            </p>

            <p>
              <strong>Sample Executed:</strong> No
            </p>

            <p>
              <strong>Real Malware Execution:</strong> No
            </p>

            <div className="report-grid">
              <div>
                <span>Execution Records</span>
                <strong>{executions.length}</strong>
              </div>
              <div>
                <span>Processes Observed</span>
                <strong>{processes.length}</strong>
              </div>
              <div>
                <span>File Events</span>
                <strong>{files.length}</strong>
              </div>
              <div>
                <span>Network Events</span>
                <strong>{networkEvents.length}</strong>
              </div>
              <div>
                <span>Correlations</span>
                <strong>{dynamicSummary.correlation_count ?? 0}</strong>
              </div>
            </div>

            <h3>Execution Records</h3>
            {executions.length === 0 ? (
              <p className="report-empty">
                No execution records available.
              </p>
            ) : (
              <div className="report-list">
                {executions.map((item, index) => (
                  <div
                    className="report-list-item"
                    key={`execution-${index}`}
                  >
                    <div>
                      <strong>
                        {Array.isArray(item.command)
                          ? item.command.join(" ")
                          : "Synthetic command"}
                      </strong>
                      <p>
                        Exit Code: {item.exit_code ?? "N/A"}
                        {" | "}
                        Duration: {item.duration_seconds ?? "N/A"} seconds
                      </p>
                      <p>
                        Timed Out: {item.timed_out ? "Yes" : "No"}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            )}

            <h3>Process Activity</h3>
            {processes.length === 0 ? (
              <p className="report-empty">
                No process events recorded.
              </p>
            ) : (
              <div className="report-list">
                {processes.map((item, index) => (
                  <div
                    className="report-list-item"
                    key={`process-${index}`}
                  >
                    <div>
                      <strong>{item.command || "Unknown process"}</strong>
                      <p>
                        PID: {item.pid ?? "N/A"}
                        {" | "}
                        Parent PID: {item.ppid ?? "N/A"}
                      </p>
                      <p>{item.timestamp || "Timestamp unavailable"}</p>
                    </div>
                  </div>
                ))}
              </div>
            )}

            <h3>File Activity</h3>
            {files.length === 0 ? (
              <p className="report-empty">
                No file events recorded.
              </p>
            ) : (
              <div className="report-list">
                {files.map((item, index) => (
                  <div
                    className="report-list-item"
                    key={`file-${index}`}
                  >
                    <div>
                      <strong>{item.path || "Unknown path"}</strong>
                      <p>Event: {item.event_type || "Unknown"}</p>
                      <p>{item.timestamp || "Timestamp unavailable"}</p>
                    </div>
                  </div>
                ))}
              </div>
            )}

            <h3>Network Activity</h3>
            {networkEvents.length === 0 ? (
              <p className="report-empty">
                No network events were recorded.
              </p>
            ) : (
              <div className="report-list">
                {networkEvents.map((item, index) => (
                  <div
                    className="report-list-item"
                    key={`network-${index}`}
                  >
                    <pre>{JSON.stringify(item, null, 2)}</pre>
                  </div>
                ))}
              </div>
            )}

            <p className="report-description">
              This is controlled synthetic activity. It does not
              represent behavior performed by the uploaded sample.
            </p>
          </div>
        )}

        {/* RISK */}

        {!isDynamicReport && (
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

        )}

        {/* FINDINGS */}

        {!isDynamicReport && (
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

        )}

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

        {!isDynamicReport && (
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

        )}

        {/* VIRUSTOTAL THREAT INTELLIGENCE */}

        {!isDynamicReport && (
          <div className="report-block report-threat-intel">
            <div className="report-threat-intel-summary">
              <h3>VirusTotal Threat Intelligence</h3>

              <p className="report-description">
                Provider: {threatIntelligence.provider || "VirusTotal"}
              </p>

              <div className="report-grid">
              {[
                ["Total IOCs", threatIntelligence.total_iocs],
                ["Supported IOCs", threatIntelligence.supported_iocs],
                ["Enriched", threatIntelligence.enriched_iocs],
                ["Pending", threatIntelligence.pending_iocs],
                ["Enriching", threatIntelligence.enriching_iocs],
                ["Failed", threatIntelligence.failed_iocs],
                ["Unsupported", threatIntelligence.unsupported_iocs],
                ["Not Found", threatIntelligence.not_found_iocs],
                ["Malicious Detections", threatIntelligence.malicious_detections],
                ["Suspicious Detections", threatIntelligence.suspicious_detections],
              ].map(([label, value]) => (
                <div key={label}>
                  <span>{label}</span>
                  <strong>{value ?? 0}</strong>
                </div>
              ))}
              </div>
            </div>

            <h3>IOC Enrichment Details ({threatIndicators.length})</h3>

            {threatIndicators.length === 0 ? (
              <p className="report-empty">
                No threat-intelligence enrichment records are available.
                Use the explicit VirusTotal lookup controls, then generate
                this report again to include the saved results.
              </p>
            ) : (
              <div className="report-list">
                {threatIndicators.map((indicator, index) => {
                  const stats =
                    indicator.last_analysis_stats &&
                    typeof indicator.last_analysis_stats === "object"
                      ? indicator.last_analysis_stats
                      : {};
                  const detections = Array.isArray(indicator.detections)
                    ? indicator.detections
                    : [];

                  let trustedPermalink = null;
                  if (typeof indicator.permalink === "string") {
                    try {
                      const parsedUrl = new URL(indicator.permalink);
                      if (
                        parsedUrl.protocol === "https:" &&
                        (parsedUrl.hostname === "virustotal.com" ||
                          parsedUrl.hostname.endsWith(".virustotal.com"))
                      ) {
                        trustedPermalink = parsedUrl.href;
                      }
                    } catch {
                      trustedPermalink = null;
                    }
                  }

                  return (
                    <div
                      className="report-list-item"
                      key={`${indicator.ioc_type || "ioc"}-${indicator.value || index}-${index}`}
                    >
                      <div>
                        <strong>
                          {String(indicator.ioc_type || "IOC").toUpperCase()}
                        </strong>

                        <p>
                          <code>{indicator.value || "N/A"}</code>
                        </p>

                        <p>
                          <strong>Enrichment Status:</strong>{" "}
                          {indicator.enrichment_status || "Unknown"}
                        </p>

                        <p>
                          <strong>Source:</strong>{" "}
                          {indicator.enrichment_source || "N/A"}
                        </p>

                        <p>
                          <strong>VirusTotal Report:</strong>{" "}
                          {indicator.found === true
                            ? "Report found"
                            : indicator.found === false
                              ? "No report found"
                              : "Not available"}
                        </p>

                        {indicator.reputation != null && (
                          <p>
                            <strong>Reputation:</strong>{" "}
                            {indicator.reputation}
                          </p>
                        )}

                        <p>
                          <strong>Malicious:</strong> {stats.malicious ?? 0}
                          {" | "}
                          <strong>Suspicious:</strong> {stats.suspicious ?? 0}
                          {" | "}
                          <strong>Harmless:</strong> {stats.harmless ?? 0}
                          {" | "}
                          <strong>Undetected:</strong> {stats.undetected ?? 0}
                        </p>

                        {detections.length > 0 && (
                          <>
                            <strong>Detection Engines</strong>
                            <ul>
                              {detections.map((detection, detectionIndex) => (
                                <li key={`${detection.engine || "engine"}-${detectionIndex}`}>
                                  {detection.engine || "Unknown engine"}
                                  {" â€” "}
                                  {detection.result || detection.category || "Detection"}
                                </li>
                              ))}
                            </ul>
                          </>
                        )}

                        {trustedPermalink && (
                          <p>
                            <a
                              href={trustedPermalink}
                              target="_blank"
                              rel="noopener noreferrer"
                            >
                              View VirusTotal Report
                            </a>
                          </p>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            <p className="report-description">
              VirusTotal results are supplementary threat-intelligence evidence.
              Zero detections, an unavailable report, or an unsupported IOC does
              not prove that an indicator or sample is safe. These results do not
              change the platform's static risk score.
            </p>
          </div>
        )}

        {/* STATIC SUMMARY */}

        {!isDynamicReport && (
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

        )}

        {/* CONCLUSION */}

        <div className="report-block report-conclusion">
          <h3>Conclusion</h3>

          <p>
            {report.conclusion ||
              "No conclusion available."}
          </p>
        </div>

        <footer className="report-footer">
          <span>{PRODUCT_NAME}</span>
          <span>Evidence-led assessment · Report v{report.report_version || "1.0"}</span>
        </footer>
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
                  <th>Static observations</th>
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
                      <td>{Number.isInteger(item.instruction_count_sampled) ? (
                        <details>
                          <summary>{item.instruction_count_sampled} sampled instructions</summary>
                          <p>Incoming references sampled: {item.incoming_references_sampled}</p>
                          <p>Branches: {item.control_flow?.branches ?? "N/A"} · Calls: {item.control_flow?.calls ?? "N/A"}</p>
                          {item.mnemonics?.length > 0 && <p>{item.mnemonics.map(([name, count]) => name + " " + count).join(", ")}</p>}
                          {item.decompilation && <p>Decompilation: {item.decompilation.status}
                            {item.decompilation.lines_sampled != null && " · " + item.decompilation.lines_sampled + " sampled lines"}</p>}
                        </details>
                      ) : "N/A"}</td>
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
   * IOC ENRICHMENT UI
   * ======================================================
   */

  function renderIOCEnrichment() {
    function getEnrichmentStatus(status) {
      switch (status) {
        case "completed":
          return "Enriched";
        case "pending":
          return "Pending";
        case "enriching":
          return "Checking";
        case "failed":
          return "Failed";
        default:
          return status || "Not checked";
      }
    }

    return (
      <section className="ioc-enrichment-section">
        <h2>IOC Threat Intelligence</h2>

        <p>
          Check supported URLs, IP addresses, and domains with
          VirusTotal. External lookups occur only when you click
          the button.
        </p>

        {iocLoading && (
          <p role="status">Loading stored indicators...</p>
        )}

        {iocError && (
          <p className="error" role="alert">
            {iocError}
          </p>
        )}

        {!iocLoading && analysisIOCs.length === 0 && !iocError && (
          <p>No persisted IOCs are available for this analysis.</p>
        )}

        <div className="ioc-enrichment-list">
          {analysisIOCs.map((ioc) => {
            const stats =
              ioc.enrichment_data?.last_analysis_stats || {};
            const isEnriching = Boolean(enrichingIOCs[ioc.id]);
            const enrichmentData = ioc.enrichment_data;

            return (
              <article
                className="ioc-enrichment-card"
                key={ioc.id}
              >
                <div className="ioc-card-header">
                  <div>
                    <h3>
                      {String(ioc.ioc_type || "IOC").replaceAll("_", " ").toUpperCase()}
                    </h3>
                    <code className="ioc-value">{ioc.value}</code>
                  </div>

                  <span
                    className={`ioc-status ioc-status-${ioc.enrichment_status || "pending"}`}
                  >
                    {getEnrichmentStatus(ioc.enrichment_status)}
                  </span>
                </div>

                <div className="ioc-card-actions">
                  {ioc.enrichment_supported && (
                    <button
                      type="button"
                      onClick={() => handleIOCEnrichment(ioc.id)}
                      disabled={isEnriching || iocLoading}
                    >
                      {isEnriching
                        ? "Checking..."
                        : "Check with VirusTotal"}
                    </button>
                  )}

                  {iocCacheFlags[ioc.id] && (
                    <small>Cached result (no new lookup performed).</small>
                  )}

                  {!ioc.enrichment_supported && (
                    <small>
                      Enrichment is not supported for this indicator type.
                    </small>
                  )}
                </div>

                {enrichmentData && (
                  <div className="ioc-enrichment-results">
                    <h4>Threat Intelligence Results</h4>

                    <div className="ioc-stats">
                      <p>
                        <strong>Malicious:</strong>{" "}
                        {stats.malicious ?? "N/A"}
                      </p>
                      <p>
                        <strong>Suspicious:</strong>{" "}
                        {stats.suspicious ?? "N/A"}
                      </p>
                      <p>
                        <strong>Harmless:</strong>{" "}
                        {stats.harmless ?? "N/A"}
                      </p>
                      <p>
                        <strong>Undetected:</strong>{" "}
                        {stats.undetected ?? "N/A"}
                      </p>
                    </div>

                    {enrichmentData.reputation !== undefined &&
                      enrichmentData.reputation !== null && (
                        <p>
                          <strong>Reputation:</strong>{" "}
                          {enrichmentData.reputation}
                        </p>
                      )}

                    {enrichmentData.message && (
                      <p>{enrichmentData.message}</p>
                    )}

                    {virusTotalLink(enrichmentData.permalink) && (
                      <a
                        href={virusTotalLink(enrichmentData.permalink)}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        View VirusTotal Report
                      </a>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      </section>
    );
  }

  /*
   * ======================================================
   * DYNAMIC
   * ======================================================
   */

  function renderDynamicResult() {
    const behavior = dynamicResult?.behavior;
    if (!behavior) {
      return null;
    }

    if (behavior.execution_mode === "external") {
      return (
        <section className="results">
          <h2>External sandbox results</h2>
          <ExternalEvidence evidence={behavior} risk={behaviorRisk} />
        </section>
      );
    }

    const execution = Array.isArray(behavior.execution)
      ? behavior.execution
      : [];
    const processes = Array.isArray(behavior.processes)
      ? behavior.processes
      : [];
    const processTree = Array.isArray(behavior.process_tree)
      ? behavior.process_tree
      : [];
    const files = Array.isArray(behavior.files)
      ? behavior.files
      : [];
    const network = Array.isArray(behavior.network)
      ? behavior.network
      : [];
    const correlations = Array.isArray(behavior.correlations)
      ? behavior.correlations
      : [];

    const riskDisplay = formatBehaviorRisk(behaviorRisk);
    const isSynthetic =
      behavior.execution_mode === "synthetic" ||
      behavior.execution_type === "synthetic_test";

    function formatBehaviorName(value) {
      return String(value || "Unknown behavior")
        .replaceAll("_", " ")
        .replace(/\b\w/g, (letter) => letter.toUpperCase());
    }

    function formatTimestamp(value) {
      if (!value) return "N/A";
      const date = new Date(value);
      if (Number.isNaN(date.getTime())) return String(value);
      return date.toLocaleString();
    }

    function renderProcessNode(node, index = 0) {
      if (!node || typeof node !== "object") {
        return null;
      }

      const children = Array.isArray(node.children)
        ? node.children
        : [];

      return (
        <details
          key={`process-node-${node.pid ?? index}-${index}`}
          open
          style={{ marginBottom: "8px" }}
        >
          <summary style={{ cursor: "pointer" }}>
            <strong>{node.command || node.name || "Unknown process"}</strong>
            {node.pid != null && (
              <span> Ãƒâ€šÃ‚Â· PID {node.pid}</span>
            )}
            {node.ppid != null && (
              <span> Ãƒâ€šÃ‚Â· PPID {node.ppid}</span>
            )}
          </summary>

          {(node.timestamp || node.start_time) && (
            <p>
              <strong>Observed:</strong>{" "}
              {formatTimestamp(node.timestamp || node.start_time)}
            </p>
          )}

          {children.length > 0 && (
            <div style={{ marginLeft: "18px", marginTop: "8px" }}>
              {children.map((child, childIndex) =>
                renderProcessNode(child, childIndex)
              )}
            </div>
          )}
        </details>
      );
    }

    function buildProcessTree(nodes) {
      if (!nodes.length) return [];

      const hasChildren = nodes.some(
        (node) => Array.isArray(node?.children)
      );
      if (hasChildren) return nodes;

      const map = new Map();
      const roots = [];

      nodes.forEach((node, index) => {
        if (!node || typeof node !== "object") return;
        const pid = node.pid ?? `node-${index}`;
        map.set(String(pid), { ...node, children: [] });
      });

      map.forEach((node) => {
        const parentId = node.ppid;
        const parent = map.get(String(parentId));
        if (parent && String(parentId) !== String(node.pid)) {
          parent.children.push(node);
        } else {
          roots.push(node);
        }
      });

      return roots;
    }

    const displayProcessTree = buildProcessTree(processTree);

    return (
      <div className="results">
        <section>
          <h2>{isSynthetic ? "Synthetic Sandbox Test Results" : "Dynamic Analysis Results"}</h2>
          {isSynthetic && (
            <p>
              {behavior.sample_transferred === false ?
                "Prepared demonstration telemetry. The sample was neither transferred nor executed." :
                "Controlled sandbox telemetry for process and filesystem monitoring. The uploaded sample was not executed."}
            </p>
          )}

          <div className="risk-summary">
            <div className="risk-card">
              <strong>Processes</strong>
              <span>{processes.length}</span>
            </div>
            <div className="risk-card">
              <strong>File Events</strong>
              <span>{files.length}</span>
            </div>
            <div className="risk-card">
              <strong>Network Events</strong>
              <span>{network.length}</span>
            </div>
            <div className="risk-card">
              <strong>Correlations</strong>
              <span>{correlations.length}</span>
            </div>
          </div>
        </section>

        <section>
          <h2>Behavioral Risk</h2>
          <div className="risk-summary">
            <div className="risk-card">
              <strong>Risk Score</strong>
              <span>{riskDisplay.score}</span>
            </div>
            <div className="risk-card">
              <strong>Severity</strong>
              <span>{riskDisplay.severity}</span>
            </div>
            <div className="risk-card">
              <strong>Correlations Analyzed</strong>
              <span>
                {behaviorRisk?.correlations_analyzed ?? correlations.length}
              </span>
            </div>
          </div>

          {behaviorRisk?.assessment && (
            <p>
              <strong>Assessment:</strong>{" "}
              {behaviorRisk.assessment}
            </p>
          )}
        </section>

        <section>
          <h2>Execution Evidence ({execution.length})</h2>
          {!execution.length ? (
            <p>No execution evidence was recorded.</p>
          ) : (
            <div className="evidence-table-wrapper">
              <table className="evidence-table">
                <thead>
                  <tr>
                    <th>Command</th>
                    <th>Exit Code</th>
                    <th>Duration</th>
                    <th>Timed Out</th>
                  </tr>
                </thead>
                <tbody>
                  {execution.map((event, index) => (
                    <tr key={`execution-${index}`}>
                      <td>
                        <code>
                          {Array.isArray(event.command)
                            ? event.command.join(" ")
                            : String(event.command || "N/A")}
                        </code>
                      </td>
                      <td>{event.exit_code ?? "N/A"}</td>
                      <td>
                        {event.duration_seconds != null
                          ? `${Number(event.duration_seconds).toFixed(3)} s`
                          : "N/A"}
                      </td>
                      <td>{event.timed_out ? "Yes" : "No"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section>
          <h2>Process Activity ({processes.length})</h2>
          {!processes.length ? (
            <p>No process activity was observed.</p>
          ) : (
            <div className="evidence-table-wrapper">
              <table className="evidence-table">
                <thead>
                  <tr>
                    <th>PID</th>
                    <th>PPID</th>
                    <th>Command</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {processes.map((process, index) => (
                    <tr key={`process-${index}`}>
                      <td>{process.pid ?? "N/A"}</td>
                      <td>{process.ppid ?? "N/A"}</td>
                      <td><code>{process.command || "N/A"}</code></td>
                      <td>{formatTimestamp(process.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section>
          <h2>Process Tree ({processTree.length})</h2>
          {!displayProcessTree.length ? (
            <p>No process tree was recorded.</p>
          ) : (
            <div>
              {displayProcessTree.map((node, index) =>
                renderProcessNode(node, index)
              )}
            </div>
          )}
        </section>

        <section>
          <h2>Filesystem Activity ({files.length})</h2>
          {!files.length ? (
            <p>No filesystem activity was observed.</p>
          ) : (
            <div className="evidence-table-wrapper">
              <table className="evidence-table">
                <thead>
                  <tr>
                    <th>Path</th>
                    <th>Event</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {files.map((file, index) => (
                    <tr key={`file-${index}`}>
                      <td><code>{file.path || "N/A"}</code></td>
                      <td>{file.event_type || "N/A"}</td>
                      <td>{formatTimestamp(file.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section>
          <h2>Network Activity ({network.length})</h2>
          {!network.length ? (
            <p>
              No network activity was observed. The current Docker sandbox
              uses network isolation.
            </p>
          ) : (
            <div className="evidence-table-wrapper">
              <table className="evidence-table">
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Destination</th>
                    <th>Port</th>
                    <th>Protocol</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {network.map((event, index) => (
                    <tr key={`network-${index}`}>
                      <td>{event.event_type || "N/A"}</td>
                      <td><code>{event.destination || "N/A"}</code></td>
                      <td>{event.port ?? "N/A"}</td>
                      <td>{event.protocol || "N/A"}</td>
                      <td>{formatTimestamp(event.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section>
          <h2>Behavioral Correlations ({correlations.length})</h2>
          {!correlations.length ? (
            <p>No behavioral correlations were detected.</p>
          ) : (
            <div className="risk-correlation-list">
              {correlations.map((correlation, index) => {
                const evidence = Array.isArray(correlation.evidence)
                  ? correlation.evidence
                  : [];
                const confidence =
                  correlation.confidence != null
                    ? Math.round(Number(correlation.confidence) * 100)
                    : null;

                return (
                  <div
                    className="risk-correlation-card"
                    key={`behavior-correlation-${index}`}
                  >
                    <div className="risk-correlation-top">
                      <div>
                        <h4>
                          {formatBehaviorName(correlation.behavior)}
                        </h4>
                        <span className="risk-correlation-type">
                          {correlation.relationship || "behavioral correlation"}
                        </span>
                      </div>
                      <span className="risk-correlation-severity">
                        {String(
                          correlation.severity || "observed"
                        ).toUpperCase()}
                      </span>
                    </div>

                    <p className="risk-correlation-description">
                      {correlation.description ||
                        "Related behavioral evidence was observed."}
                    </p>

                    <div className="risk-summary">
                      {confidence != null && (
                        <div className="risk-card">
                          <strong>Confidence</strong>
                          <span>{confidence}%</span>
                        </div>
                      )}
                      {correlation.time_difference_seconds != null && (
                        <div className="risk-card">
                          <strong>Time Difference</strong>
                          <span>
                            {Number(
                              correlation.time_difference_seconds
                            ).toFixed(3)} s
                          </span>
                        </div>
                      )}
                      <div className="risk-card">
                        <strong>Evidence</strong>
                        <span>{evidence.length}</span>
                      </div>
                    </div>

                    {evidence.length > 0 && (
                      <div className="evidence-table-wrapper">
                        <table className="evidence-table">
                          <thead>
                            <tr>
                              <th>Evidence Type</th>
                              <th>Details</th>
                            </tr>
                          </thead>
                          <tbody>
                            {evidence.map((item, evidenceIndex) => {
                              const type =
                                item?.type ||
                                item?.event_type ||
                                "Evidence";
                              const details =
                                item?.command ||
                                item?.path ||
                                item?.destination ||
                                item?.description ||
                                JSON.stringify(item);

                              return (
                                <tr
                                  key={`correlation-evidence-${index}-${evidenceIndex}`}
                                >
                                  <td>{type}</td>
                                  <td><code>{String(details)}</code></td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {riskDisplay.findings.length > 0 && (
            <section>
              <h2>
                Behavioral Risk Findings ({riskDisplay.findings.length})
              </h2>
              <div className="risk-finding-list">
                {riskDisplay.findings.map((finding, index) => (
                  <div
                    className="risk-finding"
                    key={`behavior-finding-${index}`}
                  >
                    <div className="risk-finding-content">
                      <div className="risk-finding-header">
                        <strong>
                          {formatBehaviorName(finding.indicator)}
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
                ))}
              </div>
            </section>
          )}
      </div>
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
          {data.strings?.base64_candidates > 0 && (
            <p>Printable Base64 candidates {data.strings.base64_candidates}. Review the extracted strings in context.</p>
          )}
        </section>

        {renderHashes(data.hashes)}

        {renderIOCs(data.iocs)}

        <AdvancedStatic result={data.advanced_static} />

        {data.pe && (
          <section>
            <h2>{data.pe.image_kind === "DLL" ? "PE DLL analysis" : "PE Analysis"}</h2>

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
          {data.provenance?.mode === "passive_static" && <p>Source: isolated Ghidra headless worker. Static evidence only.</p>}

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
          {data.architecture && <p><strong>Architecture:</strong> {data.architecture.processor} · {data.architecture.bits}-bit · {data.architecture.endian} endian</p>}
        </section>

        {renderFunctions(
          data.functions
        )}

        {renderImports(data.imports)}
        {data.exports?.length > 0 && <section>
          <h2>Exports ({data.exports.length})</h2>
          <ul>{data.exports.map((entry, index) => <li key={index}>{entry.name} · <code>{entry.address}</code></li>)}</ul>
        </section>}

        {renderStrings(data.strings)}
      </div>
    );
  }

  /*
   * ======================================================
   * PAGE
   * ======================================================
   */

  const sections = ["Overview", "Static analysis", "Dynamic evidence", "Intelligence & IOCs", "Relationships", "Reports"];
  const hasStaticResult = resultType === "static" && Boolean(result);
  const ready = analysisStatus === "completed";
  const staticSource = ready && analysisType === "static";
  const peSections = result?.pe?.sections;
  const hasEntropy = Array.isArray(peSections) && peSections.some(({ entropy }) => Number.isFinite(entropy));

  return (
    <div className="workspace-shell">
      <a className="workspace-skip" href="#workspace">Skip to workspace</a>
      <aside className="workspace-sidebar" aria-label="Workspace navigation">
        <a href="#workspace" className="workspace-brand"><img src={rudraxLogo} alt="" width="36" height="36" /><strong>{PRODUCT_NAME}<small>{PRODUCT_TAGLINE}</small></strong></a>
        <nav aria-label="Workspace">
          <a href="#workspace"><span aria-hidden="true">▦</span> Workspace</a>
          <a href="#new-analysis"><span aria-hidden="true">＋</span> New analysis</a>
          <a href="#investigation"><span aria-hidden="true">◇</span> Investigation</a>
        </nav>
        <div className="workspace-sidebar-note"><span className="workspace-status available">{cloudMode ? "Hosted demo" : "Local workspace"}</span><p>Real malware execution disabled</p></div>
      </aside>
      <main className="analysis-page workspace-main">
        <Dashboard revision={analysisId + analysisStatus + (sample?.id || "")} onOpen={openAnalysis} onProviders={setProviders} />
        <section id="new-analysis" className="workspace-section workspace-card" aria-labelledby="intake-title">
          <div className="section-heading"><h2 id="intake-title">New analysis</h2><span className="workspace-tag">Sample intake</span></div>
          <FileUpload onUploadSuccess={handleUploadSuccess} />
          {sample && <div className="workspace-sample">
            <h3>{sample.filename}</h3>
            <dl><div><dt>Sample ID</dt><dd><code>{sample.id}</code></dd></div><div><dt>SHA-256</dt><dd><code>{sample.sha256}</code></dd></div></dl>
            <div className="workspace-actions">
              <button className="workspace-primary" type="button" onClick={() => createAnalysis("static")} disabled={startingAnalysis}>{startingAnalysis ? "Starting…" : "Start static analysis"}</button>
              {!cloudMode && <button type="button" onClick={() => createAnalysis("ghidra")} disabled={providers.ghidra?.status !== "available" || startingAnalysis || /\.(c|cc|cpp|h|hpp|py|js|jsx|ts|tsx|java|go|rs|php|rb|sh|ps1|bat|cmd|txt|md)$/i.test(sample.filename || "")}>Start Ghidra analysis</button>}
              {!cloudMode && <button type="button" onClick={() => createAnalysis("dynamic", "synthetic")} disabled={startingAnalysis}>Start Docker synthetic test</button>}
            </div>
            {!cloudMode && providers.ghidra?.status === "unavailable" && <p className="workspace-muted">The isolated Ghidra worker is unavailable.</p>}
            {!cloudMode && <p className="workspace-muted">Docker synthetic testing transfers the sample into a local sandbox and generates controlled telemetry. Execution stays disabled.</p>}
          </div>}
        </section>

        <section id="investigation" className="workspace-section" aria-labelledby="current-investigation">
          <div className="workspace-investigation-heading"><h2 id="current-investigation">Investigation</h2>
            {analysisStatus && <span className={"workspace-status " + analysisStatus}>{getStatusLabel(analysisStatus)}</span>}
          </div>
          <form className="workspace-card workspace-lookup" onSubmit={(event) => { event.preventDefault(); openAnalysis(lookupId.trim()); }}>
            <label htmlFor="analysis-id">Find an investigation by ID</label>
            <div className="workspace-actions"><input id="analysis-id" value={lookupId}
              onChange={(event) => setLookupId(event.target.value)} placeholder="Analysis UUID" required />
              <button type="submit">Open investigation</button></div>
            {analysisId && <p className="workspace-muted"><span>Current ID </span><code>{analysisId}</code></p>}
          </form>
          {error && <p role="alert" className="workspace-notice">{error}</p>}
          {renderAnalysisStatus()}
          <nav className="workspace-tabs" aria-label="Investigation sections">
            {sections.map((label) => <button type="button" key={label} aria-pressed={section === label}
              onClick={() => setSection(label)}>{label}</button>)}
          </nav>
          <div hidden={section !== "Overview"}>
            {hasStaticResult ? renderRiskAssessment() : <div className="workspace-card">
              <h3>{ready ? "Stage complete" : "Investigation overview"}</h3>
              <p className="workspace-muted">{ready ? "Review the results in the corresponding evidence section." : "Run a new analysis or open a recent investigation to see its results."}</p>
            </div>}
          </div>
          <div hidden={section !== "Static analysis"}>
            {section === "Static analysis" && hasStaticResult && hasEntropy && <section className="workspace-card">
              <h3>PE section entropy</h3>
              <ul className="workspace-entropy">{peSections.filter(({ entropy }) => Number.isFinite(entropy)).map((entry, index) =>
                <li key={entry.name + index}><span>{entry.name || "Unnamed"}</span><meter min="0" max="8" value={entry.entropy}>{entry.entropy}</meter><strong>{entry.entropy.toFixed(2)} / 8</strong></li>)}</ul>
            </section>}
            {section === "Static analysis" && (hasStaticResult ? renderStaticResult(result) :
              resultType === "ghidra" && result ? renderGhidraResult(result) :
              <p className="workspace-empty">Open a completed static or Ghidra result to view file evidence.</p>)}
          </div>
          <div hidden={section !== "Dynamic evidence"}>
            {section === "Dynamic evidence" && (resultType === "dynamic" ? renderDynamicResult() : <div className="workspace-card">
              <h3>Behavior observations</h3><p className="workspace-muted">Prepared behavior is available for the original workstation and gateway notes. Synthetic and unverified observations have N/A for behavior risk.</p>
              {staticSource && result?.syntheticDemoAvailable && <button type="button" disabled={startingAnalysis} onClick={loadDemoBehavior}>Load synthetic demo behavior</button>}
              {hasStaticResult && analysisId && cloudMode && <p className="workspace-muted">External sandbox controls are in Intelligence &amp; IOCs.</p>}
            </div>)}
          </div>
          <div hidden={section !== "Intelligence & IOCs"}>
            {hasStaticResult && analysisId ? <><AnalysisProviders key={analysisId} analysisId={analysisId} />{renderIOCEnrichment()}</> :
              <p className="workspace-empty">Open a completed static investigation to view indicators and provider options.</p>}
          </div>
          <div hidden={section !== "Relationships"}>
            {section === "Relationships" && <><AnalysisComparison /><CrossSampleCorrelation /></>}
          </div>
          <div hidden={section !== "Reports"} className={section === "Reports" ? "active-report-panel" : ""}>
            {ready && ["static", "dynamic"].includes(analysisType) ?
              <div className="workspace-card"><h3>Evidence report</h3><p className="workspace-muted">Build a deterministic report from the current evidence.</p>
                <button type="button" onClick={generateReport} disabled={reportLoading || loading}>{reportLoading ? "Generating…" : "Generate technical evidence report"}</button>
              </div> : <p className="workspace-empty">Reports become available after an eligible analysis completes.</p>}
            {renderInvestigationReport()}
            {hasStaticResult && analysisId && <InvestigationReports key={analysisId} analysisId={analysisId} />}
          </div>
        </section>
      </main>
    </div>
  );
}
