
from __future__ import annotations

from datetime import datetime
from typing import Any

from correlation.behavior_risk_scoring import unassessed_behavior_risk


def _safe_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    return {}


def _safe_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return []


def build_threat_intelligence_summary(
    ioc_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Build a summary of VirusTotal enrichment results
    from persisted IOC records.

    This function does not make external API requests.
    It only summarizes enrichment data already stored
    in the database.
    """

    records = _safe_list(ioc_records)

    supported_types = {"urls", "ips", "domains"}

    summary = {
        "provider": "VirusTotal",
        "total_iocs": 0,
        "supported_iocs": 0,
        "enriched_iocs": 0,
        "pending_iocs": 0,
        "enriching_iocs": 0,
        "failed_iocs": 0,
        "unsupported_iocs": 0,
        "not_found_iocs": 0,
        "malicious_detections": 0,
        "suspicious_detections": 0,
        "indicators": [],
    }

    indicators = []

    for record in records:
        if not isinstance(record, dict):
            continue

        summary["total_iocs"] += 1

        ioc_type = record.get("ioc_type", "unknown")
        value = record.get("value")
        status = record.get("enrichment_status", "pending")
        source = record.get("enrichment_source")

        supported = ioc_type in supported_types

        if supported:
            summary["supported_iocs"] += 1
        else:
            summary["unsupported_iocs"] += 1

        if status == "completed":
            summary["enriched_iocs"] += 1
        elif status == "failed":
            if supported:
                summary["failed_iocs"] += 1
        elif status == "enriching":
            if supported:
                summary["enriching_iocs"] += 1
        elif status == "pending":
            if supported:
                summary["pending_iocs"] += 1

        enrichment = _safe_dict(record.get("enrichment_data"))

        stats = _safe_dict(
            enrichment.get("last_analysis_stats")
        )

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        if not isinstance(malicious, int) or isinstance(malicious, bool):
            malicious = 0

        if not isinstance(suspicious, int) or isinstance(suspicious, bool):
            suspicious = 0

        found = enrichment.get("found")

        if status == "completed":
            if found is False:
                summary["not_found_iocs"] += 1

            summary["malicious_detections"] += malicious
            summary["suspicious_detections"] += suspicious

        last_enriched_at = record.get("last_enriched_at")

        if isinstance(last_enriched_at, datetime):
            last_enriched_at = last_enriched_at.isoformat()
        elif last_enriched_at is not None:
            last_enriched_at = str(last_enriched_at)

        indicator = {
            "ioc_type": ioc_type,
            "value": value,
            "enrichment_supported": supported,
            "enrichment_status": status,
            "enrichment_source": source,
            "found": found,
            "reputation": enrichment.get("reputation"),
            "last_analysis_stats": stats,
            "detections": _safe_list(
                enrichment.get("detections")
            ),
            "permalink": enrichment.get("permalink"),
            "last_enriched_at": last_enriched_at,
        }

        indicators.append(indicator)

    summary["indicators"] = indicators

    return summary


def build_analysis_report(
    static_result: dict[str, Any] | None = None,
    risk_result: dict[str, Any] | None = None,
    dynamic_result: dict[str, Any] | None = None,
    sample_metadata: dict[str, Any] | None = None,
    threat_intelligence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Build an investigation report for either static
    analysis or synthetic sandbox testing.

    Synthetic activity is reported separately and is
    never represented as observed malware behavior.
    """

    if dynamic_result is not None:
        return build_dynamic_analysis_report(
            dynamic_result=dynamic_result,
            sample_metadata=sample_metadata,
        )

    return build_static_analysis_report(
        static_result=static_result or {},
        risk_result=risk_result,
        threat_intelligence=threat_intelligence,
        sample_metadata=sample_metadata,
    )


def build_static_analysis_report(
    static_result: dict[str, Any],
    risk_result: dict[str, Any] | None = None,
    threat_intelligence: dict[str, Any] | None = None,
    sample_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the existing static investigation report."""

    static_result = _safe_dict(static_result)
    risk_result = _safe_dict(risk_result)
    threat_intelligence = _safe_dict(threat_intelligence)
    sample_metadata = _safe_dict(sample_metadata)

    hashes = _safe_dict(static_result.get("hashes"))
    strings = _safe_dict(static_result.get("strings"))
    iocs = _safe_dict(static_result.get("iocs"))
    pe = static_result.get("pe")

    findings = _safe_list(risk_result.get("findings"))
    correlations = _safe_list(risk_result.get("correlations"))
    ioc_counts = _safe_dict(risk_result.get("ioc_counts"))

    return {
        "report_version": "1.1",
        "report_type": "static",

        "sample": {
            "filename": sample_metadata.get(
                "filename",
                static_result.get("filename"),
            ),
            "size": sample_metadata.get(
                "size",
                static_result.get("size"),
            ),
            "file_type": sample_metadata.get(
                "file_type",
                static_result.get("file_type"),
            ),
            "mime_type": sample_metadata.get(
                "mime_type",
                static_result.get("mime_type"),
            ),
            # Entropy is an analysis result, not a Sample DB field.
            "entropy": static_result.get("entropy"),
        },

        "hashes": {
            "md5": sample_metadata.get("md5", hashes.get("md5")),
            "sha1": sample_metadata.get("sha1", hashes.get("sha1")),
            "sha256": sample_metadata.get("sha256", hashes.get("sha256")),
        },

        "risk": {
            "score": risk_result.get("score"),
            "severity": risk_result.get("severity"),
            "assessment": risk_result.get("assessment"),
        },

        "findings": findings,
        "correlations": correlations,

        "iocs": {
            "urls": _safe_list(iocs.get("urls")),
            "ips": _safe_list(iocs.get("ips")),
            "domains": _safe_list(iocs.get("domains")),
            "file_paths": _safe_list(iocs.get("file_paths")),
            "registry_keys": _safe_list(iocs.get("registry_keys")),
            "commands": _safe_list(iocs.get("commands")),
            "emails": _safe_list(iocs.get("emails")),
        },

        "ioc_counts": ioc_counts,

        "threat_intelligence": threat_intelligence,

        "static_summary": {
            "strings": strings.get(
                "count",
                len(_safe_list(strings.get("values"))),
            ),
            "pe_present": isinstance(pe, dict),
            "imports_analyzed": risk_result.get(
                "imports_analyzed",
                0,
            ),
        },

        "conclusion": (
            "This report summarizes observable static-analysis "
            "indicators, correlations, and available external "
            "threat-intelligence enrichment. Threat-intelligence "
            "results are supplementary evidence and should not "
            "be treated as a definitive malware verdict. A missing "
            "VirusTotal result or zero detections does not establish "
            "that an indicator or sample is safe. This report should "
            "be used as investigation evidence and is not, by itself, "
            "a determination that the sample is malicious."
        ),
    }


def build_dynamic_analysis_report(
    dynamic_result: dict[str, Any],
    sample_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Build a report from synthetic sandbox test evidence.

    The uploaded sample is not executed. The report describes
    controlled test activity used to validate monitoring.
    """

    dynamic_result = _safe_dict(dynamic_result)
    sample_metadata = _safe_dict(sample_metadata)

    execution = _safe_list(dynamic_result.get("execution"))
    processes = _safe_list(dynamic_result.get("processes"))
    process_tree = _safe_list(dynamic_result.get("process_tree"))
    files = _safe_list(dynamic_result.get("files"))
    network = _safe_list(dynamic_result.get("network"))
    correlations = _safe_list(dynamic_result.get("correlations"))

    normalized_correlations = []

    for correlation in correlations:
        if not isinstance(correlation, dict):
            continue

        normalized_correlations.append({
            "name": correlation.get(
                "behavior",
                "synthetic_behavior_correlation",
            ),
            "severity": correlation.get(
                "severity",
                "informational",
            ),
            "description": correlation.get(
                "description",
                "Synthetic sandbox activity was correlated.",
            ),
            "indicators": [],
            "confidence": correlation.get("confidence"),
            "evidence": _safe_list(
                correlation.get("evidence")
            ),
        })

    sample = {
        "filename": sample_metadata.get("filename"),
        "size": sample_metadata.get("size"),
        "file_type": sample_metadata.get("file_type"),
        "mime_type": sample_metadata.get("mime_type"),
        "entropy": None,
    }

    hashes = {
        "md5": sample_metadata.get("md5"),
        "sha1": sample_metadata.get("sha1"),
        "sha256": sample_metadata.get("sha256"),
    }

    return {
        "report_version": "1.1",
        "report_type": "dynamic",

        "execution_mode": "synthetic",

        "sample": sample,
        "hashes": hashes,

        "risk": unassessed_behavior_risk(synthetic=True),

        "findings": [],
        "correlations": normalized_correlations,

        "iocs": {
            "urls": [],
            "ips": [],
            "domains": [],
            "file_paths": [],
            "registry_keys": [],
            "commands": [],
            "emails": [],
        },

        "ioc_counts": {},

        "dynamic_summary": {
            "execution_mode": "synthetic",
            "execution_type": "synthetic_test",
            "environment": dynamic_result.get(
                "environment",
                "Alpine Linux 3.20",
            ),
            "sample_transferred": dynamic_result.get(
                "sample_transferred",
                True,
            ),
            "sample_executed": False,
            "real_malware_execution": False,

            "execution": execution,
            "processes": processes,
            "process_tree": process_tree,
            "files": files,
            "network": network,
            "correlations": correlations,

            "execution_count": len(execution),
            "process_count": len(processes),
            "file_event_count": len(files),
            "network_event_count": len(network),
            "correlation_count": len(correlations),
        },

        "conclusion": (
            "This report contains synthetic sandbox test activity. "
            "The uploaded sample was transferred into the sandbox "
            "but was not executed. The recorded process, filesystem, "
            "network, and correlation events describe controlled "
            "test activity used to validate the monitoring pipeline. "
            "They are not observed malware behavior and must not be "
            "interpreted as evidence that the uploaded sample "
            "performed these actions."
        ),
    }
