from __future__ import annotations

from typing import Any


def _safe_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    return {}


def _safe_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return []


def build_analysis_report(
    static_result: dict[str, Any],
    risk_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Build a normalized investigation report from
    static-analysis and risk-analysis results.

    This report is a summary of observed evidence.
    It does not determine whether a sample is malicious.
    """

    static_result = _safe_dict(static_result)
    risk_result = _safe_dict(risk_result)

    hashes = _safe_dict(
        static_result.get("hashes")
    )

    strings = _safe_dict(
        static_result.get("strings")
    )

    iocs = _safe_dict(
        static_result.get("iocs")
    )

    pe = static_result.get("pe")

    findings = _safe_list(
        risk_result.get("findings")
    )

    correlations = _safe_list(
        risk_result.get("correlations")
    )

    ioc_counts = _safe_dict(
        risk_result.get("ioc_counts")
    )

    report = {
        "report_version": "1.0",

        "sample": {
            "filename": static_result.get(
                "filename"
            ),
            "size": static_result.get(
                "size"
            ),
            "file_type": static_result.get(
                "file_type"
            ),
            "mime_type": static_result.get(
                "mime_type"
            ),
            "entropy": static_result.get(
                "entropy"
            ),
        },

        "hashes": {
            "md5": hashes.get("md5"),
            "sha1": hashes.get("sha1"),
            "sha256": hashes.get("sha256"),
        },

        "risk": {
            "score": risk_result.get(
                "score"
            ),
            "severity": risk_result.get(
                "severity"
            ),
            "assessment": risk_result.get(
                "assessment"
            ),
        },

        "findings": findings,

        "correlations": correlations,

        "iocs": {
            "urls": _safe_list(
                iocs.get("urls")
            ),
            "ips": _safe_list(
                iocs.get("ips")
            ),
            "domains": _safe_list(
                iocs.get("domains")
            ),
            "file_paths": _safe_list(
                iocs.get("file_paths")
            ),
            "registry_keys": _safe_list(
                iocs.get("registry_keys")
            ),
            "commands": _safe_list(
                iocs.get("commands")
            ),
            "emails": _safe_list(
                iocs.get("emails")
            ),
        },

        "ioc_counts": ioc_counts,

        "static_summary": {
            "strings": strings.get(
                "count",
                len(
                    _safe_list(
                        strings.get(
                            "values"
                        )
                    )
                ),
            ),
            "pe_present": isinstance(
                pe,
                dict,
            ),
            "imports_analyzed":
                risk_result.get(
                    "imports_analyzed",
                    0,
                ),
        },

        "conclusion": (
            "This report summarizes observable "
            "static-analysis indicators and "
            "correlations. It should be used as "
            "investigation evidence and is not, "
            "by itself, a determination that the "
            "sample is malicious."
        ),
    }

    return report