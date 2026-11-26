from __future__ import annotations

from typing import Any


BEHAVIOR_SCORES = {
    "process_file_activity": 8,
    "process_network_activity": 12,
    "process_file_network_activity": 20,
}


def _safe_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return []


def _confidence_multiplier(confidence: Any) -> float:
    if not isinstance(confidence, (int, float)):
        return 1.0

    return max(0.0, min(float(confidence), 1.0))


def has_verified_behavior_evidence(
    execution_mode: str | None,
    behavior_report: Any,
) -> bool:
    """Require verification from the server-side producer of stored evidence."""
    return (
        execution_mode == "real"
        and isinstance(behavior_report, dict)
        and behavior_report.get("execution_mode") == "real"
        and behavior_report.get("execution_type") != "synthetic_test"
        and behavior_report.get("sample_executed") is True
        and behavior_report.get("real_malware_execution") is True
        and behavior_report.get("evidence_verified") is True
    )


def unassessed_behavior_risk(*, synthetic: bool = False) -> dict[str, Any]:
    assessment = (
        "Synthetic sandbox activity is not assessed for malware risk."
        if synthetic
        else "Malware risk is unavailable without verified dynamic evidence."
    )
    return {
        "status": "not_assessed",
        "score": None,
        "severity": None,
        "findings": [],
        "assessment": assessment,
    }


def assess_external_behavior(status: str, report: Any) -> dict[str, Any]:
    if (
        status == "completed" and isinstance(report, dict)
        and report.get("execution_mode") == "external"
        and report.get("evidence_verified") is True
        and report.get("coverage") == "task_report"
        and report.get("correlations")
    ):
        return calculate_behavior_risk(report)
    return unassessed_behavior_risk()


def calculate_behavior_risk(
    behavior_report: dict[str, Any],
) -> dict[str, Any]:
    """
    Calculate a risk score from correlated behavioral evidence.

    The score summarizes observed sandbox behavior. It does not,
    by itself, determine that a sample is malicious.
    """

    findings: list[dict[str, Any]] = []

    correlations = _safe_list(
        behavior_report.get("correlations")
    )

    for correlation in correlations:
        if not isinstance(correlation, dict):
            continue

        behavior = str(
            correlation.get("behavior", "unknown")
        )

        base_points = BEHAVIOR_SCORES.get(behavior, 0)

        if base_points <= 0:
            continue

        confidence = _confidence_multiplier(
            correlation.get("confidence", 1.0)
        )

        points = round(base_points * confidence)

        if points <= 0:
            continue



        evidence = _safe_list(
            correlation.get("evidence")
        )

        findings.append(
            {
                "category": "behavior",
                "indicator": behavior,
                "points": points,
                "base_points": base_points,
                "confidence": confidence,
                "evidence_count": len(evidence),
                "description": correlation.get(
                    "description",
                    "Correlated behavioral activity detected.",
                ),
            }
        )

    strongest = {}
    for finding in findings:
        name = finding["indicator"]
        if name not in strongest or strongest[name]["points"] < finding["points"]:
            strongest[name] = finding
    findings = list(strongest.values())
    score = min(sum(item["points"] for item in findings), 100)

    if score >= 70:
        severity = "high"
    elif score >= 40:
        severity = "medium"
    elif score >= 20:
        severity = "low"
    else:
        severity = "minimal"

    return {
        "status": "assessed",
        "score": score,
        "severity": severity,
        "findings": findings,
        "correlations_analyzed": len(correlations),
        "assessment": (
            "This score summarizes correlated behavioral "
            "evidence observed during sandbox execution. "
            "It is not, by itself, a determination that "
            "the sample is malicious."
        ),
    }