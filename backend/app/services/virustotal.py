
from __future__ import annotations

import requests

from backend.app.core.config import settings


VT_BASE_URL = "https://www.virustotal.com/api/v3"
REQUEST_TIMEOUT = 20


class VirusTotalError(Exception):
    """Raised when VirusTotal lookup fails."""


def get_file_report(sha256: str) -> dict:
    """Look up a file by SHA-256. Does not upload the file."""
    if not settings.virustotal_api_key:
        raise VirusTotalError("VirusTotal API key is not configured.")

    if (
        len(sha256) != 64
        or any(c not in "0123456789abcdefABCDEF" for c in sha256)
    ):
        raise ValueError("Invalid SHA-256 hash.")

    try:
        response = requests.get(
            f"{VT_BASE_URL}/files/{sha256.lower()}",
            headers={
                "x-apikey": settings.virustotal_api_key,
                "Accept": "application/json",
            },
            timeout=REQUEST_TIMEOUT,
        )
    except requests.Timeout as exc:
        raise VirusTotalError("VirusTotal request timed out.") from exc
    except requests.RequestException as exc:
        raise VirusTotalError("Could not connect to VirusTotal.") from exc

    if response.status_code == 404:
        return {
            "not_found": True,
            "sha256": sha256.lower(),
        }

    if response.status_code == 401:
        raise VirusTotalError("VirusTotal API key was rejected.")

    if response.status_code == 403:
        raise VirusTotalError(
            "VirusTotal denied the request. Check your API access."
        )

    if response.status_code == 429:
        raise VirusTotalError(
            "VirusTotal rate limit reached. Try again later."
        )

    if not response.ok:
        raise VirusTotalError(
            f"VirusTotal returned HTTP {response.status_code}."
        )

    try:
        return response.json()
    except requests.JSONDecodeError as exc:
        raise VirusTotalError(
            "VirusTotal returned invalid JSON."
        ) from exc


def normalize_report(report: dict) -> dict:
    """Extract the main useful fields from a VirusTotal v3 report."""

    if report.get("not_found"):
        sha256 = report.get("sha256")
        return {
            "source": "VirusTotal",
            "sha256": sha256,
            "found": False,
            "message": "No report found for this hash in VirusTotal.",
            "detections": [],
            "last_analysis_stats": {},
            "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
        }

    data = report.get("data", {})
    attributes = data.get("attributes", {})

    stats = attributes.get("last_analysis_stats") or {}
    engine_results = attributes.get("last_analysis_results") or {}

    detections = []
    for engine, result in engine_results.items():
        if result.get("category") in {"malicious", "suspicious"}:
            detections.append({
                "engine": engine,
                "category": result.get("category"),
                "result": result.get("result"),
            })

    sha256 = attributes.get("sha256") or data.get("id")

    return {
        "source": "VirusTotal",
        "sha256": sha256,
        "found": True,
        "meaningful_name": attributes.get("meaningful_name"),
        "file_type": attributes.get("type_description"),
        "reputation": attributes.get("reputation"),
        "times_submitted": attributes.get("times_submitted"),
        "last_analysis_date": attributes.get("last_analysis_date"),
        "last_analysis_stats": {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "undetected": stats.get("undetected", 0),
            "harmless": stats.get("harmless", 0),
            "timeout": stats.get("timeout", 0),
            "failure": stats.get("failure", 0),
            "type-unsupported": stats.get("type-unsupported", 0),
        },
        "tags": attributes.get("tags") or [],
        "detections": detections,
        "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
    }