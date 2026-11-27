
from __future__ import annotations

import base64
import ipaddress
import json
import re
from time import monotonic

from urllib.parse import quote, urlparse

import requests

from backend.app.core.config import settings
from backend.app.services.providers import ProviderError


VT_BASE_URL = "https://www.virustotal.com/api/v3"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class VirusTotalError(ProviderError):
    """Raised when VirusTotal lookup fails."""


# =========================================================
# COMMON HELPERS
# =========================================================

def _get_headers() -> dict:
    if settings.threat_intel_provider != "virustotal" or not settings.virustotal_api_key:
        raise VirusTotalError(
            "VirusTotal is unavailable.", code="unavailable"
        )

    return {
        "x-apikey": settings.virustotal_api_key,
        "Accept": "application/json",
    }


def _request_report(endpoint: str, value: str) -> dict:
    """
    Perform a read-only VirusTotal API lookup.

    Does not upload files or visit extracted URLs.
    """

    headers = _get_headers()
    deadline = monotonic() + settings.virustotal_timeout_seconds

    try:
        response = requests.get(
            f"{VT_BASE_URL}/{endpoint}",
            headers=headers,
            timeout=(min(5, settings.virustotal_timeout_seconds), settings.virustotal_timeout_seconds),
            stream=True,
            allow_redirects=False,
        )

    except requests.Timeout as exc:
        raise VirusTotalError(
            "VirusTotal request timed out.", code="timeout", retryable=True
        ) from exc

    except requests.RequestException as exc:
        raise VirusTotalError(
            "Could not connect to VirusTotal.", code="unavailable", retryable=True
        ) from exc

    try:
        if response.status_code == 404:
            return {
                "not_found": True,
                "value": value,
            }

        if response.status_code == 400:
            raise VirusTotalError(
                "VirusTotal rejected the indicator. "
                "Check its format."
            )

        if response.status_code == 401:
            raise VirusTotalError(
                "VirusTotal API key was rejected.", code="authentication_failed"
            )

        if response.status_code == 403:
            raise VirusTotalError(
                "VirusTotal denied the request. "
                "Check your API access and quota.", code="access_denied"
            )

        if response.status_code == 429:
            raise VirusTotalError(
                "VirusTotal rate limit reached. "
                "Try again later.", code="rate_limited", retryable=True
            )

        if response.status_code >= 500:
            raise VirusTotalError("VirusTotal is unavailable.", code="unavailable", retryable=True)

        if not 200 <= response.status_code < 300:
            raise VirusTotalError(
                f"VirusTotal returned HTTP "
                f"{response.status_code}."
            )

        try:
            content = bytearray()
            for chunk in response.iter_content(32 * 1024):
                if monotonic() > deadline:
                    raise VirusTotalError("VirusTotal request timed out.", code="timeout", retryable=True)
                if len(content) + len(chunk) > MAX_RESPONSE_BYTES:
                    raise VirusTotalError("VirusTotal response exceeded its size cap.", code="response_limit")
                content.extend(chunk)
            report = json.loads(content)

        except requests.Timeout as exc:
            raise VirusTotalError("VirusTotal request timed out.", code="timeout", retryable=True) from exc
        except requests.RequestException as exc:
            raise VirusTotalError("VirusTotal report transfer failed.", code="unavailable", retryable=True) from exc
        except ValueError as exc:
            raise VirusTotalError(
                "VirusTotal returned invalid JSON."
            ) from exc

        if not isinstance(report, dict):
            raise VirusTotalError(
                "VirusTotal returned an unexpected response."
            )

        return report
    finally:
        response.close()


# =========================================================
# INDICATOR VALIDATION
# =========================================================

def _validate_hash(value: str) -> str:
    value = value.strip().lower()

    valid_lengths = {32, 40, 64}

    if len(value) not in valid_lengths:
        raise ValueError(
            "Invalid file hash. Expected MD5, SHA-1 or SHA-256."
        )

    if not re.fullmatch(r"[0-9a-f]+", value):
        raise ValueError(
            "File hash must contain hexadecimal characters only."
        )

    return value


def _validate_ip(value: str) -> str:
    try:
        return ipaddress.ip_address(value.strip()).compressed

    except ValueError as exc:
        raise ValueError(
            "Invalid IP address."
        ) from exc


def _validate_domain(value: str) -> str:
    value = value.strip().rstrip(".").lower()

    if not value or len(value) > 253:
        raise ValueError("Invalid domain name.")

    if "://" in value or "/" in value or "@" in value:
        raise ValueError("Invalid domain name.")

    try:
        value = value.encode("idna").decode("ascii")

    except UnicodeError as exc:
        raise ValueError("Invalid domain name.") from exc

    labels = value.split(".")

    if len(labels) < 2:
        raise ValueError("Domain must contain at least one dot.")

    for label in labels:
        if (
            not label
            or len(label) > 63
            or not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                label,
            )
        ):
            raise ValueError("Invalid domain name.")

    return value


def _validate_url(value: str) -> str:
    value = value.strip()

    if len(value) > 2048:
        raise ValueError("URL is too long.")

    try:
        parsed = urlparse(value)

        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
        ):
            raise ValueError(
                "Only valid HTTP and HTTPS URLs are supported."
            )

        # Accessing port also validates malformed port values.
        _ = parsed.port

    except ValueError as exc:
        raise ValueError("Invalid URL.") from exc

    return value


# =========================================================
# VIRUSTOTAL URL IDENTIFIER
# =========================================================

def generate_url_id(url: str) -> str:
    """
    Generate the VirusTotal URL identifier.

    VirusTotal expects URL-safe Base64 without padding.
    This does not visit or resolve the URL.
    """

    url = _validate_url(url)

    encoded = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("ascii")

    return encoded.rstrip("=")


# =========================================================
# EXISTING FILE HASH LOOKUP
# =========================================================

def get_file_report(sha256: str) -> dict:
    """
    Look up a file by SHA-256.

    Does not upload the file.
    """

    sha256 = _validate_hash(sha256)

    if len(sha256) != 64:
        raise ValueError(
            "This function requires a SHA-256 hash."
        )

    return _request_report(
        f"files/{quote(sha256, safe='')}",
        sha256,
    )


# =========================================================
# GENERAL IOC LOOKUP
# =========================================================

def get_ioc_report(
    ioc_type: str,
    value: str,
) -> dict:
    """
    Retrieve a VirusTotal report for an IOC.

    Supported types:
        ip
        domain
        url
        hash

    This function only makes a VirusTotal API request.
    It does not connect directly to the indicator.
    """

    if not isinstance(value, str) or not value.strip():
        raise ValueError("IOC value cannot be empty.")

    ioc_type = ioc_type.strip().lower()

    if ioc_type in {"ip", "ip_address", "ips"}:

        normalized = _validate_ip(value)

        endpoint = (
            "ip_addresses/"
            + quote(normalized, safe="")
        )

    elif ioc_type in {"domain", "domains"}:

        normalized = _validate_domain(value)

        endpoint = (
            "domains/"
            + quote(normalized, safe="")
        )

    elif ioc_type in {"url", "urls"}:

        normalized = _validate_url(value)

        url_id = generate_url_id(normalized)

        endpoint = (
            "urls/"
            + quote(url_id, safe="")
        )

    elif ioc_type in {
        "hash",
        "file_hash",
        "md5",
        "sha1",
        "sha256",
    }:

        normalized = _validate_hash(value)

        endpoint = (
            "files/"
            + quote(normalized, safe="")
        )

    else:
        raise ValueError(
            f"Unsupported IOC type: {ioc_type}"
        )

    return _request_report(
        endpoint,
        normalized,
    )


# =========================================================
# EXISTING FILE REPORT NORMALIZER
# =========================================================

def normalize_report(report: dict) -> dict:
    """
    Extract the main useful fields from a VirusTotal
    file report.

    Preserves the existing file-analysis response format.
    """

    if report.get("not_found"):
        sha256 = report.get("sha256") or report.get("value")

        return {
            "source": "VirusTotal",
            "sha256": sha256,
            "found": False,
            "message": (
                "No report found for this hash in VirusTotal."
            ),
            "detections": [],
            "last_analysis_stats": {},
            "permalink": (
                f"https://www.virustotal.com/gui/file/{sha256}"
            ),
        }

    data = report.get("data")
    attributes = data.get("attributes") if isinstance(data, dict) else None
    if not isinstance(attributes, dict):
        raise VirusTotalError("VirusTotal file report is unavailable.", code="invalid_response")

    raw_stats = attributes.get("last_analysis_stats")
    stats = raw_stats if isinstance(raw_stats, dict) else {}
    engine_results = (
        attributes.get("last_analysis_results") or {}
    )

    if not isinstance(engine_results, dict):
        engine_results = {}
    detections = []

    for engine, result in list(engine_results.items())[:128]:

        if isinstance(result, dict) and result.get("category") in (
            "malicious",
            "suspicious",
        ):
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
            key: stats[key] for key in (
                "malicious", "suspicious", "undetected", "harmless", "timeout", "failure", "type-unsupported"
            ) if type(stats.get(key)) is int and stats[key] >= 0
        },
        "tags": attributes.get("tags") or [],
        "threat_classification": attributes.get("popular_threat_classification"),
        "detections": detections,
        "permalink": (
            f"https://www.virustotal.com/gui/file/{sha256}"
        ),
    }


# =========================================================
# GENERAL IOC REPORT NORMALIZER
# =========================================================

def normalize_ioc_report(
    ioc_type: str,
    value: str,
    report: dict,
) -> dict:
    """
    Normalize VirusTotal reports for IPs, domains,
    URLs and file hashes.
    """

    ioc_type = ioc_type.strip().lower()

    type_aliases = {
        "ips": "ip",
        "ip_address": "ip",
        "domains": "domain",
        "urls": "url",
        "file_hash": "hash",
        "md5": "hash",
        "sha1": "hash",
        "sha256": "hash",
    }

    ioc_type = type_aliases.get(ioc_type, ioc_type)

    if report.get("not_found"):
        return {
            "source": "VirusTotal",
            "ioc_type": ioc_type,
            "value": value,
            "found": False,
            "message": (
                "No report found for this indicator in VirusTotal."
            ),
            "reputation": None,
            "last_analysis_stats": {},
            "detections": [],
            "permalink": None,
        }

    data = report.get("data") or {}
    attributes = data.get("attributes") or {}

    if not isinstance(attributes, dict):
        attributes = {}

    stats = attributes.get("last_analysis_stats") or {}
    engine_results = (
        attributes.get("last_analysis_results") or {}
    )

    detections = []

    if isinstance(engine_results, dict):

        for engine, result in list(engine_results.items())[:128]:

            if not isinstance(result, dict):
                continue

            if result.get("category") in {
                "malicious",
                "suspicious",
            }:
                detections.append({
                    "engine": engine,
                    "category": result.get("category"),
                    "result": result.get("result"),
                })

    stats_keys = (
        "malicious",
        "suspicious",
        "undetected",
        "harmless",
        "timeout",
        "failure",
        "type-unsupported",
    )

    normalized_stats = {
        key: stats.get(key, 0)
        for key in stats_keys
    }

    resource_id = data.get("id") or value

    permalink_paths = {
        "ip": "ip-address",
        "domain": "domain",
        "url": "url",
        "hash": "file",
    }

    permalink_type = permalink_paths.get(ioc_type)

    permalink = None

    if permalink_type and resource_id:
        permalink = (
            "https://www.virustotal.com/gui/"
            f"{permalink_type}/{resource_id}"
        )

    return {
        "source": "VirusTotal",
        "ioc_type": ioc_type,
        "value": value,
        "found": True,
        "reputation": attributes.get("reputation"),
        "last_analysis_date": attributes.get(
            "last_analysis_date"
        ),
        "last_analysis_stats": normalized_stats,
        "detections": detections[:50],
        "tags": attributes.get("tags") or [],
        "threat_classification": attributes.get("popular_threat_classification"),
        "country": attributes.get("country"),
        "as_owner": attributes.get("as_owner"),
        "network": attributes.get("network"),
        "meaningful_name": attributes.get("meaningful_name"),
        "file_type": attributes.get("type_description"),
        "permalink": permalink,
    }
