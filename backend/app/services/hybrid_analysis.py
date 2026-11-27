"""Guarded Hybrid Analysis transport for explicitly approved demonstration fixtures."""

from functools import lru_cache
import hashlib
import json
import re
from threading import Lock
from time import monotonic

import requests

from backend.app.core.config import settings
from backend.app.services.providers import ProviderError
from backend.app.services.triage import is_pe_fixture
from backend.app.services.triage_evidence import domain, integer, ip, strings, timestamp


BASE = "https://hybrid-analysis.com/api/v2"
PUBLIC_CONSENT = "hybrid-analysis-public-v1"
MAX_REPORT_BYTES = 1024 * 1024
JOB_ID = re.compile(r"[a-f0-9]{24}")
WINDOWS_ENVIRONMENTS = {100, 110, 120, 140, 160}
_probe_lock = Lock()


def request_json(method: str, path: str, *, key: str, timeout: int, **options):
    deadline = monotonic() + timeout
    try:
        with requests.request(
            method, BASE + path, stream=True, allow_redirects=False,
            headers={"api-key": key, "User-Agent": "Falcon Sandbox", "Accept": "application/json"},
            timeout=(min(4, timeout), min(4, timeout)), **options,
        ) as response:
            code = response.status_code
            if not 200 <= code < 300:
                error = {
                    401: "authentication_failed", 403: "permission_denied",
                    404: "report_pending", 413: "provider_upload_limit", 429: "rate_limited",
                }.get(code, "provider_unavailable" if code >= 500 or code < 400 else "provider_rejected")
                delay = _positive_integer(response.headers.get("Retry-After")) if code == 429 else None
                raise ProviderError(
                    "Hybrid Analysis request failed.", code=error, retryable=code in {404, 429} or code >= 500,
                    retry_after=delay,
                )
            data = bytearray()
            for block in response.iter_content(32768):
                if monotonic() > deadline:
                    raise ProviderError("Hybrid Analysis timed out.", code="timeout", retryable=True)
                if len(data) + len(block) > MAX_REPORT_BYTES:
                    raise ProviderError("Hybrid Analysis response exceeded its size limit.", code="response_limit")
                data.extend(block)
            return json.loads(data)
    except requests.Timeout as exc:
        raise ProviderError("Hybrid Analysis timed out.", code="timeout", retryable=True) from exc
    except requests.RequestException as exc:
        raise ProviderError("Hybrid Analysis is unreachable.", code="provider_unavailable", retryable=True) from exc
    except (ValueError, RecursionError) as exc:
        raise ProviderError("Invalid Hybrid Analysis JSON.", code="invalid_response") from exc


def _identity(value) -> str | None:
    return value if isinstance(value, str) and JOB_ID.fullmatch(value) else None


def _positive_integer(value) -> int | None:
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}", value):
        value = int(value)
    return value if type(value) is int and value > 0 else None


@lru_cache(maxsize=4)
def _probe(key: str, timeout: int, environment: int, _interval: int) -> str:
    try:
        account = request_json("GET", "/key/current", key=key, timeout=timeout)
        if not isinstance(account, dict):
            return "invalid_response"
        level = _positive_integer(account.get("auth_level"))
        name = account.get("auth_level_name")
        if level is None or level <= 1 or not isinstance(name, str) or name.casefold() not in {"default", "super"}:
            return "permission_denied"
        environments = request_json("GET", "/system/environments", key=key, timeout=timeout)
        supported = {_positive_integer(row.get("id")) for row in environments if isinstance(row, dict)} if isinstance(environments, list) else set()
        if environment not in supported:
            return "environment_unavailable"
        quota = request_json("GET", "/key/submission-quota", key=key, timeout=timeout)
        detonation = quota.get("detonation") if isinstance(quota, dict) else None
        if not isinstance(detonation, dict) or detonation.get("quota_reached") is not False:
            return "daily_quota"
        return "available"
    except ProviderError as exc:
        return exc.code


def availability() -> str:
    if settings.profile != "cloud" or settings.dynamic_provider != "hybrid_analysis":
        return "disabled"
    key = settings.hybrid_analysis_api_key.get_secret_value()
    environment = settings.hybrid_analysis_environment_id
    if not (settings.hybrid_analysis_submission_approved and key and environment in WINDOWS_ENVIRONMENTS
            and settings.hybrid_analysis_approved_sha256 and settings.hybrid_analysis_daily_limit >= 3):
        return "verification_required"
    with _probe_lock:
        return _probe(key, settings.hybrid_analysis_timeout_seconds, environment, int(monotonic()) // 300)


def fixture_approved(payload: bytes, digest: str) -> bool:
    return (0 < len(payload) <= settings.max_upload_bytes and digest in settings.hybrid_analysis_approved_sha256
            and hashlib.sha256(payload).hexdigest() == digest and is_pe_fixture(payload))


def _call(method: str, path: str, **options):
    if availability() != "available":
        raise ProviderError("Hybrid Analysis is unavailable.", code="unavailable")
    response = request_json(method, path, key=settings.hybrid_analysis_api_key.get_secret_value(),
                            timeout=settings.hybrid_analysis_timeout_seconds, **options)
    if not isinstance(response, dict):
        raise ProviderError("Invalid Hybrid Analysis response.", code="invalid_response")
    return response


def submit_fixture(payload: bytes, digest: str) -> str:
    if not fixture_approved(payload, digest):
        raise ProviderError("Hybrid Analysis fixture is not authorized.", code="not_authorized")
    environment = settings.hybrid_analysis_environment_id
    response = _call("POST", "/submit/file", data={"environment_id": environment, "network_settings": "simulated"},
                     files={"file": ("approved-fixture.exe", payload, "application/octet-stream")})
    if not (job := _identity(response.get("job_id"))):
        raise ProviderError("Hybrid Analysis submission was not confirmed.", code="submission_uncertain")
    if response.get("sha256") != digest or _positive_integer(response.get("environment_id")) != environment:
        raise ProviderError("Hybrid Analysis submission identity did not match.", code="identity_mismatch")
    return job


def retrieve(job: str, digest: str) -> dict | None:
    if not _identity(job):
        raise ProviderError("Invalid Hybrid Analysis job identifier.", code="invalid_response")
    prefix = f"/report/{job}"
    response = _call("GET", prefix + "/state")
    if response.get("job_id") not in (None, job):
        raise ProviderError("Hybrid Analysis state identity did not match.", code="identity_mismatch")
    state = response.get("state")
    if state in ("IN_QUEUE", "IN_PROGRESS"):
        return None
    if state in ("ERROR", "FAILED", "NO_RESULT"):
        raise ProviderError("Hybrid Analysis job failed.", code="provider_failed")
    if state != "SUCCESS":
        raise ProviderError("Unknown Hybrid Analysis job state.", code="invalid_response")
    summary = _call("GET", prefix + "/summary")
    environment = _positive_integer(summary.get("environment_id"))
    if (summary.get("job_id") != job or summary.get("sha256") != digest or summary.get("state") != "SUCCESS"
            or environment != settings.hybrid_analysis_environment_id):
        raise ProviderError("Hybrid Analysis report identity did not match.", code="identity_mismatch")

    domains = {domain(value) for value in strings(summary.get("domains"))} - {None}
    hosts = {ip(value) for value in strings(summary.get("hosts"))} - {None}
    verdict = summary.get("verdict")
    if isinstance(verdict, str):
        verdict = verdict.casefold().replace(" ", "_")
    verdict = verdict if verdict in ("malicious", "suspicious", "no_specific_threat", "whitelisted", "clean") else None
    totals = {
        name: count for name, field in (("processes", "total_processes"), ("network_connections", "total_network_connections"))
        if (count := integer(summary.get(field))) is not None
    }
    # A report summary can identify container-native indicators without showing
    # which process generated them. It never qualifies as scored behavior.
    return {
        "execution_mode": "external", "execution_type": "provider_summary",
        "evidence_verified": False, "sample_executed": None, "coverage": "summary_only",
        "provenance": {"provider": "hybrid_analysis", "task_id": job, "sha256": digest,
                       "identity_verified": True, "environment_id": environment,
                       "started": timestamp(summary.get("analysis_start_time")),
                       "completed": timestamp(summary.get("analysis_end_time"))},
        "reported_iocs": {"domains": sorted(domains), "ips": sorted(hosts)},
        "reported_totals": totals,
        "iocs": {}, "classifications": {"source": "provider_inference", "verdict": verdict},
        "processes": [], "files": [], "network": [], "dns": [], "registry": None, "correlations": [],
    }
