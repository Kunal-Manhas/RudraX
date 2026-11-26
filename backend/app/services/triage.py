"""Public Triage adapter for explicitly approved harmless fixtures."""

import hashlib
import json
import re
from time import monotonic

import requests

from backend.app.core.config import settings
from backend.app.services.providers import ProviderError


BASE = "https://tria.ge/api/v0"
MAX_REPORT_BYTES = 2 * 1024 * 1024
PUBLIC_CONSENT = "triage-public-v1"
SAMPLE_ID = re.compile(r"[A-Za-z0-9-]{6,80}")
TASK_ID = re.compile(r"behavioral[1-9][0-9]{0,3}")


def triage_available() -> bool:
    return bool(
        settings.profile == "cloud"
        and settings.dynamic_provider == "triage"
        and settings.triage_public_submissions
        and settings.triage_api_key.get_secret_value()
        and settings.triage_approved_sha256
    )


def fixture_approved(payload: bytes, digest: str) -> bool:
    return (
        0 < len(payload) <= settings.max_upload_bytes
        and digest in settings.triage_approved_sha256
        and hashlib.sha256(payload).hexdigest() == digest
        and is_pe_fixture(payload)
    )


def is_pe_fixture(payload: bytes) -> bool:
    if len(payload) < 64 or payload[:2] != b"MZ":
        return False
    offset = int.from_bytes(payload[60:64], "little")
    return 64 <= offset <= len(payload) - 4 and payload[offset:offset + 4] == b"PE\0\0"


def request_json(method: str, path: str, *, payload: bytes | None = None) -> dict:
    if not triage_available():
        raise ProviderError("Triage is unavailable.", code="unavailable")
    timeout = settings.triage_timeout_seconds
    data = files = None
    if payload is not None:
        data = {"kind": "file", "defaults.network": "drop", "defaults.timeout": "60"}
        files = {"file": ("approved-fixture.exe", payload, "application/octet-stream")}
    deadline = monotonic() + timeout
    try:
        with requests.request(
            method, BASE + path, data=data, files=files, stream=True,
            headers={"Authorization": "Bearer " + settings.triage_api_key.get_secret_value()},
            timeout=(min(4, timeout), min(4, timeout)), allow_redirects=False,
        ) as response:
            status = response.status_code
            if not 200 <= status < 300:
                code = {
                    401: "authentication_failed", 403: "authentication_failed",
                    404: "report_pending", 429: "rate_limited", 413: "provider_upload_limit",
                }.get(status, "provider_unavailable" if status >= 500 else "provider_rejected")
                raise ProviderError(
                    "Triage request failed.", code=code, retryable=status in {404, 429} or status >= 500,
                )
            output = bytearray()
            for chunk in response.iter_content(32 * 1024):
                if monotonic() > deadline:
                    raise ProviderError("Triage request timed out.", code="timeout", retryable=True)
                if len(output) + len(chunk) > MAX_REPORT_BYTES:
                    raise ProviderError("Triage response exceeded its size cap.", code="response_limit")
                output.extend(chunk)
            value = json.loads(output)
            if not isinstance(value, dict):
                raise ValueError
            return value
    except requests.Timeout as exc:
        raise ProviderError("Triage request timed out.", code="timeout", retryable=True) from exc
    except requests.RequestException as exc:
        raise ProviderError("Triage could not be reached.", code="provider_unavailable", retryable=True) from exc
    except ValueError as exc:
        raise ProviderError("Triage returned an invalid response.", code="invalid_response") from exc


def submit_fixture(payload: bytes, digest: str, *, consent: bool) -> str:
    if not consent or not fixture_approved(payload, digest):
        raise ProviderError("Fixture submission is not authorized.", code="not_authorized")
    response = request_json("POST", "/samples", payload=payload)
    sample_id = response.get("id")
    if not isinstance(sample_id, str) or not SAMPLE_ID.fullmatch(sample_id):
        raise ProviderError("Triage submission could not be confirmed.", code="submission_uncertain")
    return sample_id


def get_task_report(sample_id: str, digest: str) -> tuple[dict, str | None, dict | None]:
    if not SAMPLE_ID.fullmatch(sample_id):
        raise ProviderError("Invalid Triage sample ID.", code="invalid_response")
    summary = request_json("GET", f"/samples/{sample_id}/summary")
    if summary.get("sample") != sample_id:
        raise ProviderError("Triage sample ID did not match.", code="identity_mismatch")
    if summary.get("status") == "failed":
        raise ProviderError("Triage analysis failed.", code="provider_failed")
    if summary.get("status") != "reported":
        return summary, None, None
    if summary.get("sha256") != digest:
        raise ProviderError("Triage sample hash did not match.", code="identity_mismatch")
    tasks = summary.get("tasks")
    if isinstance(tasks, dict):
        for key, task in sorted(tasks.items()):
            task_id = key.removeprefix(sample_id + "-")
            if (TASK_ID.fullmatch(task_id) and isinstance(task, dict)
                    and task.get("kind") == "behavioral" and task.get("status") == "reported"):
                report = request_json("GET", f"/samples/{sample_id}/{task_id}/report_triage.json")
                return summary, task_id, report
    return summary, None, {}
