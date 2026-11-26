import hashlib
from datetime import datetime, timedelta, timezone
from struct import pack_into
from types import SimpleNamespace

import pytest
import requests
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from backend.app.api.routes import analysis_providers
from backend.app.core.config import settings
from backend.app.models.analysis import Analysis
from backend.app.models.cloud import CloudJob
from backend.app.models.sample import Sample
from backend.app.services import cloud_jobs, triage, triage_evidence
from backend.app.services.providers import ProviderError
from backend.app.services.static_analyzer import analyze_file
from correlation.behavior_risk_scoring import assess_external_behavior, calculate_behavior_risk


ANALYSIS_ID = "22222222-2222-4222-8222-222222222222"
ROOT = f"/api/v1/analyses/{ANALYSIS_ID}"
TOKEN = "local-test-demo-token" * 2
HEADERS = {"Authorization": f"Bearer {TOKEN}", "X-Workspace-Access": "a" * 64}
EXTERNAL_ID = "fixture-abc123"
TASK = "behavioral1"


def harmless_pe_headers():
    data = bytearray(512)
    data[:2] = b"MZ"
    pack_into("<I", data, 60, 64)
    data[64:68] = b"PE\0\0"
    pack_into("<HHIIIHH", data, 68, 0x14C, 0, 0, 0, 0, 224, 2)
    pack_into("<H", data, 88, 0x10B)
    pack_into("<I", data, 88 + 28, 0x400000)
    return bytes(data)


@pytest.fixture
def demo(client, test_db, monkeypatch):
    payload = harmless_pe_headers()
    digest = hashlib.sha256(payload).hexdigest()
    analysis = test_db.get(Analysis, ANALYSIS_ID)
    sample = test_db.get(Sample, analysis.sample_id)
    sample.sha256 = digest
    sample.workspace_digest = hashlib.sha256(b"a" * 64).hexdigest()
    test_db.commit()
    for key, value in {
        "profile": "cloud", "cloud_access_token": SecretStr(TOKEN), "dynamic_provider": "triage",
        "triage_api_key": SecretStr("mock-fixture-key"), "triage_public_submissions": True,
        "triage_approved_sha256": [digest],
    }.items():
        monkeypatch.setattr(settings, key, value)
    monkeypatch.setattr(client.app.state, "cloud_wake", SimpleNamespace(set=lambda: None), raising=False)
    monkeypatch.setattr(cloud_jobs, "SessionLocal", sessionmaker(bind=test_db.bind))
    return client, payload, digest


def test_passive_pe_and_malformed_input(tmp_path):
    sample = tmp_path / "headers.bin"
    sample.write_bytes(harmless_pe_headers())
    result = analyze_file(str(sample), "fixture.exe", "PE", None)
    assert result["pe_status"] == "parsed"
    assert result["pe"]["architecture"] == "x86"
    assert result["pe"]["exports"] == []
    assert result["pe"]["certificate_table"] is None
    assert result["hashes"]["sha256"] == hashlib.sha256(sample.read_bytes()).hexdigest()
    sample.write_bytes(harmless_pe_headers()[:68])
    assert analyze_file(str(sample), "broken.exe", "PE", None)["pe_status"] == "malformed"


def test_by_default_external_submission_is_unavailable(client):
    assert client.get(ROOT + "/external").json()["status"] == "unavailable"
    assert client.post(ROOT + "/external", files={"file": ("x.exe", b"")}).status_code == 503


def test_missing_triage_credentials_prevent_submission(demo, monkeypatch):
    client, payload, _ = demo
    monkeypatch.setattr(settings, "triage_api_key", SecretStr(""))
    assert client.post(ROOT + "/external", headers=HEADERS, files={"file": ("fixture.exe", payload)},
                       data={"consent": triage.PUBLIC_CONSENT}).status_code == 503


def normalized_fixture(digest):
    return {
        "version": "fixture-version",
        "sample": {"id": EXTERNAL_ID, "sha256": digest},
        "task": {"id": f"{EXTERNAL_ID}-{TASK}"},
        "processes": [{"pid": 100, "procid": 7, "orig": True, "image": "fixture.exe"}],
        "dumped": [{"procid": 7, "path": "fixture.out"}],
        "network": {
            "flows": [{"procid": 7, "dst": "192.0.2.5:443", "domain": "Example.test"}],
            "requests": [{"dns_request": {"domains": ["example.test"]}}],
        },
        "signatures": [{"name": "Fixture signature", "ttp": ["T1059"]}],
        "extracted": [{"credentials": [{"password": "sentinel-must-not-escape"}]}],
    }


def test_consent_deduplication_recovery_and_verified_behavior(demo, test_db, monkeypatch):
    client, payload, digest = demo
    url = ROOT + "/external"
    file = {"file": ("fixture.exe", payload)}
    assert client.post(url, headers=HEADERS, files=file, data={"consent": "no"}).status_code == 403
    assert client.post(url, headers=HEADERS, files={"file": ("other.exe", b"other")},
                       data={"consent": triage.PUBLIC_CONSENT}).status_code == 403
    assert client.post("/api/v1/samples/upload", headers=HEADERS,
                       files={"file": ("unknown.exe", b"MZ\x00unapproved")}).status_code == 400
    opts = {"headers": HEADERS, "files": file, "data": {"consent": triage.PUBLIC_CONSENT}}
    response = client.post(url, **opts)
    assert response.status_code == 202
    analysis_id = response.json()["id"]
    assert client.post(url, **opts).json()["id"] == analysis_id

    calls = []
    def request(method, path, *, payload=None):
        calls.append((method, path))
        if method == "POST":
            assert payload == file["file"][1]
            return {"id": EXTERNAL_ID}
        if path.endswith("/summary"):
            return {"sample": EXTERNAL_ID, "status": "reported", "sha256": digest,
                    "tasks": {f"{EXTERNAL_ID}-{TASK}": {"kind": "behavioral", "status": "reported"}}}
        assert path.endswith(f"/{TASK}/report_triage.json")
        return normalized_fixture(digest)

    monkeypatch.setattr(triage, "request_json", request)
    assert cloud_jobs.process_next() == 0
    job = test_db.get(CloudJob, analysis_id)
    assert job.payload is None and job.external_task_id == EXTERNAL_ID and job.consent_at
    job.available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    test_db.commit()

    assert cloud_jobs.process_next() == 0
    state = client.get(url, headers=HEADERS).json()
    assert state["status"] == "completed" and state["risk"]["score"] == 20
    assert state["evidence"]["iocs"] == {"domains": ["example.test"], "ips": ["192.0.2.5"]}
    assert state["evidence"]["classifications"]["mitre_attack"] == ["T1059"]
    assert "sentinel-must-not-escape" not in str(state)
    assert client.get(f"/api/v1/analyses/{analysis_id}/report", headers=HEADERS).status_code == 200
    assert sum(method == "POST" for method, _ in calls) == 1


def test_unconfirmed_submission_is_never_sent_again(demo, test_db, monkeypatch):
    client, payload, _ = demo
    response = client.post(ROOT + "/external", headers=HEADERS, files={"file": ("fixture.exe", payload)},
                           data={"consent": triage.PUBLIC_CONSENT})
    job = test_db.get(CloudJob, response.json()["id"])
    job.submission_started = datetime.now(timezone.utc) - timedelta(seconds=90)
    job.available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    job.payload = None
    test_db.commit()

    def no_submission(*args, **kwargs):
        pytest.fail("An uncertain submission must never repeat")

    monkeypatch.setattr(triage, "submit_fixture", no_submission)
    assert cloud_jobs.process_next() is None
    resp = client.get(ROOT + "/external", headers=HEADERS).json()
    assert resp["status"] == "failed" and resp["error_code"] == "submission_uncertain"
    assert resp["risk"]["score"] is None


def test_partial_and_duplicate_behavior_evidence():
    digest = "a" * 64
    result = triage_evidence.normalize_report(EXTERNAL_ID, digest, {}, None, {})
    assert result["evidence_verified"] is False
    assert assess_external_behavior("completed", result)["score"] is None
    correlation = {"behavior": "process_file_network_activity"}
    assert calculate_behavior_risk({"correlations": [correlation, correlation]})["score"] == 20


@pytest.mark.parametrize(("status", "code"), [(401, "authentication_failed"), (429, "rate_limited"), (None, "timeout")])
def test_triage_error_is_normalized(demo, monkeypatch, status, code):
    class Response:
        status_code = status
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
    def request(*args, **kwargs):
        assert kwargs["allow_redirects"] is False
        if status is None:
            raise requests.Timeout
        return Response()
    monkeypatch.setattr(triage.requests, "request", request)
    with pytest.raises(ProviderError, match="Triage") as err:
        triage.request_json("GET", "/samples/fixture-test/summary")
    assert err.value.code == code


def test_cached_unknown_reputation_uses_hash_only(client, monkeypatch):
    calls = []
    def lookup(digest):
        calls.append(digest)
        return {"not_found": True, "sha256": digest}
    monkeypatch.setattr(analysis_providers, "get_file_report", lookup)
    assert client.post(ROOT + "/reputation").json()["status"] == "unknown"
    assert client.post(ROOT + "/reputation").json()["cached"] is True
    assert client.get(ROOT + "/reputation").json()["status"] == "unknown"
    assert calls == ["c" * 64]
