from datetime import datetime, timedelta, timezone
from functools import partial
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import pytest
import requests
from pydantic import SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from backend.app.core.config import Settings, settings
from backend.app.models.analysis import Analysis
from backend.app.models.cloud import CloudJob
from backend.app.services import cloud_jobs, lightweight_static, virustotal
from backend.app.services.providers import ProviderError


TOKEN = "test-demo-access" * 3
HEADERS = {"Authorization": f"Bearer {TOKEN}"}
UPLOAD = "/api/v1/samples/upload"


@pytest.fixture
def cloud(client, test_db, monkeypatch):
    monkeypatch.setattr(settings, "profile", "cloud")
    monkeypatch.setattr(settings, "cloud_access_token", SecretStr(TOKEN))
    monkeypatch.setattr(settings, "upload_limit_bytes", 1024)
    # The inherited client fixture starts the local lifespan. Drive the job worker explicitly.
    monkeypatch.setattr(client.app.state, "cloud_wake", SimpleNamespace(set=lambda: None), raising=False)
    monkeypatch.setattr(cloud_jobs, "SessionLocal", sessionmaker(bind=test_db.bind))
    return client


def submit(client, payload=b"Harmless static fixture at https://example.test/article"):
    response = client.post(
        UPLOAD, files={"file": ("../fixture.txt", payload)}, headers=HEADERS
    )
    assert response.status_code == 201
    return response.json()["sample"]


def test_cloud_config_fails_closed_without_leaking_credentials():
    bad_url = "postgresql+psycopg://test:private-fixture@localhost/demo"
    with pytest.raises(ValidationError) as caught:
        Settings(_env_file=None, profile="cloud", debug=False, database_url=bad_url,
                 redis_url="", cloud_access_token=TOKEN)
    assert "TLS" in str(caught.value)
    assert "private-fixture" not in str(caught.value)

    config = Settings(
        _env_file=None, profile="cloud", debug=False,
        database_url=bad_url + "?sslmode=verify-full",
        redis_url="", cloud_access_token=TOKEN, cors_origins=["https://example.test"],
    )
    assert config.max_upload_bytes == 2 * 1024 * 1024
    with pytest.raises(ValidationError):
        Settings(_env_file=None, profile="cloud", debug=False,
                 database_url=config.database_url, cloud_access_token=TOKEN,
                 cors_origins=["https://*.example.test/path"])


def test_cloud_admission_and_provider_guards(cloud, test_db, monkeypatch):
    assert cloud.get("/health").status_code == 200
    assert cloud.get("/api/v1/capabilities").status_code == 401
    providers = cloud.get("/api/v1/capabilities", headers=HEADERS).json()["providers"]
    assert providers["dynamic"]["status"] == providers["ai"]["status"] == "unavailable"
    unauthenticated = cloud.post(UPLOAD, files={"file": ("a.txt", b"test")})
    assert unauthenticated.status_code == 401
    for data in (b"x" * 2048, b"x" * (128 * 1024)):
        assert cloud.post(UPLOAD, files={"file": ("a.txt", data)}, headers=HEADERS).status_code == 413
    assert cloud.post(UPLOAD, files={"file": ("a.txt", b"")}, headers=HEADERS).status_code == 400

    sample = submit(cloud)
    assert sample["filename"] == "fixture.txt"
    assert sample["storage_path"] is None
    duplicate = cloud.post(UPLOAD, files={"file": ("a.txt", b"Harmless static fixture at https://example.test/article")}, headers=HEADERS)
    assert duplicate.status_code == 409
    assert len(test_db.scalars(select(CloudJob)).all()) == 1
    params = {"sample_id": sample["id"], "analysis_type": "dynamic"}
    assert cloud.post("/api/v1/analyses/", params=params, headers=HEADERS).status_code == 503
    params["execution_mode"] = "real"
    assert cloud.post("/api/v1/analyses/", params=params, headers=HEADERS).status_code == 403
    monkeypatch.setattr(settings, "cloud_queue_limit", 1)
    assert cloud.post(UPLOAD, files={"file": ("a.txt", b"different")}, headers=HEADERS).status_code == 429


def test_cloud_processing_persists_result_and_cleans_payload(cloud, test_db, tmp_path, monkeypatch):
    monkeypatch.setattr(lightweight_static, "TemporaryDirectory", partial(TemporaryDirectory, dir=tmp_path))
    sample = submit(cloud)
    queued = cloud.post("/api/v1/analyses/", params={"sample_id": sample["id"]}, headers=HEADERS)
    ref = "/api/v1/analyses/" + queued.json()["analysis"]["id"]

    assert cloud_jobs.process_next() == 0
    assert cloud_jobs.process_next() is None
    assert list(tmp_path.iterdir()) == []
    job = test_db.scalar(select(CloudJob))
    assert job.payload is None and job.available_at is None
    status = cloud.get(ref, headers=HEADERS).json()
    assert status["status"] == "completed" and status["attempts"] == 1
    result = cloud.get(ref + "/static", headers=HEADERS).json()["result"]
    assert result["hashes"]["sha256"] == sample["sha256"]
    assert cloud.get(ref + "/risk", headers=HEADERS).status_code == 200
    assert cloud.get(ref + "/report", headers=HEADERS).status_code == 200
    assert cloud.get(ref + "/iocs", headers=HEADERS).status_code == 200


def test_worker_retries_and_recovers_interrupted_claim(cloud, test_db):
    submit(cloud)
    job = test_db.scalar(select(CloudJob))
    job_id = job.analysis_id
    now = datetime.now(timezone.utc)
    job.claim_token = "old-claim"
    job.available_at = now + timedelta(seconds=60)
    test_db.get(Analysis, job_id).status = "running"
    test_db.commit()

    class TimeoutProvider:
        def analyze(self, payload, metadata):
            raise ProviderError("Timed out.", code="timeout", retryable=True)

    assert cloud_jobs.process_next(TimeoutProvider()) > 0
    job.available_at = now - timedelta(seconds=1)
    test_db.commit()
    assert cloud_jobs.process_next(TimeoutProvider()) == 0
    test_db.expire_all()
    assert job.attempts == 1 and job.claim_token is None and job.payload
    assert test_db.get(Analysis, job_id).status == "queued"
    job.available_at = now - timedelta(seconds=1)
    test_db.commit()
    assert cloud_jobs.process_next(TimeoutProvider()) == 0
    test_db.expire_all()
    assert job.attempts == 2 and job.payload is None and job.error_code == "timeout"
    assert test_db.get(Analysis, job_id).status == "failed"


@pytest.mark.parametrize(("response", "code"), [(429, "rate_limited"), (None, "timeout")])
def test_threat_intel_normalizes_failures(monkeypatch, response, code):
    def request(*args, **kwargs):
        assert kwargs["allow_redirects"] is False
        if response is None:
            raise requests.Timeout
        return SimpleNamespace(status_code=response)

    monkeypatch.setattr(virustotal.requests, "get", request)
    with pytest.raises(ProviderError) as caught:
        virustotal.get_ioc_report("domains", "example.test")
    assert caught.value.code == code and caught.value.retryable


def test_local_upload_and_redis_dispatch_still_use_existing_contract(client, tmp_path, monkeypatch):
    from backend.app.api.routes import analyses

    monkeypatch.setattr(settings, "sample_storage_path", str(tmp_path))
    dispatched = []
    monkeypatch.setattr(analyses, "enqueue_analysis", dispatched.append)
    response = client.post(UPLOAD, files={"file": ("file.txt", b"Plain text for the local profile")})
    assert response.status_code == 201
    sample = response.json()["sample"]
    assert list(tmp_path.glob("*/sample.bin"))
    assert client.get("/api/v1/capabilities").json()["profile"] == "local"
    queued = client.post("/api/v1/analyses/", params={"sample_id": sample["id"]})
    assert queued.status_code == 201
    assert dispatched == [queued.json()["analysis"]["id"]]


def test_cloud_compare_loads_normalized_results(cloud):
    class StaticFixture:
        def analyze(self, *_):
            return {"iocs": {"domains": ["example.test"]}, "strings": {"values": []}}

    sample = submit(cloud, b"Comparison fixture")
    url = "/api/v1/analyses/"
    baseline = cloud.post(url, params={"sample_id": sample["id"]}, headers=HEADERS).json()["analysis"]["id"]
    assert cloud_jobs.process_next(StaticFixture()) == 0
    again = cloud.post(UPLOAD, files={"file": ("again.txt", b"Comparison fixture")}, headers=HEADERS)
    assert again.status_code == 409
    current = cloud.post(url, params={"sample_id": sample["id"]}, headers=HEADERS).json()["analysis"]["id"]
    assert current != baseline
    assert cloud_jobs.process_next(StaticFixture()) == 0

    diff = cloud.get("/api/v1/comparisons/analyses", headers=HEADERS,
                     params={"baseline_id": baseline, "current_id": current})
    assert diff.status_code == 200
