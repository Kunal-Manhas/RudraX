from hashlib import sha256
from datetime import datetime, timedelta, timezone
from functools import partial
from struct import pack_into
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
from backend.app.services.demo_fixtures import FIXTURES
from backend.app.services.provider_quota import reserve_provider
from backend.app.services.providers import ProviderError
from backend.app.services.executable_layout import inspect_layout


TOKEN = "test-demo-access" * 3
HEADERS = {"Authorization": f"Bearer {TOKEN}", "X-Workspace-Access": "a" * 64}
UPLOAD = "/api/v1/samples/upload"
PRIVATE_HEADERS = {**HEADERS, "Authorization": "Bearer " + "phase6b-private-user-token" * 2}


@pytest.fixture
def cloud(client, test_db, monkeypatch):
    monkeypatch.setattr(settings, "profile", "cloud")
    monkeypatch.setattr(settings, "demo_approved_sha256", [sha256(value).hexdigest() for value in (
        b"Harmless static fixture at https://example.test/article", b"different", b"Comparison fixture",
    )])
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


def _elf_layout_fixture():
    # Header and file-backed executable segment for validation tests only.
    data = bytearray(128)
    data[:7] = b"\x7fELF\x02\x01\x01"
    pack_into("<HHIQQQIHHHHHH", data, 16, 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    pack_into("<IIQQQQQQ", data, 64, 1, 5, 0, 0x400000, 0, 128, 128, 4096)
    return bytes(data)


def test_private_fixture_authorization_and_workspace(cloud, monkeypatch):
    data = _elf_layout_fixture()
    monkeypatch.setattr(settings, "cloud_upload_mode", "private")
    monkeypatch.setattr(settings, "app_env", "test")
    monkeypatch.setattr(settings, "database_url", "postgresql+psycopg://127.0.0.1/phase6b")
    monkeypatch.setattr(settings, "private_upload_token", SecretStr(PRIVATE_HEADERS["Authorization"][7:]))
    monkeypatch.setattr(lightweight_static, "private_parser_ready", lambda: True)
    files = {"file": ("spoofed.txt", data, "text/plain")}
    assert cloud.post(UPLOAD, headers=HEADERS, files=files).status_code == 401
    response = cloud.post(UPLOAD, headers=PRIVATE_HEADERS, files=files)
    assert response.status_code == 201
    sample = response.json()["sample"]
    assert sample["filename"] == "private-sample.elf"
    assert sample["sha256"] == sha256(data).hexdigest()
    assert sample["mime_type"] == "application/x-elf" and sample["storage_path"] is None
    other = {**PRIVATE_HEADERS, "X-Workspace-Access": "b" * 64}
    assert cloud.get("/api/v1/samples/" + sample["id"], headers=other).status_code == 404
    assert cloud.post(UPLOAD, headers=PRIVATE_HEADERS, files={"file": ("x.elf", data[:80])}).status_code == 400
    assert cloud.post(UPLOAD, headers=PRIVATE_HEADERS, files={"file": ("x.exe", data * 9)}).status_code == 413
    monkeypatch.setattr(lightweight_static, "private_parser_ready", lambda: False)
    assert cloud.post(UPLOAD, headers=PRIVATE_HEADERS, files=files).status_code == 503


def test_demo_keeps_exact_fixture_policy(cloud):
    rejected = cloud.post(UPLOAD, headers=HEADERS, files={"file": ("fixture.elf", _elf_layout_fixture())})
    assert rejected.status_code == 400 and "not approved" in rejected.json()["detail"]
    fixture = FIXTURES[0]
    assert cloud.post(UPLOAD, headers=HEADERS,
                      files={"file": (fixture["name"], fixture["text"].encode())}).status_code == 201


def test_private_plan_rejects_production_render_and_remote_database(monkeypatch):
    config = dict(_env_file=None, profile="cloud", debug=False, app_env="test",
                  cloud_upload_mode="private", private_upload_token="p" * 48,
                  database_url="postgresql+psycopg://127.0.0.1/phase6b?sslmode=verify-full")
    assert Settings(**config).private_upload_allowed()
    with pytest.raises(ValidationError, match="isolated"):
        Settings(**{**config, "app_env": "production"})
    with pytest.raises(ValidationError, match="isolated"):
        Settings(**{**config, "database_url": config["database_url"].replace("127.0.0.1", "example.test")})
    monkeypatch.setenv("RENDER", "true")
    with pytest.raises(ValidationError, match="isolated"):
        Settings(**config)


@pytest.mark.parametrize("failure", ["timeout", "resource_limit", "unavailable"])
def test_advanced_failure_preserves_base_evidence(tmp_path, monkeypatch, failure):
    monkeypatch.setattr(settings, "advanced_static_enabled", True)
    monkeypatch.setattr(lightweight_static, "TemporaryDirectory", partial(TemporaryDirectory, dir=tmp_path))
    commands = []

    def parse(task, directory, metadata, timeout):
        commands.append(task)
        assert (directory / "sample.bin").read_bytes() == _elf_layout_fixture()
        if task == "advanced":
            raise ProviderError("Test parser stopped.", code=failure)
        return {"hashes": {"sha256": "a" * 64}, "iocs": {"domains": ["example.test"]}}

    monkeypatch.setattr(lightweight_static, "_run_parser", parse)
    metadata = {"original_filename": "private-sample.elf", "file_type": "ELF"}
    result = lightweight_static.LightweightStaticProvider().analyze(_elf_layout_fixture(), metadata)
    assert result["advanced_static"]["error_code"] == failure and result["iocs"]["domains"] == ["example.test"]
    assert commands == ["private", "advanced"] and not list(tmp_path.iterdir())


def test_private_elf_layout_rejects_bad_segment_and_unknown_architecture():
    data = bytearray(_elf_layout_fixture())
    assert inspect_layout(data).window(4096) == (120, 8, 0x400078)
    pack_into("<Q", data, 64 + 32, 40000)
    with pytest.raises(ValueError, match="Malformed"):
        inspect_layout(data)
    data = bytearray(_elf_layout_fixture())
    pack_into("<H", data, 18, 8)
    with pytest.raises(ValueError, match="unsupported"):
        inspect_layout(data)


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
    with pytest.raises(ValidationError, match="explicit CORS"):
        Settings(_env_file=None, app_env="production", profile="cloud", debug=False,
                 database_url=config.database_url, redis_url="", cloud_access_token=TOKEN)
    with pytest.raises(ValidationError, match="hostname verification"):
        Settings(_env_file=None, app_env="production", profile="cloud", debug=False,
                 database_url=bad_url + "?sslmode=require", cloud_access_token=TOKEN,
                 cors_origins=["https://example.test"])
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
    assert sample["filename"] == "approved-fixture.txt"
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


def test_workspace_isolation_and_prepared_evidence(cloud, test_db, monkeypatch):
    from backend.app.core import cloud_http

    monkeypatch.setattr(cloud_http, "monotonic", lambda: 10**15)
    other = {**HEADERS, "X-Workspace-Access": "b" * 64}
    workspace = "/api/v1/workspace"
    assert cloud.get(workspace, headers={"Authorization": HEADERS["Authorization"]}).status_code == 401
    assert cloud.post(UPLOAD, files={"file": ("unapproved.txt", b"unknown text")}, headers=HEADERS).status_code == 400
    assert cloud.post(UPLOAD, files={"file": ("malformed.exe", b"MZ\x00")}, headers=HEADERS).status_code == 400

    fixture = FIXTURES[0]
    payload = fixture["text"].encode()
    owned = submit(cloud, payload)
    assert owned["filename"] == fixture["name"]
    duplicate = cloud.post(UPLOAD, files={"file": (fixture["name"], payload)}, headers=HEADERS)
    assert duplicate.status_code == 409
    assert len(test_db.scalars(select(CloudJob)).all()) == 1
    assert cloud_jobs.process_next() == 0

    overview = cloud.get(workspace, headers=HEADERS)
    assert overview.headers["Cache-Control"] == "private, no-store"
    data = overview.json()
    assert data["analyzed_samples"] == 1 and data["analysis_status"] == {"completed": 1}
    assert data["risk_coverage"]["scored"] == 1 and sum(data["ioc_categories"].values()) > 0
    analysis_id = data["recent"][0]["id"]
    root = "/api/v1/analyses/" + analysis_id
    private = [root, root + "/iocs", root + "/report", "/api/v1/samples/" + owned["id"],
               "/api/v1/comparisons/analyses", "/api/v1/comparisons/samples/" + analysis_id + "/related"]
    query = {"baseline_id": analysis_id, "current_id": "22222222-2222-4222-8222-222222222222"}
    for route in private:
        assert cloud.get(route, headers=other, params=query).status_code == 404

    report_access = {"X-Report-Access": "c" * 64}
    created = cloud.post(root + "/investigation-reports", headers={**HEADERS, **report_access}, json={})
    assert created.status_code == 200
    report_url = root + "/investigation-reports/" + created.json()["id"]
    assert cloud.get(report_url, headers={**other, **report_access}).status_code == 404

    synthetic = cloud.post(root + "/demo-behavior", headers=HEADERS).json()
    assert cloud.post(root + "/demo-behavior", headers=HEADERS).json()["id"] == synthetic["id"]
    demo = "/api/v1/analyses/" + synthetic["id"]
    behavior = cloud.get(demo + "/behavior", headers=HEADERS).json()["behavior"]
    assert behavior["processes"] and behavior["files"] and behavior["sample_transferred"] is False
    risk = cloud.get(demo + "/behavior-risk", headers=HEADERS).json()["risk"]
    assert risk["status"] == "not_assessed" and risk["score"] is None and risk["findings"] == []
    assert "not_assessed" in str(cloud.get(demo + "/report", headers=HEADERS).json())
    assert cloud.get(workspace, headers=other).json()["recent"] == []

    monkeypatch.setattr(settings, "cloud_result_limit", 1)
    response = cloud.post(UPLOAD, files={"file": (fixture["name"], payload)}, headers=other)
    assert response.status_code == 429
    monkeypatch.setattr(settings, "cloud_result_limit", 2)
    response = cloud.post(UPLOAD, files={"file": (fixture["name"], payload)}, headers=other)
    assert response.status_code == 201 and response.json()["sample"]["id"] != owned["id"]


def test_cloud_request_limit_recovers_after_a_minute(cloud, monkeypatch):
    from backend.app.core import cloud_http

    clock = 10**15 + 120
    monkeypatch.setattr(cloud_http, "monotonic", lambda: clock)
    monkeypatch.setattr(settings, "cloud_requests_per_minute", 10)
    for _ in range(10):
        assert cloud.get("/api/v1/capabilities", headers=HEADERS).status_code == 200
    limited = cloud.get("/api/v1/capabilities", headers=HEADERS)
    assert limited.status_code == 429 and limited.headers["Retry-After"] == "60"
    assert limited.headers["Cache-Control"] == "private, no-store"
    clock += 60
    assert cloud.get("/api/v1/capabilities", headers=HEADERS).status_code == 200
    clock += 120


def test_provider_quota_caps_requests_and_prevents_an_extra_call(test_db, monkeypatch):
    from backend.app.models.provider_usage import ProviderUsage

    monkeypatch.setattr(settings, "virustotal_minute_limit", 1)
    monkeypatch.setattr(settings, "virustotal_daily_limit", 2)
    assert reserve_provider(test_db, "virustotal")
    test_db.commit()
    assert not reserve_provider(test_db, "virustotal")
    assert {row.requests for row in test_db.scalars(select(ProviderUsage))} == {1}
    assert len(test_db.scalars(select(ProviderUsage)).all()) == 2

    monkeypatch.setattr(settings, "triage_daily_limit", 2)
    assert not reserve_provider(test_db, "triage", count=3)
    assert reserve_provider(test_db, "triage", count=2)
    test_db.commit()
    assert not reserve_provider(test_db, "triage")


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


@pytest.mark.parametrize(("response", "code"), [(401, "authentication_failed"), (403, "access_denied"), (429, "rate_limited"), (503, "unavailable"), (None, "timeout")])
def test_threat_intel_normalizes_failures(monkeypatch, response, code):
    def request(*args, **kwargs):
        assert kwargs["allow_redirects"] is False
        if response is None:
            raise requests.Timeout
        return SimpleNamespace(status_code=response, close=lambda: None)

    monkeypatch.setattr(virustotal.requests, "get", request)
    with pytest.raises(ProviderError) as caught:
        virustotal.get_ioc_report("domains", "example.test")
    assert caught.value.code == code
    assert caught.value.retryable == (response not in {401, 403})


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
