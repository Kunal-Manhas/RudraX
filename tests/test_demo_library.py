"""Verify distributed teaching fixtures through the authenticated cloud demo."""

from hashlib import sha256
import json
import sys

import pytest
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from backend.app.core.config import settings
from backend.app.models.cloud import CloudJob
from backend.app.services import cloud_jobs, demo_fixtures, report_ai, report_jobs
from correlation.risk_scoring import calculate_risk
from test_cloud_profile import HEADERS, UPLOAD, cloud


CATALOG = "/api/v1/demo/fixtures"
REPORT_ACCESS = {**HEADERS, "X-Report-Access": "c" * 64}
DEMO_SIGNATURE = "Rudrax_Demo_Console_Marker"


@pytest.fixture
def hosted_demo(cloud, monkeypatch):
    monkeypatch.setattr(settings, "upload_limit_bytes", 2 * 1024 * 1024)
    monkeypatch.setattr(settings, "demo_approved_sha256", [])
    monkeypatch.setattr(settings, "cloud_upload_mode", "demo")
    monkeypatch.setattr(settings, "dynamic_provider", "disabled")
    monkeypatch.setattr(settings, "threat_intel_provider", "disabled")
    monkeypatch.setattr(settings, "ai_reporting_enabled", False)
    return cloud


def fetch_fixture(api, fixture_id):
    response = api.get(f"{CATALOG}/{fixture_id}/download", headers=HEADERS)
    assert response.status_code == 200
    return response


def analyze_fixture(api, name, payload):
    response = api.post(UPLOAD, files={"file": ("renamed.upload", payload)}, headers=HEADERS)
    assert response.status_code == 201, response.json()
    sample = response.json()["sample"]
    assert sample["filename"] == name and sample["sha256"] == sha256(payload).hexdigest()
    started = api.post("/api/v1/analyses/", params={"sample_id": sample["id"]}, headers=HEADERS)
    assert started.status_code == 201
    job = started.json()["analysis"]["id"]
    assert cloud_jobs.process_next() == 0
    path = "/api/v1/analyses/" + job
    response = api.get(path + "/static", headers=HEADERS).json()
    assert response["synthetic_demo_available"] == (sample["sha256"] in demo_fixtures.FIXTURE_NAMES)
    result = response["result"]
    assert result["size"] == len(payload) and result["hashes"]["sha256"] == sample["sha256"]
    risk = api.get(path + "/risk", headers=HEADERS).json()["risk"]
    baseline = {key: value for key, value in result.items() if key != "advanced_static"}
    baseline["strings"] = {key: value for key, value in result["strings"].items() if key != "base64_candidates"}
    assert risk["score"] == calculate_risk(baseline)["score"]
    return sample, job, path, result


def test_catalog_preserves_legacy_and_downloads_exact_manifest(hosted_demo):
    assert hosted_demo.get(CATALOG, headers=HEADERS).json()["fixtures"] == list(demo_fixtures.FIXTURES)
    catalog = hosted_demo.get(CATALOG, params={"expanded": "true"}, headers=HEADERS).json()
    assert catalog["upload_mode"] == "demo" and not catalog["private_parser_ready"]
    assert len(catalog["fixtures"]) == 11
    assert len({item["id"] for item in catalog["fixtures"]}) == 11
    assert len({item["sha256"] for item in catalog["fixtures"]}) == 11
    for item in catalog["fixtures"]:
        assert 0 < item["size"] <= catalog["upload_limit"]
        if "text" in item:
            payload = item["text"].encode()
        else:
            response = fetch_fixture(hosted_demo, item["id"])
            assert response.headers["content-disposition"] == f'attachment; filename="{item["name"]}"'
            assert response.headers["content-type"] == "application/octet-stream"
            assert response.headers["cache-control"] == "private, no-store"
            assert response.headers["x-content-type-options"] == "nosniff"
            payload = response.content
        assert len(payload) == item["size"] and sha256(payload).hexdigest() == item["sha256"]
    route = f"{CATALOG}/hello-world/download"
    assert hosted_demo.get(route).status_code == 401
    assert hosted_demo.get(f"{CATALOG}/unknown/download", headers=HEADERS).status_code == 404
    data = fetch_fixture(hosted_demo, "hello-world").content
    assert hosted_demo.post(UPLOAD, files={"file": ("hello-world.exe", data)}).status_code == 401
    for payload in (data + b"changed", data[:64]):
        rejection = hosted_demo.post(UPLOAD, files={"file": ("hello-world.exe", payload)}, headers=HEADERS)
        assert rejection.status_code == 400 and "not approved" in rejection.json()["detail"]


def test_download_fails_closed_on_modified_artifact(hosted_demo, monkeypatch, tmp_path):
    monkeypatch.setattr(demo_fixtures, "LIBRARY_ROOT", tmp_path)
    (tmp_path / "assets").mkdir()
    item = demo_fixtures.LIBRARY_IDS["hello-world"]
    (tmp_path / "assets" / item["name"]).write_bytes(b"*" * item["size"])
    assert hosted_demo.get(f"{CATALOG}/hello-world/download", headers=HEADERS).status_code == 503


EXECUTABLES = [item for item in demo_fixtures.LIBRARY_FIXTURES if item["format"] != "Text"]


@pytest.mark.skipif(sys.platform != "linux", reason="Native parser isolation requires Linux.")
@pytest.mark.parametrize("item", EXECUTABLES, ids=lambda row: row["id"])
def test_approved_executable_evidence(hosted_demo, monkeypatch, test_db, item):
    monkeypatch.setattr(settings, "advanced_static_enabled", True)
    payload = fetch_fixture(hosted_demo, item["id"]).content
    sample, job, path, result = analyze_fixture(hosted_demo, item["name"], payload)
    advanced = result["advanced_static"]
    kind = "ELF" if item["format"] == "ELF" else "PE"
    assert advanced["sample_sha256"] == sample["sha256"]
    assert (advanced["format"], advanced["architecture"], advanced["status"]) == (kind, "x64", "completed")
    assert advanced["entry_point"].startswith("0x")
    evidence = advanced["evidence"]
    assert 0 < evidence["capstone"]["instructions"] <= 256
    assert (DEMO_SIGNATURE in evidence["yara"]["matches"]) == (item["id"] == "signature-test")
    assert "symbols" in evidence["lief"]
    if kind == "PE":
        pe = result["pe"]
        assert result["pe_status"] == "parsed" and pe["entry_point"] == advanced["entry_point"]
        assert pe["image_kind"] == item["format"].split()[-1]
        assert pe["imports"] and all(0 <= part["entropy"] <= 8 for part in pe["sections"])
        if item["id"] == "system-utility":
            assert any("GetSystemInfo" in values for values in pe["imports"].values())
        if item["id"] == "math-library":
            assert {entry["name"] for entry in pe["exports"]} == {"rudrax_add", "rudrax_multiply"}
        if item["id"] == "encoded-config":
            assert result["strings"]["base64_candidates"] >= 1
            assert "dGhlbWU9Y3JpbXNvbjttb2RlPWRlbW8=" in result["strings"]["values"]
    else:
        structure = evidence["lief"]
        assert "rudrax_double" in structure["exports"]
        assert any(entry["name"] == ".text" for entry in structure["sections"])
        assert structure["imports"] and structure["symbols"]
    assert test_db.get(CloudJob, job).payload is None
    report = hosted_demo.post(path + "/investigation-reports", headers=REPORT_ACCESS, json={})
    assert report.status_code == 200
    content = json.dumps(report.json()["report"])
    assert "Behavior risk: N/A" in content and "Lightweight passive evidence" in content
    assert ("YARA demonstration signature matched" in content) == (item["id"] == "signature-test")
    other = {**HEADERS, "X-Workspace-Access": "b" * 64}
    assert hosted_demo.get(path + "/static", headers=other).status_code == 404


def test_demo_text_iocs_correlation_and_gemini_fallback(hosted_demo, monkeypatch, test_db):
    analyses = {}
    for fixture in demo_fixtures.fixture_catalog(2 * 1024 * 1024):
        if fixture["format"] == "Text":
            payload = fixture["text"].encode() if "text" in fixture else fetch_fixture(hosted_demo, fixture["id"]).content
            _, job, path, result = analyze_fixture(hosted_demo, fixture["name"], payload)
            analyses[fixture["id"]] = (job, path, result["iocs"])
            assert "advanced_static" not in result
    assert set(analyses["network-indicators"][2]["ips"]) == {"192.0.2.10", "198.51.100.20", "203.0.113.30"}
    assert "collector.example.test" in analyses["network-indicators"][2]["domains"]
    assert "https://updates.example.test/manifest" in analyses["network-indicators"][2]["urls"]
    alpha, path, alpha_iocs = analyses["incident-alpha"]
    beta, beta_path, beta_iocs = analyses["incident-beta"]
    related = hosted_demo.get(f"/api/v1/comparisons/samples/{alpha}/related", headers=HEADERS).json()
    match = next(item for item in related["results"] if beta in item["matched_analysis_ids"])
    assert {row["value"] for row in match["shared_iocs"]} == {
        "192.0.2.61", "relay.example.test", "https://relay.example.test/check-in",
    }
    assert set(alpha_iocs["ips"]) - set(beta_iocs["ips"]) == {"198.51.100.61"}
    assert set(beta_iocs["ips"]) - set(alpha_iocs["ips"]) == {"203.0.113.62"}
    assert not test_db.scalar(select(CloudJob).where(CloudJob.payload.is_not(None)))
    for key, value in {
        "ai_provider": "gemini", "ai_reporting_enabled": True, "gemini_api_key": SecretStr("mock-fixture-key"),
        "gemini_model": "mock-model", "ai_gemini_free_confirmed": True, "ai_daily_request_limit": 5,
    }.items():
        monkeypatch.setattr(settings, key, value)
    monkeypatch.setattr(report_jobs, "SessionLocal", sessionmaker(bind=test_db.bind))
    requests_sent = []

    def provider_response(endpoint, headers, body, timeout):
        assert endpoint.endswith("/mock-model:generateContent")
        envelope = body["contents"][0]["parts"][0]["text"]
        facts = {item["id"]: item["value"] for item in json.loads(envelope)["facts"]}
        assert facts["shared_iocs"] == 1 and facts["demo_fixture"]["simulated_incident"] is True
        assert "relay.example.test" not in envelope and "incident-alpha.txt" not in envelope
        requests_sent.append(facts)
        if len(requests_sent) == 2:
            raise report_ai.ReportProviderError("timeout")
        selection = {"highlights": ["shared_iocs"], "recommendations": [
            {"action": "monitor", "evidence_ref": "shared_iocs"},
        ]}
        return {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": json.dumps(selection)}]}}]}

    monkeypatch.setattr(report_ai, "fetch_output", provider_response)
    consent = {"external": True, "consent": True}
    assert hosted_demo.post(path + "/investigation-reports", headers=REPORT_ACCESS, json=consent).status_code == 202
    assert report_jobs.process_next_report() == 0
    report = hosted_demo.get(path + "/investigation-reports/latest", headers=REPORT_ACCESS).json()["job"]["report"]
    assert report["source"] == "ai_assisted"
    assert "Other samples with exact shared indicators: 1" in report["sections"][0]["lines"][0]
    assert hosted_demo.post(beta_path + "/investigation-reports", headers=REPORT_ACCESS, json=consent).status_code == 202
    assert report_jobs.process_next_report() == 0
    fallback = hosted_demo.get(beta_path + "/investigation-reports/latest", headers=REPORT_ACCESS).json()["job"]
    assert fallback["error_code"] == "timeout" and fallback["report"]["source"] == "deterministic"
    assert len(requests_sent) == 2
