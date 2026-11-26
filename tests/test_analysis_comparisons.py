import json

from backend.app.api.routes import comparisons as comparison_routes
from backend.app.models.analysis import Analysis
from backend.app.models.ioc import IOC


BASELINE_ID = "22222222-2222-4222-8222-222222222222"
CURRENT_ID = "55555555-5555-4555-8555-555555555555"
SAMPLE_ID = "11111111-1111-4111-8111-111111111111"


def _write_static_result(path, marker):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"marker": marker}), encoding="utf-8")
    return str(path)


def test_compare_static_analyses_same_sample(client, test_db, monkeypatch, tmp_path):
    baseline = test_db.get(Analysis, BASELINE_ID)
    baseline.result_path = _write_static_result(
        tmp_path / "baseline" / "static_analysis.json", "baseline"
    )

    current = Analysis(
        id=CURRENT_ID,
        sample_id=SAMPLE_ID,
        analysis_type="static",
        status="completed",
        result_path=_write_static_result(
            tmp_path / "current" / "static_analysis.json", "current"
        ),
    )
    test_db.add(current)

    # The baseline fixture starts with a domain and a file path.
    # The current run retains the domain and adds one URL.
    test_db.add_all([
        IOC(
            id="66666666-6666-4666-8666-666666666666",
            analysis_id=CURRENT_ID,
            ioc_type="domains",
            value="example.test",
            normalized_value="example.test",
            enrichment_status="pending",
        ),
        IOC(
            id="77777777-7777-4777-8777-777777777777",
            analysis_id=CURRENT_ID,
            ioc_type="urls",
            value="https://example.test/new",
            normalized_value="https://example.test/new",
            enrichment_status="pending",
        ),
    ])
    test_db.commit()

    monkeypatch.setattr(
        comparison_routes,
        "_get_results_root",
        lambda: tmp_path.resolve(),
    )

    def fake_calculate_risk(result):
        score = 12 if result["marker"] == "baseline" else 19
        return {
            "score": score,
            "severity": "minimal",
            "findings": [
                {"category": "ioc", "indicator": "domains", "count": 1}
            ],
            "correlations": [],
        }

    monkeypatch.setattr(comparison_routes, "calculate_risk", fake_calculate_risk)

    response = client.get(
        "/api/v1/comparisons/analyses",
        params={"baseline_id": BASELINE_ID, "current_id": CURRENT_ID},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["comparison_scope"]["same_sha256_verified"] is True
    assert payload["changes"]["risk_score_delta"] == 7
    assert [item["ioc_type"] for item in payload["changes"]["iocs"]["added"]] == ["urls"]
    assert [item["ioc_type"] for item in payload["changes"]["iocs"]["removed"]] == ["file_paths"]
    assert [item["ioc_type"] for item in payload["changes"]["iocs"]["unchanged"]] == ["domains"]


def test_compare_rejects_same_analysis_id(client):
    response = client.get(
        "/api/v1/comparisons/analyses",
        params={"baseline_id": BASELINE_ID, "current_id": BASELINE_ID},
    )
    assert response.status_code == 400


def test_compare_requires_static_analyses(client, test_db):
    baseline = test_db.get(Analysis, BASELINE_ID)
    baseline.analysis_type = "dynamic"
    current = Analysis(
        id=CURRENT_ID,
        sample_id=SAMPLE_ID,
        analysis_type="static",
        status="completed",
        result_path="unused/static_analysis.json",
    )
    test_db.add(current)
    test_db.commit()

    response = client.get(
        "/api/v1/comparisons/analyses",
        params={"baseline_id": BASELINE_ID, "current_id": CURRENT_ID},
    )
    assert response.status_code == 400
