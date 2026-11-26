import json
from unittest.mock import Mock

import pytest

from backend.app.api.routes import analyses
from backend.app.models.analysis import Analysis


ANALYSIS_ID = "22222222-2222-4222-8222-222222222222"
ANALYSIS_URL = f"/api/v1/analyses/{ANALYSIS_ID}"
VERIFIED_EVIDENCE = {
    "execution_mode": "real",
    "sample_executed": True,
    "real_malware_execution": True,
    "evidence_verified": True,
}
SYNTHETIC_EVIDENCE = {
    "execution_mode": "synthetic",
    "execution_type": "synthetic_test",
    "sample_executed": False,
    "real_malware_execution": False,
}
CORRELATIONS = [
    {"behavior": "process_file_network_activity", "confidence": 1.0},
]


@pytest.fixture
def save_behavior(test_db, monkeypatch, tmp_path):
    monkeypatch.setattr(analyses.settings, "result_storage_path", str(tmp_path))

    def save(execution_mode, evidence):
        behavior_path = tmp_path / "behavior_report.json"
        behavior_path.write_text(
            json.dumps({**evidence, "correlations": CORRELATIONS}),
            encoding="utf-8",
        )
        analysis = test_db.get(Analysis, ANALYSIS_ID)
        analysis.analysis_type = "dynamic"
        analysis.execution_mode = execution_mode
        analysis.result_path = str(behavior_path)
        test_db.commit()

    return save


def assert_unassessed(risk):
    assert risk["status"] == "not_assessed"
    assert risk["score"] is None
    assert risk["severity"] is None
    assert risk["findings"] == []


def test_synthetic_behavior_and_report_agree(client, save_behavior, monkeypatch):
    scorer = Mock(side_effect=AssertionError("Synthetic evidence reached scoring"))
    monkeypatch.setattr(analyses, "calculate_behavior_risk", scorer)
    save_behavior("synthetic", SYNTHETIC_EVIDENCE)

    risk_response = client.get(f"{ANALYSIS_URL}/behavior-risk")
    report_response = client.get(f"{ANALYSIS_URL}/report")
    behavior_response = client.get(f"{ANALYSIS_URL}/behavior")
    assert risk_response.status_code == 200
    assert report_response.status_code == 200
    assert behavior_response.status_code == 200

    risk = risk_response.json()["risk"]
    report = report_response.json()["report"]
    assert_unassessed(risk)
    assert report["risk"] == risk
    assert report["findings"] == []
    assert report["dynamic_summary"]["correlations"] == CORRELATIONS
    assert behavior_response.json()["behavior"]["correlations"] == CORRELATIONS
    scorer.assert_not_called()


@pytest.mark.parametrize(
    ("mode", "evidence"),
    [
        (None, VERIFIED_EVIDENCE),
        ("real", {**VERIFIED_EVIDENCE, "evidence_verified": None}),
        ("real", {**VERIFIED_EVIDENCE, "evidence_verified": "true"}),
        ("real", {**VERIFIED_EVIDENCE, "sample_executed": False}),
        ("real", {**VERIFIED_EVIDENCE, "real_malware_execution": False}),
        ("real", {**VERIFIED_EVIDENCE, "execution_type": "synthetic_test"}),
        ("real", SYNTHETIC_EVIDENCE),
        ("synthetic", VERIFIED_EVIDENCE),
    ],
)
def test_unverified_or_conflicting_evidence_skips_scoring(
    client, save_behavior, monkeypatch, mode, evidence
):
    scorer = Mock(side_effect=AssertionError("Unverified evidence reached scoring"))
    monkeypatch.setattr(analyses, "calculate_behavior_risk", scorer)
    save_behavior(mode, evidence)

    response = client.get(f"{ANALYSIS_URL}/behavior-risk")

    assert response.status_code == 200
    assert_unassessed(response.json()["risk"])
    assert client.get(f"{ANALYSIS_URL}/report").status_code == 403
    scorer.assert_not_called()


def test_verified_evidence_uses_existing_behavior_weights(
    client, save_behavior, monkeypatch
):
    scorer = Mock(wraps=analyses.calculate_behavior_risk)
    monkeypatch.setattr(analyses, "calculate_behavior_risk", scorer)
    save_behavior("real", VERIFIED_EVIDENCE)

    response = client.get(f"{ANALYSIS_URL}/behavior-risk")

    assert response.status_code == 200
    risk = response.json()["risk"]
    assert risk["status"] == "assessed"
    assert risk["score"] == 20
    assert risk["severity"] == "low"
    assert risk["findings"][0]["points"] == 20
    scorer.assert_called_once()
