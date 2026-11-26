from unittest.mock import Mock

from backend.app.api.routes import iocs as ioc_routes


ANALYSIS_ID = "22222222-2222-4222-8222-222222222222"
SUPPORTED_IOC_ID = "33333333-3333-4333-8333-333333333333"
UNSUPPORTED_IOC_ID = "44444444-4444-4444-8444-444444444444"


def test_list_iocs_does_not_call_virustotal(client, monkeypatch):
    mock_lookup = Mock()

    monkeypatch.setattr(
        ioc_routes,
        "get_ioc_report",
        mock_lookup,
    )

    response = client.get(
        f"/api/v1/analyses/{ANALYSIS_ID}/iocs"
    )

    assert response.status_code == 200

    body = response.json()

    assert body["total"] == 2
    assert len(body["iocs"]) == 2

    assert mock_lookup.call_count == 0

    supported = next(
        item for item in body["iocs"]
        if item["ioc_type"] == "domains"
    )

    assert supported["enrichment_supported"] is True
    assert supported["enrichment_status"] == "pending"


def test_successful_enrichment(client, monkeypatch):
    mock_lookup = Mock(
        return_value={
            "data": {
                "id": "example.test",
                "attributes": {
                    "reputation": 5,
                    "last_analysis_stats": {
                        "malicious": 2,
                        "suspicious": 1,
                        "undetected": 10,
                        "harmless": 5,
                    },
                    "last_analysis_results": {},
                    "tags": ["test"],
                },
            }
        }
    )

    monkeypatch.setattr(
        ioc_routes,
        "get_ioc_report",
        mock_lookup,
    )

    response = client.post(
        f"/api/v1/analyses/{ANALYSIS_ID}/iocs/{SUPPORTED_IOC_ID}/enrich"
    )

    assert response.status_code == 200

    body = response.json()

    assert body["cached"] is False
    assert body["ioc"]["enrichment_status"] == "completed"
    assert body["ioc"]["enrichment_source"] == "VirusTotal"
    assert body["ioc"]["enrichment_data"]["found"] is True
    assert body["ioc"]["enrichment_data"]["reputation"] == 5
    assert body["ioc"]["last_enriched_at"] is not None

    mock_lookup.assert_called_once_with(
        "domains",
        "example.test",
    )


def test_successful_enrichment_uses_cache(client, monkeypatch):
    mock_lookup = Mock(
        return_value={
            "data": {
                "id": "example.test",
                "attributes": {
                    "reputation": 5,
                    "last_analysis_stats": {},
                    "last_analysis_results": {},
                },
            }
        }
    )

    monkeypatch.setattr(
        ioc_routes,
        "get_ioc_report",
        mock_lookup,
    )

    url = (
        f"/api/v1/analyses/{ANALYSIS_ID}"
        f"/iocs/{SUPPORTED_IOC_ID}/enrich"
    )

    first_response = client.post(url)
    second_response = client.post(url)

    assert first_response.status_code == 200
    assert second_response.status_code == 200

    assert first_response.json()["cached"] is False
    assert second_response.json()["cached"] is True

    # Only one external lookup should occur.
    mock_lookup.assert_called_once()


def test_unsupported_ioc_type_is_rejected(client, monkeypatch):
    mock_lookup = Mock()

    monkeypatch.setattr(
        ioc_routes,
        "get_ioc_report",
        mock_lookup,
    )

    response = client.post(
        f"/api/v1/analyses/{ANALYSIS_ID}"
        f"/iocs/{UNSUPPORTED_IOC_ID}/enrich"
    )

    assert response.status_code == 400
    assert "not supported" in response.json()["detail"]["message"]

    assert mock_lookup.call_count == 0


def test_missing_ioc_returns_404(client):
    missing_ioc_id = "55555555-5555-4555-8555-555555555555"

    response = client.post(
        f"/api/v1/analyses/{ANALYSIS_ID}"
        f"/iocs/{missing_ioc_id}/enrich"
    )

    assert response.status_code == 404


def test_missing_analysis_returns_404(client):
    missing_analysis_id = "66666666-6666-4666-8666-666666666666"

    response = client.get(
        f"/api/v1/analyses/{missing_analysis_id}/iocs"
    )

    assert response.status_code == 404


def test_virustotal_failure_is_reported(client, monkeypatch):
    mock_lookup = Mock(
        side_effect=ioc_routes.VirusTotalError(
            "VirusTotal rate limit reached."
        )
    )

    monkeypatch.setattr(
        ioc_routes,
        "get_ioc_report",
        mock_lookup,
    )

    response = client.post(
        f"/api/v1/analyses/{ANALYSIS_ID}"
        f"/iocs/{SUPPORTED_IOC_ID}/enrich"
    )

    assert response.status_code == 502
    assert "rate limit" in response.json()["detail"].lower()

    mock_lookup.assert_called_once()
