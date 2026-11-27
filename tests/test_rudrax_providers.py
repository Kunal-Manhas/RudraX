import json

from backend.app.core.config import Settings
from backend.app.services import virustotal


def test_read_only_reputation_response_matches_fixture(monkeypatch):
    digest = "a" * 64
    closed = []

    class Response:
        status_code = 200

        def iter_content(self, _):
            yield json.dumps({"data": {"attributes": {
                "sha256": digest, "last_analysis_stats": {"harmless": 2, "malicious": 0},
            }}}).encode()

        def close(self):
            closed.append(True)

    def request(url, **options):
        assert url == f"https://www.virustotal.com/api/v3/files/{digest}"
        assert options["allow_redirects"] is False
        assert options["stream"] is True
        return Response()

    monkeypatch.setattr(virustotal.requests, "get", request)
    result = virustotal.normalize_report(virustotal.get_file_report(digest))
    assert result["found"] and result["sha256"] == digest
    assert result["last_analysis_stats"] == {"malicious": 0, "harmless": 2}
    assert closed == [True]


def test_legacy_display_name_is_branded_without_overriding_custom_names():
    config = dict(_env_file=None, profile="local", database_url="sqlite://", redis_url="redis://127.0.0.1:1/0")
    assert Settings(app_name="Malware Analysis Platform", **config).app_name == "RudraX"
    assert Settings(app_name="Custom analyst console", **config).app_name == "Custom analyst console"


def test_hybrid_analysis_is_explicitly_unavailable(client):
    provider = client.get("/api/v1/capabilities").json()["providers"]["hybrid_analysis"]
    assert provider == {"provider": "hybrid_analysis", "status": "unavailable"}
