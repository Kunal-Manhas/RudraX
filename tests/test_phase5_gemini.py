import json

import pytest
from pydantic import SecretStr

from backend.app.core.config import settings
from backend.app.services import report_ai


def test_gemini_model_override_requires_free_tier_confirmation(monkeypatch):
    values = {"ai_provider": "gemini", "ai_reporting_enabled": True,
              "gemini_api_key": SecretStr("test"), "ai_model": "generic",
              "gemini_model": "gemini-3.5-flash-lite", "ai_allow_paid": False,
              "ai_gemini_free_confirmed": False}
    for key, value in values.items():
        monkeypatch.setattr(settings, key, value)
    assert report_ai.provider_configuration() is None
    monkeypatch.setattr(settings, "ai_gemini_free_confirmed", True)
    config = report_ai.provider_configuration()
    url, _, payload = report_ai.build_request(config, '{"facts":[]}')
    assert url.endswith("/gemini-3.5-flash-lite:generateContent")
    assert "tools" not in payload
    schema = payload["generationConfig"]["responseJsonSchema"]
    assert schema["additionalProperties"] is False
    assert schema["properties"]["highlights"]["maxItems"] == 6


@pytest.mark.parametrize("status, expected", [(400, "request_rejected"), (404, "model_unavailable")])
def test_provider_rejections_are_sanitized(monkeypatch, status, expected):
    class Response:
        status_code = status

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

    monkeypatch.setattr(report_ai.requests, "post", lambda *a, **kw: Response())
    with pytest.raises(report_ai.ReportProviderError) as error:
        report_ai.fetch_output("unused", {}, {}, 5)
    assert error.value.code == expected


@pytest.mark.parametrize(("detail", "code", "label"), [
    ({"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "API_KEY_INVALID"},
     "authentication_failed", "api_key_invalid"),
    ({"@type": "type.googleapis.com/google.rpc.BadRequest", "fieldViolations": [
        {"field": "generation_config.response_json_schema", "description": "private material"},
    ]}, "request_rejected", "response_schema"),
    ({"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "untrusted secret"},
     "request_rejected", None),
])
def test_gemini_http_400_uses_only_allowlisted_diagnostics(monkeypatch, caplog, detail, code, label):
    class Response:
        status_code = 400

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def iter_content(self, _):
            yield json.dumps({"error": {"message": "private material", "details": [detail]}}).encode()

    monkeypatch.setattr(report_ai.requests, "post", lambda *a, **kw: Response())
    caplog.set_level("INFO", logger=report_ai.__name__)
    with pytest.raises(report_ai.ReportProviderError) as intercepted:
        report_ai.fetch_output("https://generativelanguage.googleapis.com/v1beta/models/test:generateContent", {}, {}, 5)
    assert (intercepted.value.code, intercepted.value.detail) == (code, label)
    assert "private material" not in caplog.text and "untrusted secret" not in caplog.text
