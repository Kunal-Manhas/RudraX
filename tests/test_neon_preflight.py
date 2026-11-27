import sys

import pytest

from backend.app.core import neon_preflight


@pytest.mark.parametrize("url", [
    "postgresql+psycopg://fixture:fake@127.0.0.1/malware_analysis?sslmode=verify-full",
    "postgresql+psycopg://fixture:fake@ep-example-pooler.neon.tech/malware_analysis?sslmode=verify-full",
    "postgresql+psycopg://fixture:fake@ep-example.neon.tech/malware_analysis?sslmode=require",
    "postgresql+psycopg://fixture:fake@ep-example.neon.tech/malware_analysis?sslmode=verify-full&hostaddr=127.0.0.1",
])
def test_preflight_refuses_wrong_target_or_tls_before_connecting(monkeypatch, url):
    def forbidden(**options):
        pytest.fail("Unsafe connection attempt")

    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setattr(sys, "argv", ["neon_preflight", "--expected-host", "ep-example.neon.tech"])
    monkeypatch.setattr(neon_preflight.psycopg, "connect", forbidden)
    with pytest.raises(SystemExit, match="Refusing"):
        neon_preflight.main()
