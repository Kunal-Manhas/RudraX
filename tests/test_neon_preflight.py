import sys
from types import SimpleNamespace

import certifi

import pytest

from backend.app.core import neon_preflight
from backend.app.db.tls import verified_tls_args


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


@pytest.mark.parametrize("ssl_in_use", [True, False])
def test_preflight_checks_client_tls_at_the_proxy(monkeypatch, capsys, ssl_in_use):
    host = "ep-example.neon.tech"
    monkeypatch.setenv("DATABASE_URL", f"postgresql+psycopg://fixture:fake@{host}/malware_analysis?sslmode=verify-full")
    monkeypatch.setattr(sys, "argv", ["neon_preflight", "--expected-host", host])

    class ProxyConnection:
        pgconn = SimpleNamespace(ssl_in_use=ssl_in_use)

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def execute(self, query):
            assert "pg_stat_ssl" not in query
            return SimpleNamespace(fetchone=lambda: ("malware_analysis", "fixture", 160015), fetchall=list)

    def connect(**options):
        assert options["sslmode"] == "verify-full" and options["sslrootcert"] == certifi.where()
        return ProxyConnection()

    monkeypatch.setattr(neon_preflight.psycopg, "connect", connect)
    if ssl_in_use:
        neon_preflight.main()
        assert "TLS with hostname verification" in capsys.readouterr().out
    else:
        with pytest.raises(SystemExit, match="TLS status"):
            neon_preflight.main()


def test_verified_tls_preserves_operator_ca_and_non_verified_mode():
    base = "postgresql+psycopg://fixture:fake@example.test/demo"
    assert verified_tls_args(base + "?sslmode=verify-full") == {"sslrootcert": certifi.where()}
    assert not verified_tls_args(base + "?sslmode=verify-full&sslrootcert=system")
    assert not verified_tls_args(base + "?sslmode=require")
