"""Use shipped CA roots for portable PostgreSQL hostname verification."""

import certifi
from sqlalchemy.engine import URL, make_url


def verified_tls_args(database_url: str | URL) -> dict[str, str]:
    url = make_url(database_url)
    if url.drivername == "postgresql+psycopg" and url.query.get("sslmode") == "verify-full" and "sslrootcert" not in url.query:
        return {"sslrootcert": certifi.where()}
    return {}
