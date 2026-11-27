"""Read-only deployment preflight. Run only with approval for the intended Neon endpoint."""

import argparse
import os

import psycopg
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy.exc import ArgumentError
from sqlalchemy.engine import make_url

from backend.app.db.tls import verified_tls_args


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-host", required=True, help="Direct endpoint from the verified Neon project and branch.")
    args = parser.parse_args()
    try:
        url = make_url(os.environ.get("DATABASE_URL", ""))
        if (
            url.drivername != "postgresql+psycopg" or url.database != "malware_analysis" or url.host != args.expected_host
            or not url.host.endswith(".neon.tech") or "-pooler." in url.host
            or url.query.get("sslmode") != "verify-full"
        ):
            raise SystemExit("Refusing unverified Neon target or connection settings.")
        if (set(url.query) - {"sslmode", "channel_binding", "sslrootcert"}
                or any(not isinstance(value, str) for value in url.query.values())):
            raise SystemExit("Refusing unexpected Neon connection options.")
        with psycopg.connect(
            dbname=url.database, host=url.host, port=url.port or 5432,
            user=url.username, password=url.password, connect_timeout=5,
            **verified_tls_args(url), **url.query,
        ) as connection:
            connection.execute("SET TRANSACTION READ ONLY")
            connection.execute("SET LOCAL statement_timeout = '5s'")
            database, role, version = connection.execute(
                "SELECT current_database(), current_user, current_setting('server_version_num')::int"
            ).fetchone()
            # The Neon proxy terminates client TLS before forwarding to Postgres.
            if database != "malware_analysis" or role != url.username or version < 160000 or not connection.pgconn.ssl_in_use:
                raise SystemExit("Unexpected database identity, PostgreSQL version or TLS status.")
            tables = connection.execute(
                "SELECT relname FROM pg_stat_user_tables WHERE schemaname = 'public' ORDER BY relname"
            ).fetchall()
            print(f"Verified database name, PostgreSQL version number {version}, and TLS with hostname verification.")
            print("Public tables:", ", ".join(name for (name,) in tables) or "none")
            if ("alembic_version",) in tables:
                revisions = [revision for (revision,) in connection.execute(
                    "SELECT version_num FROM public.alembic_version LIMIT 10"
                )]
                known = {item.revision for item in ScriptDirectory.from_config(Config("alembic.ini")).walk_revisions()}
                if len(revisions) != 1 or revisions[0] not in known:
                    raise SystemExit("Unexpected Alembic revision state. Review before migration.")
                print("Applied revision:", revisions[0])
            elif tables:
                raise SystemExit("Public schema has tables without an Alembic version. Review before migration.")
    except (psycopg.Error, ArgumentError, ValueError):
        raise SystemExit("Neon preflight failed. Verify connection settings and permissions privately.") from None


if __name__ == "__main__":
    main()
