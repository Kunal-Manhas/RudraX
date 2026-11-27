# RudraX Neon deployment preflight

The owner must confirm the exact direct endpoint from the existing Neon project, its intended isolated branch, and the database name `malware_analysis`. Use rotated credentials. The repository and OneDrive are unsuitable locations for connection strings.

## Approved read-only inspection

From the repository root in a private PowerShell session, supply the direct connection URL using masked input. The URL must use `postgresql+psycopg`, `sslmode=verify-full`, and a trusted CA. Retain the provider's channel-binding requirement where applicable. Do not place a URL in shell history, a visible command argument, application logs, or deployment documentation.

```powershell
$env:PROFILE = 'cloud'
$env:APP_ENV = 'production'
$env:DEBUG = 'false'
$env:CORS_ORIGINS = '["https://frontend.example.test"]'
$env:CLOUD_ACCESS_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
$privateUrl = Read-Host 'Rotated direct Neon URL' -AsSecureString
try {
    $env:DATABASE_URL = [Net.NetworkCredential]::new('', $privateUrl).Password
    $endpoint = Read-Host 'Verified direct Neon hostname'
    & .\.venv\Scripts\python.exe -m backend.app.core.neon_preflight --expected-host $endpoint
    if ($LASTEXITCODE) { throw 'Preflight failed' }
    & .\.venv\Scripts\python.exe -m alembic current
    if ($LASTEXITCODE) { throw 'Revision inspection failed' }
} finally {
    Remove-Item Env:DATABASE_URL, Env:CLOUD_ACCESS_TOKEN -ErrorAction SilentlyContinue
    $privateUrl.Dispose()
}
```

Confirm ownership and branch identity in the Neon dashboard. The preflight checks the authorized hostname, server database name, PostgreSQL 16 or newer, client TLS with hostname verification using the shipped CA bundle by default, public tables and any migration revision. Stop for unexpected tables, existing data, unknown revisions or an unavailable CA. Review relevant table contents and privileges privately with read-only SQL. An empty schema is expected for a fresh release.

## Approved migration and smoke tests

Once the intended isolated database is positively identified and the authorized read-only preflight has passed, re-enter the same verified direct URL using the masked workflow. Confirm the target again, then run `python -m alembic heads`, `python -m alembic upgrade head`, `python -m alembic current`, and `python -m alembic check`. Check each exit code and expect the single head `1e9d7b86c420`. Repeat the upgrade to verify it is a no-op. Use only the approved disposable workspace for fixture uploads and restart-persistence checks. Do not run a downgrade on the hosted database as a smoke test.

For Render runtime, select the verified Neon pooled URL for the same database. Neon can terminate client TLS at its proxy, so the preflight checks libpq client TLS instead of the backend server’s TLS statistics. SQLAlchemy uses two connections with no overflow, disables psycopg’s automatic prepared statements and locks only within transactions. Confirm through a hosted smoke test. Prefer the direct endpoint for migrations and backups. [Neon pooling guidance](https://neon.com/docs/connect/connection-pooling)
