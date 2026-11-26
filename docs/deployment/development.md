# Development verification

Run these commands from the repository root in PowerShell. The baseline was verified with Python 3.12 and Node.js 24.

## Local profile

Keep PROFILE=local (the default). Use the existing PostgreSQL and Redis compose services under infrastructure/docker. Use the local requirements manifest, run Alembic to the current head before starting the API and worker, and keep the Vite API origin blank. The Phase 1 schema change is additive. The local worker still supports Ghidra when its launcher is configured and synthetic Docker testing when Docker is available.

Use the separate [cloud profile guide](production.md) for hosted configuration.

## Backend and frontend tests

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements-test.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pip check

npm --prefix frontend ci
npm --prefix frontend test
npm --prefix frontend ls --depth=0
npm --prefix frontend run build -- --emptyOutDir=false
```

Use an existing environment if it already has the declared dependencies. The test bootstrap sets `APP_ENV=test`, `DEBUG=false`, `DATABASE_URL=sqlite://`, `REDIS_URL=redis://127.0.0.1:1/0`, and a dummy `VIRUSTOTAL_API_KEY` before loading the app. Route tests override the session with in-memory SQLite and mock VirusTotal. No running PostgreSQL or Redis instance or real API key is required. The application still validates `DEBUG` as a boolean outside pytest.

## Dynamic evidence verification

The current worker produces synthetic evidence only. For the existing behavior scorer to run, a trusted server-side producer must mark the stored report as real and verified with `evidence_verified: true`, `sample_executed: true`, and `real_malware_execution: true`. The analysis record must independently have real mode, and synthetic execution metadata disqualifies the report. The regression suite uses fabricated metadata to exercise that path.

## Disposable PostgreSQL migration verification

Run the online commands only after explicit authorization for a dedicated, empty PostgreSQL database and an isolated role limited to that database. Use local or otherwise isolated PostgreSQL 16. Confirm the target from your approved provisioning setup and supply its connection URL via the process-scoped `PHASE0_DISPOSABLE_DATABASE_URL` variable through an approved secret mechanism. Its scheme must be `postgresql+psycopg://`. Do not write it into the repository or print it. Redis can stay offline.

In a fresh PowerShell session, run:

```powershell
if (-not $env:PHASE0_DISPOSABLE_DATABASE_URL -or
    $env:PHASE0_DISPOSABLE_DATABASE_URL -notlike 'postgresql+psycopg://*') {
    throw 'Set the approved disposable PostgreSQL URL before running Alembic.'
}
$env:APP_ENV = 'test'
$env:DEBUG = 'false'
$env:DATABASE_URL = $env:PHASE0_DISPOSABLE_DATABASE_URL
$env:REDIS_URL = 'redis://127.0.0.1:1/0'

function Invoke-DisposableAlembic {
    & .\.venv\Scripts\python.exe -m alembic @args
    if ($LASTEXITCODE -ne 0) { throw 'Alembic verification failed.' }
}
Invoke-DisposableAlembic current
Invoke-DisposableAlembic upgrade 037334096055
Invoke-DisposableAlembic current
Invoke-DisposableAlembic upgrade head
Invoke-DisposableAlembic current
Invoke-DisposableAlembic check
```

The initial revision should be empty. The next two `current` results should report `037334096055` and `c4e8a2b91d70 (head)` respectively. Verify that `analyses.execution_mode` is nullable and that the IOC table has its foreign key, unique constraint, indexes, and `pending` server default. The IOC model also supplies `pending` in Python. Alembic's default comparison may omit server defaults, so inspect the live schema for this default during the authorized verification.
