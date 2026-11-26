# Engineering instructions

These instructions apply throughout the repository. Read [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) for architecture and verification history and [ROADMAP.md](ROADMAP.md) for priorities.

## Working paths and development

- `backend/app/main.py` registers the FastAPI routes under `backend/app/api/routes/`. Services, SQLAlchemy models, and the Redis worker live under `backend/app/`. Alembic revisions are in `backend/alembic/versions/`.
- `frontend/src/main.jsx` mounts the React analysis page. UI components are in `frontend/src/components/`, with HTTP calls in `frontend/src/services/api.js`. Scoring and reports live in `correlation/`, sandbox lifecycle and telemetry in `sandbox/`, and backend regressions in `tests/`.
- Develop from the repository root in PowerShell with a Python virtual environment, the dependencies in `backend/requirements.txt`, and Node/npm with `frontend/package-lock.json`. Development PostgreSQL and Redis definitions are in `infrastructure/docker/docker-compose.yml`. Use local environment configuration and protect its values.
- Source-confirmed entry points are `python -m uvicorn backend.app.main:app --port 8001`, `python -m backend.app.workers.analysis_worker`, and `npm --prefix frontend run dev`. The Vite proxy targets port 8001 and the API exposes `/health`. Start services only in an authorized environment.
- Run `python -m pytest -q` from the root using `backend/requirements-test.txt` and the isolated settings described in [development setup](docs/deployment/development.md). Run `npm --prefix frontend test` and `npm --prefix frontend run build` for frontend verification. Report separately any UI behavior exercised in a browser.

## Change discipline

- Check Git status and inspect the relevant implementation and tests before editing. Preserve working behavior and all user modifications. Never overwrite or discard user changes.
- Prefer focused, incremental changes. Follow the surrounding Python type hints and SQLAlchemy session patterns and the React JSX, hooks, and shared API client conventions. Reuse existing code where it fits.
- Require regression tests for changed behavior. Distinguish source inspection, automated tests, and runtime verification in handoffs. Claim a passing test or build only after running it successfully.
- Minimize context use through targeted file reads and concise summaries. Record material architecture or verification changes in the project context.
- Never commit or push without explicit authorization. Never expose credentials, API keys, tokens, or other environment secrets.

## Analysis safety and evidence

- Never execute uploaded malware on the host. Preserve sandbox isolation controls. Real malware execution must stay disabled until a separately isolated environment has been validated and explicitly approved.
- Label synthetic evidence throughout the API, UI, and reports. Never represent synthetic telemetry as observed malware behavior or use it to produce a real malware risk score.
- Keep VirusTotal lookups explicit and read-only against the external service unless separately authorized. Never automatically upload samples to external services or visit extracted URLs.
- Preserve existing static risk-scoring weights unless a scoring redesign is explicitly requested. Treat shared indicators as investigative leads. Require independent evidence for malware-family attribution.
