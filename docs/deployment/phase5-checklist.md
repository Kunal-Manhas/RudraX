# Phase 5 deployment checklist

Run this checklist only after deployment authorization. The Phase 4 verification used local services and mocks. No Vercel, Render, Neon, or provider account was provisioned or charged.

## Release gates

- The Phase 4 candidate passed live PyPI and npm audits after patching certifi, Vite, and source-map-js. Before public access, rerun `pip-audit` with the PyPI advisory service on the exact backend release environment and resolved cloud dependencies. Run `npm audit` against the official npm registry on the committed frontend lockfile. Confirm `python -m pip check`, `python -m pytest -q`, `npm --prefix frontend test`, both frontend production builds, and `git diff --check` on the release candidate.
- Confirm current account terms, region, free allowances, and billing settings for Vercel Hobby, Render Free, and Neon Free. Keep paid options disabled. Use harmless demo fixtures and keep the shared demo token within the authorized audience.
- Record the exact release commit and rollback plan. Back up any approved demo history before changing the schema. Prefer a forward fix after workspaces have admitted identical hashes. The Phase 4 downgrade restores global SHA-256 uniqueness and fails safely if duplicate hashes exist across workspaces.

## Database and backend

1. Provision a dedicated Neon PostgreSQL database. Use a direct connection URL with the `postgresql+psycopg://` driver, `sslmode=verify-full`, and the provider's trusted CA chain. Put credentials in deployment secrets and process-scoped environment variables.
2. Set `PROFILE=cloud`, `APP_ENV=production`, and `DEBUG=false`. Generate the shared bearer token with a secure random generator such as Python's `secrets.token_urlsafe(48)`. Set `CORS_ORIGINS` to a JSON array containing the exact Vercel HTTPS origin with no trailing slash.
3. Leave `DEMO_APPROVED_SHA256=[]`, `THREAT_INTEL_PROVIDER=disabled`, `DYNAMIC_PROVIDER=disabled`, `TRIAGE_PUBLIC_SUBMISSIONS=false`, `AI_REPORTING_ENABLED=false`, and `AI_PROVIDER=disabled`. The built-in text fixtures work with these settings. Set `AI_ALLOW_PAID=false`. Review all other limits in [.env.cloud.example](../../.env.cloud.example).
4. From the release checkout and a trusted migration environment with the direct Neon URL, run:

   ```sh
   python -m pip install -r backend/requirements-cloud.txt
   python -m alembic heads
   python -m alembic upgrade head
   python -m alembic current
   python -m alembic check
   ```

   Expect one head, `1e9d7b86c420`, and zero pending schema operations.
5. Use [render.yaml](../../render.yaml) for one Free web process. Build with `pip install -r backend/requirements-cloud.txt`. Start with `python -m uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT --workers 1 --limit-concurrency 12 --no-access-log`. Configure `/health` as the liveness probe, and verify `/ready` separately. Keep migrations out of the web start command.
6. Confirm bounded behavior at the configured limits. Defaults allow 2 MiB per file, one active upload, eight waiting or active jobs, 100 admitted analysis jobs, 200 investigation reports, and 120 authenticated API requests per process per minute. Monitor database size and memory during a harmless fixture run.

## Frontend

1. In Vercel, choose the Vite preset, project root `frontend`, and Node.js 24. Use `npm ci`, `npm run build`, and output `dist`. Set only `VITE_API_ORIGIN` to the final Render HTTPS origin. Credentials remain in backend secrets.
2. Review the response headers in [vercel.json](../../frontend/vercel.json). Its content security policy permits the standard Render HTTPS domain. For a custom API domain, change `connect-src` to include that exact origin and rebuild. Add only explicitly approved frontend origins to backend CORS.
3. Check the production bundle locally with the non-live placeholder `VITE_API_ORIGIN=https://backend.example.test` before substituting the actual deployment origin. Confirm that views and the release do not embed credentials.

## Authorized hosted smoke test

1. Check cold and warm response times separately. Confirm HTTPS, expected frontend and API response headers, the exact-origin CORS preflight, `/health`, and `/ready`. Verify that unauthenticated data requests fail.
2. Open two independent browser sessions using the demo token. Submit `workstation-notes.txt` in the first session, open the static results, and check the IOC total and recent job. Check that the second session cannot access its sample, evidence, comparison, or report IDs. Confirm persisted analysis retrieval after an authorized web-process restart with the original browser access context.
3. Load prepared synthetic behavior. Check that its score is N/A, its report says that the file was never transferred or executed, and no behavioral severity is presented. Generate the deterministic report and confirm JSON, printable HTML, and browser PDF output. Submit the gateway fixture to verify cross-sample relationships.
4. Record response times, memory peak, database usage, request counts, cost dashboard, provider-disabled status, and acceptable cold-start behavior. Unrestricted executable uploads and real malware execution stay disabled. Any live external provider test requires separate approval, a verified harmless fixture, reviewed retention terms, and confirmed free-tier eligibility.
