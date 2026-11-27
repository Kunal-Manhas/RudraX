# Phase 6 release runbook

The existing Phase 5 release is live. Phase 6C is a local review candidate for the same Singapore Render Free service, Vercel Hobby project, and Neon Free database. Run the deployment sequence only after the owner authorizes the final checkpoint, push, merge, production migration, and deployments. Recheck the current included usage and free-tier eligibility of any enabled providers when authorizing the rollout. [Existing production configuration](production.md)

## Git deployment behavior

Authenticated read-only checks confirmed that Render `rudrax-backend` tracks `main` with `autoDeployTrigger=off`. Vercel `rudrax` tracks `main` for production, and `gitProviderOptions.createDeployments` is disabled. Verify both immediately before any authorized push. Changing these settings could cause a push to a feature branch to generate a preview or a push or merge to `main` to deploy production. [Render automatic deploys](https://render.com/docs/deploys#automatic-deploys) · [Vercel Git deployments](https://vercel.com/docs/git)

## Render Free environment

Use the existing service. The repository blueprint is a reusable template with a different service name. Preserve the single worker, request limits, and existing backend-only secrets.

```dotenv
PYTHON_VERSION=3.12.16
PROFILE=cloud
APP_ENV=production
DEBUG=false
CLOUD_UPLOAD_MODE=demo
DEMO_APPROVED_SHA256=[]
CLOUD_REQUESTS_PER_MINUTE=120
UPLOAD_LIMIT_BYTES=2097152
CLOUD_QUEUE_LIMIT=8
CLOUD_RESULT_LIMIT=100
JOB_TIMEOUT_SECONDS=25
ADVANCED_STATIC_ENABLED=false
ADVANCED_STATIC_COMPONENTS=["capstone","lief","yara"]
ADVANCED_STATIC_TIMEOUT_SECONDS=30
DYNAMIC_PROVIDER=disabled
TRIAGE_PUBLIC_SUBMISSIONS=false
HYBRID_ANALYSIS_SUBMISSION_APPROVED=false
HYBRID_ANALYSIS_DAILY_LIMIT=0
CORS_ORIGINS=["https://rudrax-indol.vercel.app"]
```

- Keep `DATABASE_URL` set to the existing pooled Neon URL with `sslmode=verify-full` and preserve `CLOUD_ACCESS_TOKEN`. Leave `PRIVATE_UPLOAD_TOKEN`, `GHIDRA_CONTAINER_IMAGE` and sandbox keys unset. The packaged catalog's SHA-256 manifest extends the built-in allowlist. Keep any existing separately reviewed text digests in `DEMO_APPROVED_SHA256`. The nine shipped assets need no extra entries. [Approved manifest](../../backend/app/demo_library/manifest.json)
- Preserve the authorized Phase 5 provider settings if their free use is still confirmed. VirusTotal uses `THREAT_INTEL_PROVIDER=virustotal`, existing `VIRUSTOTAL_API_KEY`, `VIRUSTOTAL_MINUTE_LIMIT=4`, and `VIRUSTOTAL_DAILY_LIMIT=500`. Use an explicit read-only SHA-256 lookup when approved.
- Gemini uses `AI_REPORTING_ENABLED=true`, `AI_PROVIDER=gemini`, `GEMINI_MODEL=gemini-3.5-flash-lite`, `AI_GEMINI_FREE_CONFIRMED=true`, `AI_ALLOW_PAID=false`, `AI_DAILY_REQUEST_LIMIT=5`, `AI_RETRY_LIMIT=0`, and the existing backend-only `GEMINI_API_KEY`. If free eligibility is uncertain, keep `AI_REPORTING_ENABLED=false` and use deterministic reporting. [Reporting configuration](reporting.md)
- For the baseline build, run `python -m pip install pip==26.2.1 && python -m pip install -r backend/requirements-cloud.txt`. Start with `python -m uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT --workers 1 --limit-concurrency 12 --no-access-log`. Use `/health` for liveness and `/ready` for the pooled database. Keep the service on Free and leave TriNetra untouched.
- For a separately authorized advanced parser validation, add `python -m pip install --only-binary=:all: -r backend/requirements-advanced.txt` to the build. Confirm the actual Render runtime has `libseccomp.so.2`, passes the parser restriction probe, and completes representative tests under its own free limits before approving `ADVANCED_STATIC_ENABLED=true`. Render lists Debian 12 for its native runtime. Its kernel restrictions and library availability remain unverified for RudraX. The advanced feature stays off until those checks pass. [Render native runtimes](https://render.com/docs/native-runtimes) · [Free compute limits](https://render.com/docs/compute-plans)

## Vercel Hobby environment

Keep the existing Vercel project with root `frontend`, Node 24, Vite preset, install command `npm ci`, build command `npm run build`, and output directory `dist`. The only application variable is `VITE_API_ORIGIN=https://rudrax-backend.onrender.com`. Use exact production CORS on Render. The frontend and its build configuration must contain no access tokens or provider credentials.

## Authorized release sequence

1. Review the complete candidate diff, rerun checks if it changed, and confirm that only the six exact source-reviewed executable artifacts are present. Stage explicit reviewed paths and create the authorized Phase 6 release commit. Record the Phase 5 rollback targets in the private runbook.
2. Recheck Render and Vercel auto-deploy and free allowances. Push the feature branch and merge the reviewed commit to `main` through the authorized Git workflow. Record the exact merged SHA. Keep the automatic deployments disabled through rollout.
3. In a process-scoped shell on the approved workstation, select the existing direct Neon DSN with hostname-verified TLS. Run the migration commands below. Confirm the expected database identity before upgrading. Stop and keep the Phase 5 deployment active if any verification fails.
4. Deploy the reviewed SHA to the existing Render service from its dashboard or with `render deploys create <rudrax-backend-service-id> --commit <merged-sha>`. Wait for the successful deploy and verify pooled readiness. Test missing auth, exact approved downloads and uploads, malformed or changed digest rejection, workspace isolation, and baseline static evidence including PE/DLL. Keep private intake and live dynamic execution disabled.
5. From the reviewed checkout linked to the existing Vercel project, run `vercel deploy --prod`. Confirm the authenticated frontend opens, serves the intended sample groups and policy, and displays new static results. Verify live export with approved fixtures and compare the download hash with the manifest. Check browser layout at desktop and mobile widths.
6. Check Alpha/Beta correlation, deterministic report output, and behavior risk N/A. If authorized with verified free eligibility, use one bounded Gemini request on typed harmless facts and one explicit VirusTotal hash lookup. Unknown hash reputation and unavailable external providers must display as such. Recheck no unsupported files or runtime data escaped workspace scoping.

```powershell
python -m alembic heads
python -m alembic current
python -m alembic upgrade b7a53df084e1
python -m alembic current
python -m alembic check
python -m alembic upgrade b7a53df084e1
```

Phase 6C adds no migration. The additive Phase 6 step from `1e9d7b86c420` is verified on disposable PostgreSQL. It adds nullable external provider provenance. Production migration remains pending separate authorization.

## Rollback

Disable advanced parsing and external submissions first. Restore the known Phase 5 Vercel production deployment and matching Render release `91247f0e7c06269407a0d117817d09c01658516c` with the existing provider settings. Confirm `/ready`, approved original fixtures, and deterministic reporting after rollback.

Keep the additive database revision in place during an application rollback. The downgrade is guarded if Hybrid Analysis jobs exist. Confirm no new data would be lost and obtain separate database authorization before any migration rollback. Never delete records to force a downgrade.
