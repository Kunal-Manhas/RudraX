# RudraX lightweight cloud demo

This profile is for a small, access-controlled academic demonstration. Use sanitized demonstration files and indicators. Run the local profile for advanced Ghidra analysis and synthetic Docker testing.

The live deployment uses `rudrax-backend` in Singapore and the existing `rudrax` frontend project. [Vercel frontend](https://rudrax-indol.vercel.app) · [Render health](https://rudrax-backend.onrender.com/health) · [Neon readiness](https://rudrax-backend.onrender.com/ready)

## Services and limits

| Component | Cloud role |
| --- | --- |
| Frontend | Vercel Vite preset, root directory `frontend/`, Node.js 24, output `dist/`. The build includes the responsive React investigation workspace and Tailwind. |
| Backend | One Render Free web process using `render.yaml` and `backend/requirements-cloud.txt`. The same process hosts a single durable-job runner. |
| PostgreSQL | A hostname-verified Neon direct connection for migrations and a hostname-verified pooled connection for the API. The app uses a local pool of two connections with no overflow. |
| Analysis | Bounded Python static analysis, static risk, comparisons, and IOC correlation. The hosted demo uses explicit VirusTotal hash lookups and consent-gated Gemini reports with deterministic fallback. External sandbox submissions are disabled. |
| Existing infrastructure | Redis, filesystem storage, Ghidra, and synthetic Docker remain supported locally. RabbitMQ, MinIO, and Nginx have no active application dependency. |

Provider documentation was checked in November 2026.

Render prohibits hosting or transmitting malicious software. This configuration is suitable for harmless demo fixtures. Keep real samples and confidential evidence in an approved local analysis environment. [Render Acceptable Use Policy](https://render.com/acceptable-use)

- Vercel Hobby supports personal, noncommercial Vite deployments. Set the frontend root to `frontend` and keep provider credentials out of Vite variables. [Vercel Hobby](https://vercel.com/docs/plans/hobby) · [Vite on Vercel](https://vercel.com/docs/frameworks/frontend/vite)
- Render Free lists 512 MB RAM and 0.1 CPU, spins down after 15 idle minutes, and provides an ephemeral filesystem. Free instance hours, pipeline minutes, and bandwidth are shared across the workspace. The owner confirmed available headroom and no payment method before launch. [Render Free](https://render.com/docs/free) · [Compute plans](https://render.com/docs/compute-plans)
- Neon Free offers a bounded PostgreSQL allocation and compute that can suspend while idle. Check the current storage and compute allowances for the selected project. Use encrypted connections with hostname verification. [Neon plans](https://neon.com/docs/introduction/plans) · [Secure connections](https://neon.com/docs/connect/connect-securely)
- VirusTotal's public API is restricted to noncommercial usage, 4 requests per minute and 500 per day. Enable it only for explicit indicator lookups. The app caches successful IOC lookups for 24 hours and distinguishes timeout, rate limit, and unavailable responses. [VirusTotal API limits](https://docs.virustotal.com/reference/public-vs-premium-api)

Use the [Phase 5 credential and provider guide](phase5-providers.md) for secret rotation, configuration checks, and provider approval. The closed harmless-fixture demo is the deployment target. Confirm workspace allowance, billing, and current provider terms before hosted activation.

## Configuration

- Use `.env.cloud.example` as the backend variable checklist. Set `PROFILE=cloud`, `DEBUG=false`, the PostgreSQL URL with `sslmode=verify-full`, a random URL-safe `CLOUD_ACCESS_TOKEN` of 32 to 128 characters, and exact HTTPS origins in the `CORS_ORIGINS` JSON array. Use a trusted CA for the selected database. A local test used an ephemeral self-signed certificate and TLS-required mode.
- Keep `DATABASE_URL`, `CLOUD_ACCESS_TOKEN`, `GEMINI_API_KEY`, and `VIRUSTOTAL_API_KEY` in backend configuration. Set only the public HTTPS `VITE_API_ORIGIN` in Vercel. Demo operators type the access token at runtime. The frontend keeps the bearer in memory and stores a separate random 256-bit workspace key in session storage. Each protected request carries both. The database scopes records by the workspace digest. Browser sessions independently own their uploads, results, reports, and comparisons. The bearer is a shared gate for an invited demo audience.
- Leave `THREAT_INTEL_PROVIDER=disabled` for an offline demo. To enable explicit IOC lookups, set `THREAT_INTEL_PROVIDER=virustotal` and supply the backend API key. For Triage opt-in requirements, see the [external sandbox guide](external-sandbox.md). See the [reporting guide](reporting.md) for guarded AI provider opt-in.
- The server accepts bounded plain text. The hosted demo keeps the approved digest lists empty and declines binary executable fixtures. Defaults allow 2 MiB per upload, one in-progress upload, eight active jobs, 100 admitted jobs including history, and 120 authenticated API requests per minute per instance. Configured uploads cannot exceed 4 MiB. A job has two attempts and a 25-second child timeout by default. Static strings are limited to 128 KiB of extracted bytes and serialized evidence to 1 MiB per job. Capacity rejects new uploads once full. Size and history limits bound demo database and memory use.

## Startup and migrations

Use the direct endpoint for approved Neon preflight and migrations. The hosted Render runtime uses the pooled connection with hostname verification. [Neon preflight](neon-preflight.md)

Apply migrations from a trusted administrative environment after provisioning an authorized demo database. Set the process-scoped backend settings and use the direct database URL. A production deploy does not run migrations automatically.

```sh
python -m pip install -r backend/requirements-cloud.txt
python -m alembic upgrade head
python -m alembic current
python -m alembic check
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port "$PORT" --workers 1 --limit-concurrency 12 --no-access-log
```

Expect revision `1e9d7b86c420`. `/health` reports process liveness and `/ready` checks database access and the required schema. Rolling back Phase 4 restores global SHA-256 uniqueness. If identical hashes exist in different workspaces, PostgreSQL rejects the downgrade transactionally. Back up approved demo data and arrange a forward migration before release if rollback would encounter that state.

## Operation and verification

Each accepted cloud upload queues static analysis immediately. The existing Start Static Analysis action retrieves that durable job. Uploading the same SHA-256 in the same workspace while a job is active reuses that job. Uploading it after a terminal result schedules a new run and retains earlier analysis evidence. Raw bytes are held in PostgreSQL while a job is pending or retrying, then cleared at completion or terminal failure. The child reads a temporary file and removes its directory on return or timeout. Results, reports, scores, and correlations use normalized PostgreSQL evidence. Legacy local filesystem results belong on the local profile.

The runner wakes at startup and when work is submitted. While work remains, it waits for the next retry or expired claim. It makes no periodic database polls when the queue is empty. Scale-to-zero can delay pending work until the next incoming request restarts the service. Keep one Uvicorn worker on the free service.

Disposable PostgreSQL 16.15 verified upgrades, rollback and re-upgrade, and preservation of a legacy row. The live Neon database reached the same Alembic head. The hosted fixture smoke tests verified hashing, correlation, exact-origin CORS, workspace access, synthetic risk, and persisted reports. Warm fixture analysis took 2.17 to 2.23 seconds through the API. The Render service peaked at 109.4 MiB across the sampled window. The deployment used only free plans. [Measured results](../../FINAL_PROJECT_SUMMARY.md) · [Release checklist](phase5-checklist.md)
