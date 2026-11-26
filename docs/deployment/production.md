# Lightweight cloud demo

This profile is for a small, access-controlled academic demonstration. Use sanitized demonstration files and indicators. Run the local profile for advanced Ghidra analysis and synthetic Docker testing.

## Services and limits

| Component | Cloud role |
| --- | --- |
| Frontend | Vercel Vite preset, root directory `frontend/`, Node.js 24, output `dist/`. The build includes React, existing styles, and Tailwind utilities for the access form. |
| Backend | One Render Free web process using `render.yaml` and `backend/requirements-cloud.txt`. The same process hosts a single durable-job runner. |
| PostgreSQL | Neon direct connection for migrations and runtime. The app uses a pool of two connections with no overflow. Use a dedicated database for the demo. |
| Analysis | Bounded Python static analysis, reports, static scoring, comparisons, and IOC correlation. VirusTotal IOC lookup is explicit and optional. Triage evidence is opt-in for approved harmless fixtures. Consent-gated AI generation is disabled by default and deterministic reporting remains available. |
| Existing infrastructure | Redis, filesystem storage, Ghidra, and synthetic Docker remain supported locally. RabbitMQ, MinIO, and Nginx have no active application dependency. |

Provider documentation was checked in November 2026.

Render prohibits hosting or transmitting malicious software. This configuration is suitable for harmless demo fixtures. Keep real samples and confidential evidence in an approved local analysis environment. [Render Acceptable Use Policy](https://render.com/acceptable-use)

- Vercel Hobby supports personal, noncommercial Vite deployments. Set the frontend root to `frontend` and keep provider credentials out of Vite variables. [Vercel Hobby](https://vercel.com/docs/plans/hobby) · [Vite on Vercel](https://vercel.com/docs/frameworks/frontend/vite)
- Render Free lists 512 MB RAM and 0.1 CPU, spins down after 15 idle minutes, and provides an ephemeral filesystem. First requests can take about a minute to start. Free instance hours and workspace bandwidth have limits. A live deployment and monthly cost have yet to be measured. Check account limits before enabling public traffic or outbound lookups. [Render Free](https://render.com/docs/free) · [Compute plans](https://render.com/docs/compute-plans)
- Neon Free offers a bounded PostgreSQL allocation and compute that can suspend while idle. Check the current storage and compute allowances for the selected project. Use encrypted connections with hostname verification. [Neon plans](https://neon.com/docs/introduction/plans) · [Secure connections](https://neon.com/docs/connect/connect-securely)
- VirusTotal's public API is restricted to noncommercial usage, 4 requests per minute and 500 per day. Enable it only for explicit indicator lookups. The app caches successful IOC lookups for 24 hours and distinguishes timeout, rate limit, and unavailable responses. [VirusTotal API limits](https://docs.virustotal.com/reference/public-vs-premium-api)

## Configuration

- Use `.env.cloud.example` as the backend variable checklist. Set `PROFILE=cloud`, `DEBUG=false`, the PostgreSQL URL with `sslmode=verify-full`, a random URL-safe `CLOUD_ACCESS_TOKEN` of 32 to 128 characters, and exact HTTPS origins in the `CORS_ORIGINS` JSON array. Use a trusted CA for the selected database. A local test used an ephemeral self-signed certificate and TLS-required mode.
- Keep `DATABASE_URL`, the demo token, and `VIRUSTOTAL_API_KEY` in backend configuration. Set only the public HTTPS `VITE_API_ORIGIN` in Vercel. Demo operators type the access token at runtime. The frontend keeps it in memory, and the API protects its data routes with that token. It is a shared gate for a closed demo.
- Leave `THREAT_INTEL_PROVIDER=disabled` for an offline demo. To enable explicit IOC lookups, set `THREAT_INTEL_PROVIDER=virustotal` and supply the backend API key. For Triage opt-in requirements, see the [external sandbox guide](external-sandbox.md). See the [reporting guide](reporting.md) for guarded AI provider opt-in.
- Defaults allow 2 MiB per upload, one in-progress upload, eight active jobs, and 100 admitted jobs including history. Configured uploads cannot exceed 4 MiB. A job has two attempts and a 25-second child timeout by default. Static strings are limited to 128 KiB of extracted bytes and serialized evidence to 1 MiB per job. Capacity rejects new uploads once full. Size and history limits are intended to bound demo database and memory use.

## Startup and migrations

Apply migrations from a trusted administrative environment after provisioning an authorized demo database. Set the process-scoped backend settings and use the direct database URL. A production deploy does not run migrations automatically.

```sh
python -m pip install -r backend/requirements-cloud.txt
python -m alembic upgrade head
python -m alembic current
python -m alembic check
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port "$PORT" --workers 1 --limit-concurrency 12 --no-access-log
```

Expect revision `7a5d12bb9e30`. `/health` reports process liveness and `/ready` checks database access and the required schema. Rolling back Phase 3 drops stored investigation reports and request quota records. Back up any required demo data before an authorized rollback.

## Operation and verification

Each accepted cloud upload queues static analysis immediately. The existing Start Static Analysis action retrieves that durable job. Uploading the same SHA-256 while a job is active reuses that job. Uploading it after a terminal result schedules a new run and retains earlier analysis evidence. Raw bytes are held in PostgreSQL while a job is pending or retrying, then cleared at completion or terminal failure. The child reads a temporary file and removes its directory on return or timeout. Results, reports, scores, and correlations use normalized PostgreSQL evidence. Legacy local filesystem results belong on the local profile.

The runner wakes at startup and when work is submitted. While work remains, it waits for the next retry or expired claim. It makes no periodic database polls when the queue is empty. Scale-to-zero can delay pending work until the next incoming request restarts the service. Keep one Uvicorn worker on the free service.

Disposable PostgreSQL 16.15 with TLS verified upgrades, repeat upgrade, Phase 1 rollback and re-upgrade, and preservation of a legacy row. The cloud API was tested without Redis or sandbox imports. The smoke test uploaded harmless text, compared its SHA-256, read its results and report from PostgreSQL, verified raw-byte cleanup, and exercised competing worker claims. The tests used no cloud accounts, provider calls, or real malware execution. A loopback Uvicorn startup measured 85.6 MiB of working set on Windows with an unavailable database and no active job. This is a local startup measurement. Hosted cold starts, throughput, usage and billing remain to be measured after deployment authorization.
