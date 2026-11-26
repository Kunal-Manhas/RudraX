# Project context

The Malware Analysis Platform is a defensive investigation workspace for suspicious files. The intended product brings sample intake, static and reverse-engineering evidence, threat intelligence, isolated behavior evidence, correlation, and explainable reports into a single workflow. AI assistance and observed malware telemetry are future capabilities.

## Phase 0 baseline

The original audit reported 90 Python files passing syntax inspection and identified 19 test functions. Phase 0 reproduced the historical 19-test baseline. Final verification passed 29 backend tests, 6 frontend tests, the production build, both dependency health checks, and Git whitespace checks. The backend run reported three existing deprecation warnings.

The Phase 0 checkpoint covers the reviewed application, migrations, reproducible test settings, and regressions. Commit 7bc44ac predates this baseline. Local samples, archives, runtime data, and generated artifacts are excluded.

## Phase 1 operating profiles

Local mode retains the Redis list worker, Python static analysis, optional Ghidra, and synthetic Docker evidence. Cloud mode serves the same API from one FastAPI process and uses PostgreSQL for job claims and normalized evidence. The cloud configuration requires TLS and demo access. It starts without Redis, Docker, Ghidra, RabbitMQ, MinIO, or Nginx. Vercel serves React with existing styles and Tailwind utilities for the demo access form.

Revision f2b74ec98501 adds the cloud job table and a normalized result column. Existing local records remain readable through the local filesystem path flow. A cloud upload creates an analysis and durable job in one transaction. The Python analysis child uses a bounded temporary file and never executes the upload. Terminal jobs clear raw payloads. The database persists job attempts, claim expiry, sanitized failures, results, and IOC evidence. The job model reserves a field for a future provider task identifier.

The lightweight profile, migration and rollback were tested on a disposable TLS-enabled PostgreSQL 16.15 instance. The hosting configurations are prepared, and hosted uptime, throughput, and quota consumption remain unmeasured. See the [hosting guide](docs/deployment/production.md).

## Phase 2 analysis engine

Phase 2 adds passive PE export and certificate-table metadata, malformed PE handling, read-only cached SHA-256 reputation, and optional Triage analysis for approved harmless fixtures. The existing local and cloud static paths and static scoring weights remain. The cloud demo accepts plain text or operator-approved PE digests and keeps real local execution disabled.

The external job commits consent and its submission marker before the request. Once Triage returns a sample ID, the worker resumes polling that durable ID. A connection failure during the submission can leave an uncertain outcome. That job is terminal and is never submitted again automatically. Provider reports are reduced to bounded fields, with task and hash checks before observations can contribute to behavior risk or cross-sample matching. Partial, failed, unavailable, and synthetic evidence have no numeric risk score. Repeated behavioral indicators contribute once.

Alembic revision 4c891de3a276 adds sandbox consent, submission metadata, and cached hash reputation. Local disposable PostgreSQL 16.15 over TLS verified the upgrade and rollback and the mocked provider workflow. No live submission or provider credentials were used. See the [external sandbox guide](docs/deployment/external-sandbox.md).

## Phase 3 investigation reporting

The investigation report API builds versioned reports from completed static analyses and bounded, normalized optional-stage evidence. File names, paths, raw strings, credentials, and raw provider payloads stay out of the report snapshot. The model sees a narrower projection of typed facts and permitted actions. Gemini and OpenAI can prioritize known evidence and recommend reviewed defensive actions. Application templates render the prose and preserve existing deterministic risk and provenance.

Each report is scoped to an analysis and a browser-held access key. PostgreSQL persists consent-gated jobs, evidence snapshots, reports, revision fingerprints, quota reservations, and provider usage. Versioned JSON and printable HTML exports remain available using the deterministic report if the provider is disabled or fails.

Alembic revision 7a5d12bb9e30 was tested on disposable TLS-enabled PostgreSQL 16.15. Both provider envelopes were tested with mocks, and durable mocked generation, access isolation, reuse, and quota fallback were exercised against PostgreSQL. Live AI and Triage validation remain pending. See the [reporting guide](docs/deployment/reporting.md).

## Phase 4 investigation workspace and security

The React workspace has an evidence-backed dashboard, drag-and-drop intake, and focused views for static and dynamic evidence, intelligence and IOCs, relationships, and reporting. Two built-in harmless text fixtures support real static analysis and shared IOC correlation. A completed built-in fixture can display prepared synthetic behavior. No file is transferred or executed for that demonstration, and its behavior risk is N/A in the UI and API reports.

Hosted access combines a shared demo bearer with a separate 256-bit browser workspace key. The database stores the key digest. Hosted reads scope samples, analyses, IOCs, comparisons, and reports to that workspace. Report access independently requires its own browser key. Separate browser sessions can submit the same fixture without sharing records. Legacy local data stays in the local profile. The cloud accepts exact approved fixture digests, limits authenticated requests per process, maintains global queue and report limits, and records provider request quotas in PostgreSQL. Cloud production requires explicit HTTPS CORS origins.

The seven-revision chain reached `1e9d7b86c420` on disposable PostgreSQL 16.15 with TLS. Repeat upgrade, downgrade before introducing duplicate digests, re-upgrade, metadata consistency, and preservation of a legacy row were verified. Cloud smoke tests covered restart retrieval, scoped records, cleared payloads, competing job claims, and mocked Gemini generation and quota fallback. Triage and OpenAI regression calls used mocks. Local Chrome testing against the Redis-backed worker covered two fixture submissions, drag-and-drop, shared IOC correlation, prepared behavior, deterministic reports, JSON, printable HTML, and browser PDF. The keyboard skip control showed visible focus. Desktop, tablet, and mobile layouts at 1440, 820, and 390 CSS pixels fit the viewport. Disposable PostgreSQL and Redis containers were removed.

The Windows cloud verification process used 96.7 MiB at readiness and peaked at 97.9 MiB across the first harmless static job. The lifespan and readiness probe took 142 ms, and job completion was observed after 431 ms including polling. These timings exclude deployment cold starts. Memory excludes PostgreSQL and the isolated static child. Hosted throughput, full memory peak, cost, and provider quotas require authorized hosted verification.

The final suites passed 62 backend tests with three deprecation warnings and 13 frontend tests. Both production builds passed. The hosted bundle was approximately 89.7 kB gzip JavaScript and 7.9 kB gzip CSS. Backend and frontend dependency health checks passed. The final live audit used `pip-audit` 2.10.1 against PyPI for the installed backend and resolved cloud manifest, and the official npm registry for the frontend lockfile. PyPI initially listed the same critical certifi trust-bundle advisory twice. The backend manifests now pin certifi 2026.10.18. Vite moved from 8.3.0 to 8.3.3 for development-server advisories, and the lockfile moved source-map-js from 1.2.1 to 1.2.4 for a source-map parsing denial of service. Both live audits passed after remediation. Both production builds, the test suites and health checks were rerun, and the disposable PostgreSQL 16.15 migration and smoke checks passed again. [certifi advisory](https://github.com/advisories/GHSA-6q48-6c7w-9gw2) · [Vite Windows advisory](https://github.com/advisories/GHSA-587h-7wmj-h5pm) · [source-map-js advisory](https://github.com/advisories/GHSA-68fv-2mgg-jv7q). See [Phase 5 deployment prerequisites](docs/deployment/phase5-checklist.md).

## Stack and runtime boundaries

| Layer | Source-confirmed architecture |
| --- | --- |
| Frontend | React and Vite with JavaScript/JSX. `frontend/src/main.jsx` mounts `pages/Analysis.jsx`. The shared API client and analysis comparison and cross-sample components support the investigation workflow. The dev proxy forwards `/api` to localhost port 8001. |
| API and persistence | Python, FastAPI, Uvicorn, Pydantic settings, SQLAlchemy, psycopg, PostgreSQL, and Alembic. `backend/app/main.py` is the registered API entry point. Tests use pytest and FastAPI's TestClient, with an in-memory SQLite fixture for route tests. |
| Queue and worker | In local mode, the API enqueues analysis IDs in the Redis list `analysis_jobs`. `backend/app/workers/analysis_worker.py` consumes them with a blocking pop and writes analysis state and result paths. This list-based handoff has no durable acknowledgement or replay in the active worker path. |
| Storage | In local mode, configurable storage paths default to `storage/samples/`, `storage/results/`, `storage/reports/`, and `storage/quarantine/`. Analysis evidence is written to JSON files and referenced by database records. The presence of a storage setting establishes configuration only. |
| Sandbox | The active dynamic worker uses the Docker lifecycle and controller under `sandbox/manager/` for a harmless synthetic command. Source declares disabled container networking, a read-only root filesystem, dropped capabilities, no new privileges, timeouts, and cleanup. These controls have not been validated for real malware execution. |

The ORM registers `Sample` for uploaded file metadata and hashes, `Analysis` for a sample's job type, status, execution mode, and results, and `IOC` for an analysis's extracted indicators and enrichment metadata. Analysis belongs to a sample and IOC rows belong to an analysis. The source migration chain is `037334096055` (samples and analyses) → `a91c2e7f4b60` (analysis execution mode) → `c4e8a2b91d70` (IOCs). Phase 0 verified the chain on disposable PostgreSQL 16.15. An empty schema upgraded to the single head c4e8a2b91d70. A repeat upgrade preserved the schema and fixture row. The chain downgraded to base and re-upgraded to head. The reflected columns, primary and foreign keys, unique constraints, and indexes matched the ORM, and Alembic reported no pending upgrade operations. An existing analysis survived the nullable execution-mode addition. An IOC insert that omitted enrichment status received the PostgreSQL default of pending. The temporary environment was removed. Other deployments still need their own revision check.

## Active API and implemented workflows

All entries below are source-inspected. A current successful end-to-end run remains unverified.

| API group | Implemented behavior |
| --- | --- |
| `GET /health` | API process health response. |
| `/api/v1/samples` | Upload and sample lookup. Intake stores files and calculates MD5, SHA-1, and SHA-256. |
| `/api/v1/analyses` | Job creation and status, evidence, static data, behavior, static risk, behavior risk, and investigation reports. Job types include static, VirusTotal, Ghidra, and synthetic dynamic. |
| `/api/v1/analyses/{analysis_id}/iocs` | Lists persisted indicators for completed static analyses. An explicit POST to the selected IOC's `/enrich` action fetches or reuses a VirusTotal result. |
| `/api/v1/comparisons` | `GET /analyses` compares two completed static analyses of one SHA-256. `GET /samples/{analysis_id}/related` finds other samples with shared persisted IOCs. |

- **Static analysis and enrichment.** The worker extracts hashes, file entropy, strings, and PE metadata and imports where applicable, using pefile for PE parsing. It classifies imports, extracts and persists IOC rows, and stores static JSON evidence. An explicit VirusTotal analysis job looks up the file's SHA-256. Individual IOC lookups use read-only VirusTotal requests and reuse successful enrichment for 24 hours. IOC listing and report assembly use stored data. Live VirusTotal integration remains unverified.
- **Ghidra.** The separate headless job uses the configured launcher and `backend/app/services/ghidra_scripts/ExportAnalysis.py` to produce JSON evidence. Launcher configuration, compatible Ghidra/Java runtime, and end-to-end evidence export remain unverified.
- **Synthetic dynamic evidence.** The API rejects real execution requests and the worker independently requires synthetic mode. The controller collects evidence from a harmless command and the worker labels the output as synthetic with real malware execution disabled. Network correlation can consume supplied events. This support does not establish actual network capture.
- **Risk and reporting.** `correlation/risk_scoring.py` applies weighted static evidence rules. `correlation/report_generator.py` assembles static reports from evidence, risk, and stored threat intelligence and produces a separate synthetic report with no malware risk score. The frontend presents reports in the analysis workflow. The behavior-risk endpoint and synthetic report return `not_assessed` with a null score for synthetic evidence. The endpoint also withholds scoring from unverified evidence. The live view displays N/A and can load telemetry independently of risk. Verified evidence is covered by fixtures. The current worker produces synthetic evidence only.
- **Same-sample comparison.** Completed static runs with the same SHA-256 can be compared for evidence changes, IOC changes, findings, and scoring deltas. Their persisted results and IOC rows drive the comparison.
- **Cross-sample IOC correlation v1.** The read-only route matches completed static analyses on exact IOC type and normalized value. It excludes the source SHA-256, groups matches by candidate sample, and counts each shared indicator once per candidate. The frontend exposes related samples and matching indicators. Shared indicators are investigative leads. The current implementation loads candidate rows for Python-side matching, case-folds values including URL paths, and needs clearer per-match evidence provenance and explicit handling of historical analyses with missing IOC rows.

## Deployment and historical decisions

Development compose under `infrastructure/docker/` defines PostgreSQL 16 and Redis 7. Root compose, app Dockerfiles, and the development launch script are empty placeholders. Cloud demo access and job recovery are implemented. Multi-user authentication, production deployment, and deployment isolation remain open. Some parallel trees under `workers/`, `analyzers/`, `threat_intel/`, and `ai/` are scaffolding or appear outside the active entry points. CAPE/KVM, YARA, and AI directories do not establish operational integrations.

The working design uses a separate Redis-backed worker, filesystem evidence with relational metadata, explicit read-only reputation lookups, and a synthetic-only Docker path while real execution is disabled. Exact IOC matching is the first cross-sample implementation. Backend test dependencies and isolated test settings are documented in [development setup](docs/deployment/development.md). The frontend has a Node test command. Live external sandbox and AI provider verification remain pending. Further architecture simplification depends on hosted measurements. See [ROADMAP.md](ROADMAP.md) for the baseline and sequencing.
