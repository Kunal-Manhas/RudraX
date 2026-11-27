# Development roadmap

Finish Phase 0 before extending analysis behavior. Advance correlation in order. External sandbox integration has its own safety gate. Later AI and investigation features depend on the evidence contracts they consume.

## Phase 0 — Reproducible baseline

- **Completed** — Isolated test settings and test dependencies are declared. Final verification passed 29 backend tests, 6 frontend tests, the production build, dependency health checks, and Git whitespace checks. Synthetic and unverified evidence remain unassessed.
- **Completed** — Disposable PostgreSQL 16.15 verified empty-to-head upgrade, repeat upgrade, downgrade to base, and re-upgrade. The single head is c4e8a2b91d70. Schema inspection and Alembic checks passed, and the IOC server default returned pending. Temporary resources were removed.
- **Acceptance** — The reviewed local checkpoint contains the baseline implementation and tests. Secrets, runtime storage, archives, and generated artifacts are excluded. The two local fixture candidates remain excluded pending manual review.

## Phase 1 — Lightweight cloud architecture

- **Completed** — Local and cloud profiles, PostgreSQL job recovery, bounded cloud upload and result storage, demo access, provider contracts, and deployment templates.
- **Verified** — Cloud startup and durable job behavior on disposable PostgreSQL 16.15 with TLS, migration upgrade and rollback, and local and frontend regressions.
- **Pending** — Authorized hosted smoke testing, provider selection, and measurements under hosting quotas. See the [cloud deployment guide](docs/deployment/production.md).

## Phase 2 — Analysis engine and external sandbox adapter

- **Completed** — Passive PE metadata, cached VirusTotal hash reputation, consent-gated Triage adapter, durable task tracking, normalized evidence, and optional stage UI.
- **Verified** — Regression tests and mocked submission and report recovery with disposable PostgreSQL over TLS. No live external transmission occurred.
- **Pending** — Confirm account-specific provider access and quotas and approve a harmless fixture before any live sandbox validation.

## Pending architecture evaluation

- Validate approved harmless fixtures with Triage after confirming account access and provider policy.
- Confirm provider eligibility, pricing, and retention before a separately authorized AI smoke test.
- Identify opportunities to simplify and optimize the architecture while preserving the verified baseline.

## Phase 2A — Correlation foundation improvements

- **Completed** — Exact type-and-value matching and related-sample UI are implemented in source.
- **Partial** — The current lookup uses Python-side candidate matching and blanket case folding. Historical runs can lack persisted IOC evidence.
- **Pending** — Move exact matching into appropriately indexed database queries. Preserve type-specific normalization and case-sensitive URL components. Add per-match provenance and explicitly represent absent historical evidence.
- **Dependency** — Use the verified Phase 0 tests and migration baseline.
- **Acceptance** — Regression cases cover equivalent indicators, distinct URL paths, provenance, and missing legacy evidence. Representative query plans show indexed matching and avoid broad candidate loads.

## Phase 2B — Cross-sample correlation engine v2

- **Completed** — V1 provides shared IOC evidence as an input.
- **Partial** — Static imports, strings, and network indicator types have source support. Live network capture remains unverified.
- **Pending** — Correlate suspicious imports, meaningful extracted strings, and shared network infrastructure indicators. Normalize and deduplicate evidence, explain relationship strength, control false positives, and add interactive relationship graphs with regression and integration tests.
- **Blocked** — Depends on Phase 2A normalization, provenance, and query behavior. Claims based on observed network telemetry require independently validated evidence.
- **Acceptance** — Fixture-based positive and negative cases demonstrate repeatable links, explainable strength, and suppression of common low-value artifacts. Graph edges expose their supporting evidence.

## Phase 3 — AI-assisted investigation reporting

- **Completed** — Optional Gemini and OpenAI transports, consent and report access checks, bounded evidence snapshots, validated interpretation, durable quota accounting, and JSON and printable HTML exports.
- **Verified** — Mock provider responses, schema validation, local and cloud regressions, and report job and quota checks against disposable PostgreSQL.
- **Pending** — Confirm provider eligibility and cost, then obtain explicit authorization before any live AI call. Live Triage validation remains separately pending.

## Phase 4 — Investigation workspace and hardening

- **Implemented** — Backend-driven dashboards, fixture intake, investigation navigation and evidence presentation, report exports, hosted workspace isolation, fixture digest authorization, and request and provider quotas.
- **Verified** — Disposable PostgreSQL 16.15 with TLS reached `1e9d7b86c420`. Browser testing passed the harmless fixture workflow, correlation, prepared telemetry with N/A risk, and report exports at desktop, tablet, and phone widths. External providers were mocked.
- **Verified** — Live PyPI and npm advisory checks passed after targeted certifi, Vite and source-map-js fixes. Both production builds and dependency health checks passed, along with 62 backend tests and 13 frontend tests.
- **Pending** — Phase 5 requires deployment authorization. Live analysis provider verification requires separate authorization.

## Phase 5 — Authorized free-tier deployment

- **Deployed** — [Vercel Hobby frontend](https://rudrax-indol.vercel.app) and [Render Free backend](https://rudrax-backend.onrender.com/health) with Neon PostgreSQL 16 at `1e9d7b86c420`.
- **Verified** — Hosted fixture analysis, workspace isolation, exact CORS, shared IOC correlation, synthetic N/A, Gemini report grounding and quota fallback, VirusTotal unknown reputation, and Chrome JSON, HTML, and PDF exports. Local regression verification passed 82 backend and 14 frontend tests.
- **Known limits** — The hosted app is an invited academic demo on free plans. Hybrid Analysis, other external sandboxes, and real malware execution are disabled. See the [project summary](FINAL_PROJECT_SUMMARY.md) for measured results.

## Phase 4 — Investigation interface refinement

- **Pending** — Refine the investigation interface, report navigation, export presentation, and review workflow using the Phase 3 report contract.

## Phase 5 — Investigation management

- **Completed** — The analysis view exposes per-sample results and comparison tools.
- **Partial** — Existing reports and comparisons provide building blocks for investigation-level workflows.
- **Pending** — Add sample and investigation history, search and filtering, timelines, consolidated comparison reports, and clearer dashboard navigation.
- **Blocked** — Depends on stable sample, analysis, and comparison contracts from Phases 0–2.
- **Acceptance** — Users can find and reopen investigations, trace evidence in chronological order, and export consolidated comparisons that link back to their source analyses.

## Phase 6 — Advanced reverse engineering and dynamic analysis

- **Implemented on feature branch** — Durable external provider attribution, Hybrid Analysis summary normalization and consent controls, Ghidra isolated headless worker, verified-source IOC correlation, and authenticated evidence and report presentation.
- **Verified locally** — Ghidra 12.1.3 and Java 21 processed a harmless compiled fixture through the isolated worker. The additive migration passed on disposable PostgreSQL 16. Mocked Hybrid Analysis tests cover denial, deduplication, polling, and partial evidence without a numeric behavior score.
- **Pending** — Confirm Hybrid Analysis submission and report permissions, free eligibility, and retention terms. Obtain explicit approval for an external harmless-fixture submission. The cloud demo keeps both new providers disabled. [Phase 6 implementation summary](PHASE6_IMPLEMENTATION_SUMMARY.md)
- **Ready for release review** — Nine new harmless fixtures extend the academic demo. Local verification covers exact approvals, passive PE/DLL/ELF findings, IOC correlation, report exports, and the constrained catalog benchmark. Hosted advanced parsing stays off until the existing Render runtime is validated. [Demo fixtures guide](DEMO_FIXTURES_GUIDE.md) · [Release runbook](docs/deployment/phase6-release.md)

## Production readiness follow-up

- **Completed** — Development PostgreSQL and Redis compose definitions exist.
- **Partial** — Local storage, a Redis list queue, and Docker sandbox controls provide a development baseline. Production deployment and recovery remain unverified.
- **Pending** — Implement authentication and authorization, secure file handling and storage, queue reliability and failure recovery, infrastructure hardening, secret management, resource limits, deployment architecture, and comprehensive security and integration testing.
- **Blocked** — Production release depends on a reproducible baseline and verification of the features selected for deployment. Any real execution capability is also subject to Phase 3 approval.
- **Acceptance** — A documented deployment meets access-control, secret-handling, resource-limit, and storage requirements. Recovery drills and security and integration tests pass in representative infrastructure.
