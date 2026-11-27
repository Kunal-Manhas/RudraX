# RudraX — AI-Powered Malware Analysis & Threat Intelligence Platform

**Detect. Dissect. Dominate.**

## Abstract

This project provides a reproducible defensive workflow for receiving a file, inspecting it without execution, extracting indicators of compromise (IOCs), and turning evidence into an investigation report. It distinguishes static findings, verified behavioral evidence, prepared synthetic telemetry, and optional AI interpretation. A local profile supports advanced analyst tools. The planned hosted profile uses a closed set of harmless fixtures and durable PostgreSQL jobs.

## Introduction and problem

Small investigation teams and students often switch between file inspection tools, reputation services, spreadsheets, and report editors. That makes it harder to track where findings came from, compare investigations, and explain why evidence is incomplete. The platform keeps related evidence together and provides a repeatable demonstration that works without external credentials.

## Objectives and scope

- Identify files using cryptographic hashes and inspect them passively.
- Persist and compare typed IOCs and explain deterministic risk contributions.
- Present synthetic telemetry without assigning a numeric behavior score.
- Produce reports with provenance, limitations, recommendations, and printable exports.
- Isolate hosted browser workspaces and restrict hosted intake to approved harmless fixtures.

## Architecture and system requirements

| Layer | Implementation |
| --- | --- |
| Interface | React, Tailwind CSS, Vite |
| API | FastAPI, SQLAlchemy, Alembic |
| Persistence | PostgreSQL. Local sample and result files for the advanced profile. |
| Local processing | Python static parser, Redis queue, optional headless Ghidra, synthetic Docker |
| Hosted processing | Single FastAPI service with a PostgreSQL-backed job runner and bounded passive parser |
| Optional providers | VirusTotal reputation, retained Triage adapter, Gemini and OpenAI report adapters |
| Planned hosting and provider | Vercel Hobby, Render Free, Neon Free, and a future verified Hybrid Analysis integration |

For local development use Python 3.12, Node 24, the committed dependency manifests, PostgreSQL, and Redis. Docker and a supported Java/Ghidra installation are optional for the applicable local stages. The lightweight hosted application has no mandatory Redis, Docker, or Ghidra services. [Development guide](../deployment/development.md)

### Data flow

```mermaid
flowchart LR
    A[Analyst browser] --> B[FastAPI intake and workspace checks]
    B --> C[Durable analysis job]
    C --> D[Passive static parser]
    D --> E[Normalized results and IOCs]
    E --> F[Deterministic scoring and correlation]
    F --> G[Investigation report and exports]
    E -. Explicit consent and verified configuration .-> H[Optional provider]
    H --> E
```

### Entity relationships

```mermaid
erDiagram
    SAMPLES ||--o{ ANALYSES : receives
    ANALYSES ||--o{ IOCS : produces
    ANALYSES ||--o| CLOUD_JOBS : tracks
    ANALYSES ||--o{ INVESTIGATION_REPORTS : supports
```

Samples store hashes, metadata, and a workspace digest. Analyses identify the stage and execution mode. Cloud jobs record attempts, claim expiry, consent and durable external task IDs. IOCs carry normalized type and value plus enrichment state. Investigation reports retain evidence snapshots and a browser-owner digest. Separate usage tables enforce provider and AI quotas.

## Analysis methodology

1. Compute MD5, SHA-1, and SHA-256 and use the SHA-256 for sample identity. Read file type, strings, imports, PE sections, and entropy as applicable.
2. Extract typed IOCs and persist normalized values. Compare overlapping indicators and display them as leads with provenance.
3. Apply weighted static scoring rules to evidence. Only verified external behavior can contribute to behavior risk. Synthetic, partial, and unavailable evidence is `not_assessed`.
4. Support explicit read-only reputation checks where configured. Cache results for 24 hours and preserve an unknown state.
5. Build deterministic reports from bounded evidence. With separate consent, the configured AI model may prioritize reviewed evidence references. The backend validates the response against known evidence and keeps risk scores deterministic. Exports include JSON and printable HTML for browser PDF.

## Security and deployment

Hosted access requires the demo bearer and a browser-generated workspace key. Report retrieval has another browser key. The backend uses exact digest allowlists, body limits, bounded queues, fixed provider endpoints, request quotas, HTTPS CORS, database hostname verification, and sanitized failures. The hosted worker removes raw job payloads after terminal processing. The demo has real malware execution disabled. Provider credentials remain server-side. See the [Phase 5 deployment checklist](../deployment/phase5-checklist.md).

## Testing and results

RudraX verification passed 82 backend and 14 frontend tests, both frontend production builds, dependency health and advisory checks, and Git whitespace checks. Neon PostgreSQL 16 reached Alembic head `1e9d7b86c420` and the hosted backend verified the pooled connection. Chrome tested the Vercel-to-Render workflow at 1440, 820, and 390 CSS pixels. Warm API upload, analysis, and evidence retrieval took 2.17 to 2.23 seconds. Observed Render memory peaked at 109.4 MiB. A confirmed Render idle wake reached the authenticated workspace in 27.62 seconds and restored access to the saved evidence and Gemini report.

Gemini 3.5 Flash-Lite generated a grounded report in 1.94 seconds with 320 tokens. A distinct request after exhausting the smoke-test quota returned the deterministic report, and both report sources exported successfully. An explicit VirusTotal hash lookup returned unknown reputation for the harmless fixture. The hosted demo uses ₹0 plans and keeps external sandbox submissions disabled. [Live frontend](https://rudrax-indol.vercel.app) · [Backend liveness](https://rudrax-backend.onrender.com/health) · [Project summary](../../FINAL_PROJECT_SUMMARY.md)

## Limitations and future scope

Static signals and shared IOCs require analyst judgment. Prepared telemetry demonstrates how the interface presents behavior. Free instances can suspend and have usage ceilings. Future work includes account-confirmed external evidence, hosted reliability measurements, and independently reviewed multi-user authentication.

## Conclusion

The platform demonstrates an evidence-based investigation from harmless file intake through reproducible reporting. The deterministic workflow provides a complete evaluator demonstration even when optional providers are unavailable.

## References

- [Project documentation](../../README.md)
- [Provider configuration and terms](../deployment/phase5-providers.md)
- [Database migration and deployment checklist](../deployment/phase5-checklist.md)
- [Demonstration and viva guide](demo-and-viva.md)
