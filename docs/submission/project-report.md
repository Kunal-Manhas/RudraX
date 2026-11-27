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

RudraX verification passed 79 backend and 14 frontend tests, both frontend production builds, dependency health checks, and Git whitespace checks. The earlier Phase 5 preparation run also passed live PyPI and npm dependency advisory checks. Disposable PostgreSQL 16.15 verified Alembic head `1e9d7b86c420`, repeat upgrade, downgrade and re-upgrade, and restart persistence. Chrome tested the Redis-backed local workflow at 1440, 820, and 390 CSS pixels. The Phase 5 Windows cloud-profile process used approximately 75.5 MiB at readiness, reached 92.6 MiB peak working set, and completed a harmless fixture in approximately 772 ms. These figures exclude hosted cold starts, PostgreSQL memory, and the static parser child process.

One live VirusTotal lookup of a built-in harmless fixture returned no report. Google returned HTTP 400 `API_KEY_INVALID` for the authorized diagnostic. The persisted deterministic report remained usable and downloadable. Successful Gemini generation, live Hybrid Analysis evidence, hosted URLs and measured hosting costs remain pending. Mocked Triage and AI paths verify application behavior under controlled responses.

## Limitations and future scope

Static signals and shared IOCs require analyst judgment. Prepared telemetry demonstrates how the interface presents behavior. Free instances can suspend and have usage ceilings. Future work includes account-confirmed external evidence, hosted reliability measurements, and independently reviewed multi-user authentication.

## Conclusion

The platform demonstrates an evidence-based investigation from harmless file intake through reproducible reporting. The deterministic workflow provides a complete evaluator demonstration even when optional providers are unavailable.

## References

- [Project documentation](../../README.md)
- [Provider configuration and terms](../deployment/phase5-providers.md)
- [Database migration and deployment checklist](../deployment/phase5-checklist.md)
- [Demonstration and viva guide](demo-and-viva.md)
