# RudraX project summary

RudraX is a defensive investigation workspace for teaching malware analysis and threat intelligence with approved, harmless fixtures. The React interface guides an investigator from sample intake through evidence review, correlation, and report export. The FastAPI backend computes cryptographic hashes, performs bounded static analysis, persists indicators of compromise, and links samples through shared evidence. Static risk ratings cite the evidence used. Prepared behavioral telemetry is labeled synthetic and displays N/A for behavioral risk.

## Architecture and safeguards

- The cloud profile uses one FastAPI process for the API and a bounded job runner. Neon PostgreSQL stores the analysis results, IOC relationships, job status, and investigation reports. The direct connection is used for schema maintenance and the pooled connection is used at runtime. Both use hostname-verified TLS.
- Demo access uses a shared bearer credential and a separate browser workspace key to isolate samples, results, comparisons, and reports. Limits apply to upload size, job concurrency, requests, and provider use. Terminal cloud jobs clear their raw payloads. Real malware execution is disabled.
- Deterministic evidence reports support JSON, printable HTML, and browser PDF. The optional Gemini integration sends typed evidence only after consent and validates model selections against the source evidence. VirusTotal supports explicit, read-only hash reputation. Hybrid Analysis is disabled.

## Verified results

- The tested application source is `fd5de25957070e9010a1e3e0ea5958b003741663`. All 82 backend and 14 frontend tests passed. Both Vite production builds and dependency health checks passed. Live Python and npm advisory audits found no known vulnerabilities. The deployed JavaScript passed a targeted scan against configured private values.
- Neon PostgreSQL 16 reached Alembic head `1e9d7b86c420`. The repeat upgrade and schema consistency check passed. Hosted readiness verified the Render process can use the pooled database. Static evidence, the Gemini report, and the VirusTotal result persisted through a browser reload and a Render idle wake. Independent workspaces could not retrieve each other's records.
- Chrome on the hosted frontend verified the upload and static-analysis workflow, shared IOC correlation, synthetic N/A risk, and JSON, printable HTML, and browser PDF exports at 1440, 820, and 390 CSS pixels. The API rejected missing or invalid access, a foreign CORS origin, and invalid or oversized uploads.
- Gemini 3.5 Flash-Lite produced a structured report validated against the deterministic evidence. Identical requests reused that report. The quota test returned the deterministic report. VirusTotal made one explicit SHA-256 lookup and reported unknown reputation, which the browser displayed without detection counts.

## Hosted deployment and measurements

The [RudraX frontend](https://rudrax-indol.vercel.app) runs on Vercel Hobby. The [FastAPI backend](https://rudrax-backend.onrender.com/health) runs on Render Free in Singapore with Neon Free PostgreSQL. The demo uses ₹0 hosting plans. Free instances share workspace allowances and can pause after inactivity. The shared bearer is distributed privately to invited evaluators.

| Measurement | Observed result |
| --- | --- |
| Render idle wake through Chrome workspace access | 27.62 seconds |
| Warm API upload, analysis, and evidence retrieval | 2.17 and 2.23 seconds across two fixtures |
| Warm browser upload through completed view | 5.87 seconds |
| Gemini submission through stored report | 1.94 seconds, 320 tokens total |
| VirusTotal fixture lookup | 0.78 seconds |
| Render peak sampled memory | 109.4 MiB |

## Phase 6 release candidate

The local Phase 6 development branch includes the expanded harmless fixture library, optional lightweight static evidence, and existing provider safeguards. The hosted Phase 5 results above remain the live release record. [Fixture findings and presentation guide](DEMO_FIXTURES_GUIDE.md) · [Phase 6C verification](PHASE6C_IMPLEMENTATION_SUMMARY.md) · [Release runbook](docs/deployment/phase6-release.md)
