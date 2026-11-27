# External sandbox and analysis evidence

## Provider selection

Phase 6 adds Hybrid Analysis behind the existing Dynamic Adapter. The configured account authenticated at authorization level 1 (`restricted`). Read-only environment and quota endpoints responded. The system-state request returned 403. Keep Hybrid Analysis disabled until an operator can confirm the submission and report contracts and obtain consent for an exact harmless fixture. [Phase 6 verification and deployment gates](../../PHASE6_IMPLEMENTATION_SUMMARY.md)

Triage Public Cloud was selected for the opt-in harmless-fixture workflow. Official documentation describes account-issued bearer credentials, multipart file submission, sample summary status, and machine-readable behavioral task reports. Hatching advertises a free public service for individuals and researchers. The docs were reachable during review. An authenticated account entitlement, numeric daily request quota, upload ceiling, and live uptime were not verified. Confirm those limits in the account before enabling submission. The application imposes its own 2 MiB default and 4 MiB hard cloud upload cap. [Triage introduction](https://hatching.io/triage/) ? [API conventions](https://tria.ge/docs/cloud-api/conventions/) ? [File submission](https://tria.ge/docs/cloud-api/submit/) ? [Status and reports](https://tria.ge/docs/cloud-api/samples/)

Public submissions and reports are visible to others, and public users cannot delete them. Triage's acceptable-use rules prohibit offensive hacking and copyright infringement, among other activities. Configure only operator-reviewed harmless fixtures that are authorized for public distribution. Keep confidential evidence, real malware, and proprietary files outside hosted demo systems. [Triage FAQ](https://tria.ge/docs/faq/) ? [Provider privacy policy](https://hatching.io/legal/policy/) ? [Render acceptable-use policy](https://render.com/acceptable-use)

VirusTotal is optional and read-only. Explicit SHA-256 lookups cache known and unknown results for 24 hours. Unavailable or failed requests have no detection statistics. The public API documents 4 requests per minute and 500 per day and limits commercial use. [VirusTotal Public API](https://docs.virustotal.com/reference/public-vs-premium-api)

## Setup and authorization

The cloud profile, including when run locally, is the only profile that can submit a demo fixture. It requires the existing demo access token and a completed static analysis for the same SHA-256. The ordinary cloud upload endpoint accepts printable UTF-8 text or an operator-approved PE fixture. This validation and the digest allowlist restrict the demo. The operator is responsible for approving only harmless, non-confidential content.

Use backend-only values from `.env.cloud.example`:

- Leave `DYNAMIC_PROVIDER=disabled` and `TRIAGE_PUBLIC_SUBMISSIONS=false` until provider access and policy have been confirmed and an authorized harmless fixture has been selected.
- Set `DYNAMIC_PROVIDER=triage`, `TRIAGE_PUBLIC_SUBMISSIONS=true`, `TRIAGE_API_KEY`, and the exact digest in the `TRIAGE_APPROVED_SHA256` JSON array. The settings file contains no keys or fixture hashes.
- Open the completed static analysis, reselect the same fixture, and acknowledge the public submission terms. Submissions use a generic filename and request blocked sandbox networking. No file, archive, memory dump, or report is sent to an AI provider.

## Durable processing and evidence

PostgreSQL stores consent, the submission marker, and the provider sample ID. The job clears its raw bytes before making the public POST. If a crash or timeout leaves submission uncertain, the worker terminates that job and preserves deduplication. It never repeats an ambiguous POST. Once an ID is recorded, polling resumes after interruption. The runner waits between requests and performs bounded retries for transient reads. It stops after 20 minutes. Public Triage does not expose self-service deletion, so a local terminal timeout may leave a public provider task active.

Revision `b7a53df084e1` adds a provider binding. Hybrid Analysis summaries match the job ID, sample hash, and environment before any indicators are displayed. The summary does not establish process attribution. RudraX keeps its indicators out of scored behavior and cross-source matches until task-level evidence is verified.

The normalized API includes bounded process records, dropped-file metadata, connections, DNS, validated domain and IP indicators, provider tags and signatures, MITRE ATT&CK identifiers, timestamps, and a provider report reference. Provider classifications are identified as inferences. Registry data is unavailable in this documented task format. Raw report bodies, extracted credentials, memory and dropped artifacts, command lines, HTTP headers, and arbitrary provider links are excluded. A task report must match the expected hash and task identity and contain original process evidence before it is verified. An existing behavior weight is applied only to corroborated process activity. Partial, unverified, synthetic, and failed stages remain unassessed. [Triage dynamic report schema](https://tria.ge/docs/cloud-api/dynamic-report/)

The provider was verified only with sanitized mock responses. The PostgreSQL migration, job persistence, report routing, and scoring were exercised locally against a temporary PostgreSQL 16.15 database with TLS. Live submission and receipt of a provider report require separate explicit authorization. No cloud resources were provisioned.
