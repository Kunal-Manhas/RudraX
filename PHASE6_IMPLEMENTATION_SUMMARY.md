# RudraX Phase 6 implementation summary

Phase 6 is preserved on `feature/phase6-advanced-analysis` at local checkpoint `27f1b5ef5af004c88741093821e4576da13ae405`, based on the Phase 5 release `91247f0e7c06269407a0d117817d09c01658516c`. Main, the Render and Vercel deployments, Neon, and TriNetra were left unchanged. The work used local resources and incurred ₹0 in additional service cost. [Phase 6B implementation summary](PHASE6B_IMPLEMENTATION_SUMMARY.md)

## Dynamic Adapter and Hybrid Analysis

- The existing cloud queue persists the provider, consent time, submission fence, receipt, polling schedule, and failure status. It deduplicates by workspace, sample, and provider. It clears queued bytes before the POST and resumes reads after a process restart. An ambiguous submission terminates without resubmission. Polling is bounded to 20 minutes, with durable request reservations and bounded retries for transient reads.
- Hybrid Analysis requires an exact reviewed fixture digest, public-sharing consent, a configured Windows environment, explicit operator approval, and a successful account, environment, and quota probe. Submissions request simulated sandbox networking. The provider is disabled by default. Stored Triage jobs without an explicit binding continue to resolve as Triage.
- Only mock Hybrid Analysis submissions and report responses were used. The adapter checks task ID, SHA-256, environment, and terminal state before retaining bounded summary indicators, timestamps, and provider-reported process and connection totals. A summary can match a sample without establishing which process produced the indicators. It therefore carries no behavioral severity or score and contributes no IOCs to verified cross-source matches. Verified task IOCs from existing providers remain eligible.
- The live key authenticated at authorization level **1 (restricted)**. The environment list and quota endpoints returned HTTP 200. Headers reported **200 API requests per minute and 2,000 per hour**, with **100 daily detonations available out of 100**. Those counters do not establish submission permission. Available environments included Windows 10 and 11 x64, Windows 7 variants, Linux, macOS, and Android static analysis. System-state returned HTTP 403. A summary request using an intentionally invalid job ID returned HTTP 400 and did not confirm access to a real report.
- The rendered official OpenAPI docs confirm `api-key` authentication, multipart file submission, documented sandbox network modes, and JSON job-state and report-summary responses. The community API is described as free, and restricted keys are documented for database search. The terms allow publication, sharing, and storage of contributed files. The reviewed terms gave no fixed retention or deletion guarantee. Keep `DYNAMIC_PROVIDER=disabled` until the account has confirmed automated submission and report rights, zero-cost eligibility for those actions, and separate documented approval for one harmless, public-shareable fixture. [Hybrid Analysis API](https://hybrid-analysis.com/docs/api/v2) · [Hybrid Analysis terms](https://hybrid-analysis.com/terms)

## Isolated Ghidra worker

- The local profile uses the existing analysis worker to start a short-lived Docker container through the OS-protected local Docker socket. The parser has no network, a read-only root filesystem and inputs, a non-root user, dropped capabilities, and bounded writable temporary storage. It uses one CPU, 2 GiB container memory, a 768 MiB JVM heap, and a 100-second deadline. The source file is identity-checked before copying. Temporary inputs and the named container are removed after completion or timeout.
- Ghidra 12.1.3 and pinned Temurin JDK 21.0.13.1 ran locally. The compiled harmless x86-64 PE fixture produced 48 bounded function records, 43 imports, five exports, and four decompilation summaries in 43.92 and 57.45 seconds across two runs. The fixture itself was never executed. The Java exporter reuses the previous evidence fields and adds architecture, instruction, control-flow, and reference summaries. Stock headless reported that the Python script required PyGhidra, so the worker uses the built-in Java runtime and keeps raw decompiled source out of reports and outbound requests.
- The stock Ghidra distribution recommends 4 GB RAM and 1 GB for its installed files. Render Free has 512 MB RAM and 0.1 CPU for the existing web service. The verified worker is local, and a suitable zero-cost hosted worker has not been demonstrated. [Ghidra installation and releases](https://github.com/NationalSecurityAgency/ghidra) · [Render Free limits](https://render.com/docs/free)

Build the worker from an independently verified stock Ghidra 12.1.x distribution, using that distribution as the only Docker build context. Keep the application workspace and private environment files outside the context.

```powershell
docker build --pull=false --network=none -t rudrax-ghidra:local `
  -f infrastructure/docker/ghidra-worker.Dockerfile <extracted-ghidra-directory>
$env:GHIDRA_CONTAINER_IMAGE = docker image inspect --format '{{.Id}}' rudrax-ghidra:local
```

Run the local API and Redis worker with the same process-scoped image ID and configured storage roots. `GHIDRA_CONTAINER_IMAGE` replaces the former host-launcher setting. Use an authenticated, private Redis connection if the worker queue leaves loopback. Protect access to the Docker socket. Leave the image setting unset on Render.

## Evidence, UI, and security verification

- Static scoring weights and the five-request Gemini daily quota are unchanged. Correlation includes verified task IOCs with typed matching. Reports use bounded Ghidra counts and allowlisted provider evidence, separate provenance from inference, and keep raw strings, files, credentials, verdict text, and provider bodies out of Gemini input. Deterministic fallback and existing export formats remain available.
- The UI presents the Dynamic Adapter with one selected provider, exposes provider-specific consent only when eligible, and labels unavailable, disabled, queued, running, failed, and completed evidence. Ghidra's controls depend on local worker readiness. Loopback Chrome verified real Ghidra and static analysis, the disabled sandbox label, combined report facts, and layouts at 1440, 820, and 390 CSS pixels. An early run saved JSON and HTML downloads. The final run verified the JSON and HTML generated by the actual export buttons and printed the HTML to PDF. The headless harness did not persist the final downloads automatically.
- 94 backend and 16 frontend tests passed, along with both Vite production builds and dependency health checks. A live npm audit found zero vulnerabilities. Focused regressions cover provider denial, redirects, throttling and timeout, malformed JSON, deduplication, workspace isolation, consent, N/A behavior risk, bounded local worker cleanup, and prompt injection resistance. The application files and both build outputs were checked for configured private credential values.
- The additive PostgreSQL revision `b7a53df084e1` upgrades from `1e9d7b86c420`. An isolated PostgreSQL 16 instance verified the single head, nullable column, schema consistency, repeat upgrade, and downgrade/re-upgrade. A guarded downgrade with a test Hybrid Analysis job failed cleanly and preserved the row and revision.

## Deployment and rollback

After explicit deploy approval, apply the additive revision with the direct hostname-verified Neon connection before rolling out Render and Vercel. Use the existing Render Free, Vercel Hobby, and Neon Free projects, exact CORS, and backend-only secrets. Verify `/ready` and smoke-test harmless fixtures with `DYNAMIC_PROVIDER=disabled` and Ghidra unset. Keep Gemini and VirusTotal settings from Phase 5. The new provider controls are in [.env.cloud.example](.env.cloud.example). Leave the Hybrid Analysis key outside Render until authorized.

```powershell
python -m alembic heads
python -m alembic upgrade b7a53df084e1
python -m alembic current
python -m alembic check
```

If a deployment fails, roll back the application and frontend to the verified Phase 5 release while retaining the additive database column. Disable new provider admissions before rolling back. The migration refuses to drop the column if Hybrid Analysis jobs exist. Maintain those rows and use a forward correction if the new provider has stored data.

The checkpoint includes 33 reviewed paths covering API and configuration, the provider adapter and persistence, Ghidra and Docker, evidence and correlation, workspace components, tests, and documentation. Before the checkpoint, 94 backend and 16 frontend tests passed and both Vite production profiles built. Provider activation and production deployment require separate authorization.
