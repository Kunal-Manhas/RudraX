# RudraX Phase 6B implementation summary

## Checkpoint and deployment status

Phase 6 is preserved on `feature/phase6-advanced-analysis` at local checkpoint `27f1b5ef5af004c88741093821e4576da13ae405`. The 33 reviewed paths passed 94 backend tests, 16 frontend tests, and both Vite production builds before commit. Phase 6C subsequently preserved Phase 6B in local checkpoint `0ce40b4d6f373ce6cb3b3129d69d2caf73b79865`. The Phase 5 hosted release, its database, main, and TriNetra were unchanged. Additional service cost was ₹0. [Phase 6C implementation summary](PHASE6C_IMPLEMENTATION_SUMMARY.md)

| Checkpoint | Result |
| --- | --- |
| A | Reviewed, tested, and committed the Phase 6 baseline locally |
| B and C | Implemented and verified passive PE and ELF analysis and authorized private intake on isolated Linux |
| D | All three parsers completed within the 0.1 CPU and 512 MiB limits on the measured fixtures |
| E and F | Preserved provider, correlation, reporting, and static scoring behavior |
| G | Verified provider status, upload policy, findings, and fallback in loopback Chrome |
| H | Ran regressions, production builds, and disposable PostgreSQL verification |
| I | Documented configuration and rollback. Hosted private intake and live Hybrid Analysis remain blocked |

## Upload policy and passive evidence

- The hosted rejection comes from `store_cloud_payload` in `backend/app/services/sample_service.py`. The demo requires a built-in digest, an operator allowlisted harmless text digest, or an eligible provider-approved PE. The production blueprint leaves the extra allowlist empty and dynamic analysis disabled.
- Private intake accepts supported PE executables, PE DLLs, and little-endian ELF executables on x86, x64, and ARM64. It validates the file bytes and table bounds, authenticates before accepting the body, checks workspace ownership, applies the upload cap, and admits one upload at a time. The service records SHA-256 and a generic filename. The job clears retained bytes on completion. Tests used compiled harmless x64 EXE, DLL, and ELF fixtures and verified genuine results without demo allowlisting.
- Capstone 5.0.9 summarizes up to 256 instructions from a 4,096-byte executable window. LIEF 1.0.0 provides structure, section entropy, and bounded symbol metadata, with pefile reusing existing PE details. YARA 4.5.4 returns identifiers from the bundled MIT-licensed `rudrax_v1` rules. Signature and API matches are investigative leads. Only available symbols are reported. Decompilation is outside the lightweight provider's scope.
- The optional native components run in a short-lived Linux child. The child has a 256 MiB address-space cap, a 3-second CPU limit, a configurable wall deadline, a 1 MiB result cap, a minimal environment, and seccomp restrictions against network sockets, process creation, and execution. Tests confirmed these restrictions and exercised the bounded fallback. The child shares the service's filesystem boundary. Keep private intake on an authorized, independently isolated host with no sensitive mounts.
- Reports accept identity-checked, typed evidence for the format, architecture, and bounded instruction and signature counts. Raw symbols, strings, and rules are omitted from Gemini requests. JSON, HTML, and PDF continue to use the structured report. Static weights, synthetic behavior N/A, correlation, deterministic report fallback, and the Gemini daily quota are preserved. VirusTotal remains explicit and hash based.
- Ghidra remains an optional local Docker worker. Hybrid Analysis remains disabled for live submissions. The Phase 6 account findings verified restricted authentication and reported allowances only. Submission, retrieval, consent, deduplication, and failure handling remain covered by mocks. [Phase 6 implementation summary](PHASE6_IMPLEMENTATION_SUMMARY.md)

## Verification

- Windows reported 101 passing backend tests and two Linux-only skips. Isolated Linux reported 103 passing backend tests, including genuine native evidence in the deterministic report and Linux restriction checks. Both runs emitted three existing deprecation warnings. Frontend reported 16 passing tests. Both Vite profiles built. Loopback Chrome, using a mocked API, verified cloud sign-in and scoped headers, the upload policy, provider status, findings, and baseline fallback at 1440, 820, and 390 CSS pixels. The export buttons preserved structured JSON and escaped printable HTML, which Chrome printed to PDF.
- The optional exact pins were checked against PyPI and OSV. The audit found no matching advisories for those pins at verification time. The runtime uses separate optional dependencies. The expected versions are validated before processing.
- `pip check` and `npm ls --depth=0` passed. The working tree and both current Vite outputs were checked against configured private values and common credential patterns. No matches or executable artifacts appeared in the changed paths.
- Disposable PostgreSQL 16 verified one Alembic head at `b7a53df084e1`, the upgrade from Phase 5, ORM consistency, idempotent upgrade, downgrade, and re-upgrade. A downgrade with a Hybrid Analysis job refused to proceed and preserved the row and revision. Phase 6B adds no migration. The disposable database was removed.

## Constrained HTTP benchmark

`tests/benchmark_phase6b.py` used the real loopback HTTP service, private authorization, the cloud queue, and the native child in a network-disabled Linux container. The harness used disposable SQLite; PostgreSQL migration compatibility was verified separately. The container enforced a 0.1 CPU quota and a 512 MiB memory cap.

| Measurement | Result |
| --- | --- |
| Baseline and sampled peak cgroup memory | 61.93 and 126.88 MiB |
| CPU usage across 95.045 seconds | 9.345 CPU seconds, averaging 0.0983 cores |
| End-to-end EXE, DLL, and ELF latency | 17.794, 25.701, and 27.446 seconds |
| Concurrent upload | Second request returned HTTP 429 while the first held the upload slot |
| API health latency over 291 requests | p95 201.12 ms, maximum 1,504.26 ms, zero errors |
| Forced timeout and next successful analysis | Baseline preserved in 5.001 seconds, next native result in 18.806 seconds |
| Out-of-memory kills | 0 |

The initial 14-second parser deadline expired under throttling. The final run used the 26-second wall deadline and the unchanged 3-second parser CPU limit. These figures cover small harmless files and serialized jobs. The Phase 5 observed peak of 109.4 MiB came from the hosted service under a different workload. Larger inputs and sustained production load still need separate verification before enabling advanced parsing on Render.

To repeat the benchmark, use a source-only copy with no secrets or runtime storage and a Linux Python 3.12 image with `libseccomp2`, `gcc`, `libc6-dev`, and both backend test and optional parser requirements installed. Compile only the checked-in harmless fixture. Install MinGW in the isolated image or supply a read-only directory containing the GCC-compiled `fixture.exe` and `fixture.dll` using `RUDRAX_PHASE6B_WINDOWS_FIXTURES`. Copy source into the container's Linux filesystem. Run with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --cpus=0.1 --memory=512m --memory-swap=512m --tmpfs /tmp:rw,size=128m`. From the temporary source root, run `PYTHONPATH=. python tests/benchmark_phase6b.py`. The script checks the cgroup limits and cleans up the temporary benchmark data.

## Configuration, activation, and rollback

The standard cloud profile uses `CLOUD_UPLOAD_MODE=demo` and `ADVANCED_STATIC_ENABLED=false`. Restrict any future Render Free, Vercel Hobby, and Neon validation to harmless, approved demo fixtures and obtain release approval first. Render expressly prohibits uploading malware. Approval to handle private malicious samples on the existing hosted stack has not been established. [Render Acceptable Use Policy](https://render.com/acceptable-use) · [Render Security](https://render.com/security) · [Neon Platform Terms](https://neon.com/platform-terms)

For an authorized isolated Linux test or staging service, use `PROFILE=cloud`, `APP_ENV=staging`, `DEBUG=false`, a separate TLS-enabled PostgreSQL URL on loopback, a separate backend-only `PRIVATE_UPLOAD_TOKEN`, and an exact trusted HTTPS frontend origin. Set `CLOUD_UPLOAD_MODE=private`. Build the environment with `libseccomp.so.2` and install the optional reviewed wheels with `python -m pip install --only-binary=:all: -r backend/requirements-advanced.txt`. Enable `ADVANCED_STATIC_ENABLED=true` and use `ADVANCED_STATIC_COMPONENTS` to select the individual components. The example uses `ADVANCED_STATIC_TIMEOUT_SECONDS=26`. Confirm readiness and exercise a harmless private fixture before granting access. Keep real execution and external sample submission disabled. [Cloud environment example](.env.cloud.example)

If isolated staging needs rollback, disable private intake and restore its demo token, then set `ADVANCED_STATIC_ENABLED=false` to restore baseline-only results. If needed, roll back the application and frontend to the local Phase 6 checkpoint while retaining the additive database revision. Preserve stored Hybrid Analysis jobs. Any future hosted rollout needs explicit release authorization and policy clearance for its proposed upload mode. Live Hybrid Analysis also requires confirmed account permissions and explicit sample-sharing authorization. Ghidra requires separately suitable infrastructure.
