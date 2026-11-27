# RudraX Phase 6C implementation summary

Phase 6B was reverified with 103 Linux backend tests, 16 frontend tests, and both Vite builds. The 30 reviewed paths were preserved in local checkpoint `0ce40b4d6f373ce6cb3b3129d69d2caf73b79865` on `feature/phase6-advanced-analysis`. The earlier Phase 6 checkpoint is `27f1b5e`. Phase 6C has 21 modified and 25 untracked paths, all unstaged, on the same branch. No production deploy, push, merge, credential change, or production database operation occurred. Additional service cost was ₹0.

## Completed work

- **A** preserved Phase 6B. **B and C** added nine source-reviewed, digest-pinned fixtures and preserved the two original text fixtures. All 11 passed through the isolated hosted-demo configuration. All six executable builds reproduced byte for byte from a separate source directory. The manifest and guide record the exact SHA-256, size, format, versions, and observed findings for each file. [Approved fixture manifest](backend/app/demo_library/manifest.json) · [Academic demonstration guide](DEMO_FIXTURES_GUIDE.md)
- **D and E** added six groups with select and download controls, real PE/DLL/ELF evidence, a bounded printable Base64 heuristic, and a versioned MIT-licensed teaching signature. The original two fixtures still support synthetic behavior. Actual Alpha/Beta correlation yields three shared normalized indicators. Reports separate simulated incident context, static observations, and unsupported dynamic inference. Gemini-format mocks verified grounded references, the five-request quota contract, and provider timeout fallback. No live Gemini, VirusTotal, or Hybrid Analysis request was made in this increment.
- **F and G** ran the constrained catalog benchmark, dependency and secret reviews, full regressions, both production builds, and isolated migration verification. **H and I** delivered the demonstration guide and prepared the staged release sequence and rollback. [Phase 6 release runbook](docs/deployment/phase6-release.md)

## Resource verification

The Linux HTTP harness used the real authenticated cloud worker in demo mode, disposable SQLite, all three native parsers, 0.1 CPU, 512 MiB, and the 30-second advanced wall timeout. Temporary child directories and terminal raw job payloads were cleared.

| Fixture | End-to-end seconds |
| --- | --- |
| workstation-notes.txt | 2.948 |
| gateway-notes.txt | 1.752 |
| hello-world.exe | 10.656 |
| encoded-config.exe | 12.004 |
| system-utility.exe | 10.700 |
| math-library.dll | 11.348 |
| linux-utility.elf | 12.843 |
| signature-test.exe | 10.408 |
| network-indicators.txt | 1.796 |
| incident-alpha.txt | 1.348 |
| incident-beta.txt | 1.444 |

| Measurement | Result |
| --- | --- |
| Baseline and peak sampled cgroup memory | 62.29 and 128.96 MiB |
| CPU usage over 90.011 seconds | 8.575 CPU seconds, averaging 0.0953 cores |
| 189 health responses during analysis | p95 200.35 ms, maximum 392.99 ms, zero errors |
| Concurrent requests | Extra overlapping upload rejected with HTTP 429, health continued to respond |
| Injected timeout and recovery | Baseline returned in 1.799 seconds, next ELF job completed natively in 10.961 seconds |
| Out-of-memory kills | 0 |

Earlier runs hit the 26-second DLL deadline and, on another run, returned unavailable advanced evidence on the ELF recovery job at a 30-second deadline. The passing run used persistent HTTP clients with separate health and analysis polling and the final fixture bytes. Reproduce it with the Phase 6B isolated Linux setup and `PYTHONPATH=. python tests/benchmark_phase6b.py --demo-library --advanced-timeout 30`. These results support a serial local demonstration. Sustained hosted stability and the Render runtime's seccomp capability remain unverified. Leave hosted advanced parsing off until its separate release gate passes. [Phase 6B runtime instructions](PHASE6B_IMPLEMENTATION_SUMMARY.md)

## Regression and security results

- Linux backend passed 112 tests. Windows passed 104 with eight Linux-only skips. Both reported three existing deprecation warnings. All 16 frontend tests and the local and cloud production builds passed.
- Loopback Chrome at 1440, 820, and 390 CSS pixels verified the six groups, the exact downloadable signature fixture, selected-file upload, actual Capstone and YARA views, and JSON, HTML, and PDF output using the native Linux backend.
- The live Python audit found a Windows template-path issue in Mako 1.4.1 and advisories in the isolated builder's pip 25.0.1. The local and cloud manifests now pin Mako 1.4.2, and the isolated builder uses pip 26.2.1. A live OSV rerun covered 49 installed PyPI version pairs with no findings. Live npm reported zero vulnerabilities. Python and npm dependency health and Git whitespace checks passed. The credential review covered the candidate and both current production-mode bundles. Only the six exact manifest-verified executable artifacts are included in the candidate. [Mako advisory](https://osv.dev/vulnerability/PYSEC-2026-4243)
- Disposable PostgreSQL 16 passed the upgrade from Phase 5, single head at `b7a53df084e1`, schema consistency, repeat upgrade, downgrade, and re-upgrade. A guarded downgrade preserved an existing Hybrid Analysis row and revision. Phase 6C adds no migration. The temporary database was removed.

## Release readiness

The baseline-only demo is ready for release review. Render's policy prohibits malware uploads. The candidate keeps hosted private intake disabled and uses exact reviewed hashes for binary fixtures. It performs no sample execution. Ghidra remains optional and local. Hybrid Analysis live submission still requires verified account permissions and separate sample-sharing approval. [Render Acceptable Use Policy](https://render.com/acceptable-use)

Read-only account inspection confirmed disabled automatic deploys on the existing Render and Vercel projects, both tracking `main` for production. A future rollout still requires the owner's explicit approval of the candidate commit, push and merge, production migration, and manual Render and Vercel deployment. Recheck those settings and included usage at release time. If the release fails, restore the prior frontend and backend while retaining the additive database revision. [Environment, rollout, and rollback](docs/deployment/phase6-release.md)
