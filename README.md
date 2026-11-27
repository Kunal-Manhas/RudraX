# RudraX — AI-Powered Malware Analysis & Threat Intelligence Platform

**Detect. Dissect. Dominate.**

> Automated AI-Assisted Malware Analysis & Threat Intelligence Platform

An extensible cybersecurity platform designed to automate the analysis of suspicious files by combining threat intelligence, static analysis, reverse engineering, dynamic sandbox analysis, and AI-assisted behavioral analysis.

---

## Release status

RudraX is live as an access-controlled academic demo. The React frontend runs on Vercel Hobby and the FastAPI backend runs on Render Free in Singapore with Neon PostgreSQL. Invited evaluators enter the demo bearer at runtime. The hosted fixture walkthrough verified static analysis, IOC correlation, synthetic behavior, reports, and exports. [Live demo](https://rudrax-indol.vercel.app) · [API liveness](https://rudrax-backend.onrender.com/health) · [Project summary](FINAL_PROJECT_SUMMARY.md)

## Operating profiles

| Profile | Processing | Storage |
| --- | --- | --- |
| Local | FastAPI and a separate Redis worker. Python static analysis, optional headless Ghidra, and the synthetic Docker workflow. | PostgreSQL metadata and local sample and evidence files. |
| Cloud demo | React and Tailwind on Vercel, FastAPI on a single Render web service, and PostgreSQL on Neon. One passive Python job runs at a time. | PostgreSQL job state and normalized results. Job payloads are cleared after terminal processing. |

Both profiles preserve static scoring, same-sample comparisons, cross-sample IOC correlation, and explicit read-only VirusTotal enrichment when enabled. The hosted fixture test verified VirusTotal unknown-result handling, consent-gated Gemini reporting, and deterministic quota fallback. JSON and printable HTML exports are available for both report sources. Real malware execution and external sandbox submissions remain disabled in the hosted demo.

Use the [local verification guide](docs/deployment/development.md) or the [cloud deployment template and hosting limits](docs/deployment/production.md).

The investigation workspace shows actual job status, static risk distribution, provider availability, recent runs, and persisted IOCs. In **New analysis**, select `workstation-notes.txt` and upload it, then start static analysis. In **Dynamic evidence**, load the prepared synthetic telemetry and confirm its behavior risk is N/A. Upload `gateway-notes.txt` for cross-sample correlation. In **Reports**, generate the deterministic report and export JSON, printable HTML, or PDF through the browser.

The hosted demo requires a shared demo token and a separate browser-held workspace key. It accepts bounded plain-text intake, including the built-in fixtures. Binary executable fixtures are disabled for this deployment. Raw job payloads are cleared on terminal processing. Keep confidential files in an authorized local workspace.

See the [investigation reporting guide](docs/deployment/reporting.md) and the [Phase 5 deployment checklist](docs/deployment/phase5-checklist.md).

For evaluation, see the [college submission report](docs/submission/project-report.md) and the [demo and viva guide](docs/submission/demo-and-viva.md). Operators can use the [Phase 5 credential and provider guide](docs/deployment/phase5-providers.md).

For a future deployment, use the [Neon read-only preflight](docs/deployment/neon-preflight.md) and [Phase 5 checklist](docs/deployment/phase5-checklist.md).

## Project Overview

RudraX accepts suspicious digital artifacts and orchestrates multiple analysis stages to build a unified understanding of their behavior.

The planned system will:

1. Ingest and identify uploaded files.
2. Calculate cryptographic hashes such as MD5, SHA-1, and SHA-256.
3. Query threat intelligence sources such as VirusTotal.
4. Perform static analysis using tools such as Ghidra and YARA.
5. Extract suspicious APIs, strings, functions, and indicators.
6. Use an AI model to interpret static and dynamic analysis evidence.
7. Execute supported samples inside an isolated CAPEv2/KVM sandbox.
8. Collect process, file, registry, and network telemetry.
9. Correlate observations with known behaviors and MITRE ATT&CK techniques.
10. Generate a risk score, verdict, indicators of compromise, and an investigation report.

The long-term goal is to create an AI-assisted malware analysis workflow that can automatically observe, correlate, and explain suspicious behavior while keeping potentially malicious execution isolated from the host system.

---

## Long-term architecture

```text
                         USER
                           |
                           v
                  +----------------+
                  | Web Dashboard  |
                  +-------+--------+
                          |
                          v
                  +----------------+
                  |   FastAPI API  |
                  +-------+--------+
                          |
                          v
                  +----------------+
                  |  Job / Worker  |
                  |    System      |
                  +-------+--------+
                          |
             +------------+-------------+
             |            |             |
             v            v             v
       +-----------+ +-----------+ +-----------+
       | Threat    | |  Static   | | Dynamic   |
       | Intel     | | Analysis  | | Sandbox   |
       +-----------+ +-----------+ +-----------+
             |            |             |
             |        Ghidra/YARA     CAPEv2
             |            |             |
             +------------+-------------+
                          |
                          v
                  +----------------+
                  |  AI Analyzer   |
                  +-------+--------+
                          |
                          v
                  +----------------+
                  |  Correlation   |
                  |    Engine      |
                  +-------+--------+
                          |
                          v
                  +----------------+
                  | Risk / Verdict |
                  +-------+--------+
                          |
                          v
                  +----------------+
                  | Final Report   |
                  +----------------+
