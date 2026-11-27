# RudraX Phase 5 credential and provider gates

## Prepare credentials together

The repository contains an ignored, blank `.env.phase5.local` template for this session. If the checkout is synced, copy the template to a private folder outside the sync root before entering any values. Use `python -m backend.app.core.phase5_credentials --credential-file <private-file-path>` to check that copy. Keep the current `.env` for local development. Confirm exclusions with `git check-ignore .env.phase5.local .env`. Keep values out of screenshots, logs, and commits.

```dotenv
DATABASE_URL=
NEON_PASSWORD_ROTATED=false
HYBRID_ANALYSIS_API_KEY=
HYBRID_ANALYSIS_KEY_ROTATED=false
GEMINI_API_KEY=
CLOUD_ACCESS_TOKEN=
```

- Rotate the previously exposed Neon password and Hybrid Analysis key at their respective providers. Enter the replacements and set each rotation flag to `true` only after rotation. Use the direct Neon endpoint for the existing production branch and the `malware_analysis` database. The connection URL must use the `postgresql+psycopg` scheme and `sslmode=verify-full`.
- Leave Gemini blank in this file if the existing local Gemini key belongs to the intended unbilled project. Review billing and model access personally before authorizing a call. Keep the existing VirusTotal key in `.env`.
- Generate a separate random demo bearer with a password manager and store it in `CLOUD_ACCESS_TOKEN`. Distribute it to invited evaluators over a private channel.
- Run `python -m backend.app.core.phase5_credentials` from the repository root. It checks local configuration and prints status labels. It does not prove rotation, authenticate to a provider, load application configuration, or connect to Neon. Apply approved values through process-scoped settings for administration and the hosting dashboard's secret settings for runtime.

## Hybrid Analysis and Triage

Hybrid Analysis is the preferred candidate. The owner previously reported successful authentication, authorization level 1 (restricted), and a detonation allowance of 100 available out of 100. That historical observation establishes neither automated submission permission nor detailed behavioral report access. Repeat the read-only account check with the replacement key. Verify the official submission and report contracts, the approved environment, allowance, privacy, and retention in the account before implementing or enabling traffic. The public API documentation URL returned a web shell without a readable endpoint schema during this review. [Hybrid Analysis API documentation](https://hybrid-analysis.com/docs/api/v2)

Treat every submission as potentially public until the specific account terms, flags, and retention guarantees are verified. Record provenance, digest, and permission for the exact owner-controlled harmless file. An API key or remaining quota does not authorize file transmission. Keep Triage separately gated and never resubmit a Hybrid Analysis job to it automatically.

## Gemini

Gemini 3.5 Flash-Lite is a candidate because Google documents structured output and free standard text input and output for eligible users. Verify availability and the request-per-minute, token-per-minute, and daily limits in the intended unbilled AI Studio project. Set `AI_MODEL` only after that check. Confirm audience eligibility and region restrictions. Google applies age conditions, requires paid services for clients made available in specified European regions, and may use unpaid input and output to improve its products. Keep the public demo deterministic if the intended audience cannot meet those terms. [Model and pricing](https://aistudio.google.com/docs/models/gemini-3.5-flash-lite) · [Terms](https://aistudio.google.com/docs/terms)

The owner confirmed a Free project with billing off and limits of 15 RPM, 250,000 TPM, and 500 RPD. Render uses `GEMINI_MODEL=gemini-3.5-flash-lite`, `AI_PROVIDER=gemini`, `AI_GEMINI_FREE_CONFIRMED=true`, and `AI_ALLOW_PAID=false`. One hosted request produced an evidence-grounded report in 1,938 ms using 269 input and 51 output tokens. Repeating the request reused the report. The smoke cap of one request verified that a second distinct request returns a downloadable deterministic report. The release caps Gemini at five requests per UTC day and disables automatic retries and OpenAI.

## VirusTotal

One explicitly requested hosted lookup of the built-in workstation fixture SHA-256 returned unknown in 781 ms. The second request reused the cache. Known-hash parsing, provider authentication failure, timeout, throttling, and unavailable responses were exercised through mocks. Only the hash was sent. The public API documents four requests per minute and 500 per day and restricts use to eligible contexts. [VirusTotal public API](https://docs.virustotal.com/reference/public-vs-premium-api)
