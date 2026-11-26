# Investigation reporting

## Workflow and schema

Open a completed static analysis, select **Reports**, and choose **Generate evidence report**. The structured report includes the executive summary, sample metadata and hashes, static evidence, verified dynamic observations, VirusTotal reputation, IOC totals, ATT&CK mappings, authoritative risk assessments, defensive recommendations, and limitations. It uses schema version 1.0 and can be downloaded as JSON or printable HTML. Open the HTML in a browser to print to PDF.

The backend removes filenames, paths, raw strings, credentials, file bytes, and provider payloads from the snapshot. IOC totals remain available, and only fixed demonstration domains and documentation IP ranges can appear as indicator examples. Provider payloads are narrower still. They contain typed fact IDs, categories, counts and permitted actions. Hashes, indicator values, text fields, and file data stay on the backend. Synthetic or incomplete dynamic evidence carries an explicit coverage status. Its behavior assessment is N/A.

AI output contains only selected evidence IDs and permitted defensive actions. The application verifies IDs, action-to-evidence relationships, required fields, and size limits before rendering reviewed text. The service owns every factual statement and every risk score. A rejected response, missing key, quota failure, or interrupted call preserves the deterministic report and exposes a sanitized error code.

Reports are scoped to an analysis and a high-entropy browser report key. The database stores a digest of that key. Cloud demo access remains independently enforced. The browser key lives in session storage, so it survives a refresh in that session. Hosted source analyses also require a separate workspace key, and another workspace cannot fetch the report even if it knows the report key. For prepared synthetic telemetry, select **Generate technical evidence report** on its completed dynamic job. Both the report and the live panel preserve N/A behavior risk.

## Provider configuration

External AI is disabled in both profiles by default. A local operator can generate deterministic reports and can request AI on a loopback connection after enabling it. The hosted profile additionally requires the demo access token. Use backend environment settings, with placeholders in `.env.cloud.example`. Keep provider credentials out of frontend variables and Git.

- Set `AI_REPORTING_ENABLED=true` and choose `AI_PROVIDER=gemini` or `openai`.
- Set `AI_MODEL` to a Structured Outputs-capable model available to the account. No default model is assumed.
- Supply `GEMINI_API_KEY` or `OPENAI_API_KEY` only on the backend. Set `AI_GEMINI_FREE_CONFIRMED=true` after checking that exact model, project and region, or use `AI_ALLOW_PAID=true` for intentional paid use. OpenAI always requires the paid-use acknowledgment. The application never switches providers automatically.
- The operator explicitly consents before each external generation or fresh interpretation. The app makes no provider calls on page refresh.

Gemini's official documentation describes structured JSON, account-specific rate limits, and eligible free models. Its unpaid terms may permit use of submitted content to improve Google products and impose region and age restrictions. OpenAI's Responses API supports JSON Schema structured output on compatible models and token-based pricing. The adapter uses `store: false`. Standard abuse-monitoring retention may still apply. Confirm current privacy terms, access, and billing before live use. [Gemini API reference](https://ai.google.dev/api/generate-content) · [Gemini pricing](https://ai.google.dev/gemini-api/docs/pricing) · [Gemini rate limits](https://ai.google.dev/gemini-api/docs/rate-limits) · [Gemini terms](https://ai.google.dev/gemini-api/terms) · [OpenAI Structured Outputs](https://developers.openai.com/api/docs/guides/structured-outputs) · [OpenAI pricing](https://developers.openai.com/api/docs/pricing) · [OpenAI data controls](https://developers.openai.com/api/docs/guides/your-data)

## Durable jobs and limits

Defaults include a 15-second provider budget, an 8 KiB serialized input limit, 512 output tokens, five provider attempts per UTC day, one active AI request, and zero retries. Configure `AI_TIMEOUT_SECONDS`, `AI_MAX_INPUT_BYTES`, `AI_MAX_OUTPUT_TOKENS`, `AI_DAILY_REQUEST_LIMIT`, `AI_RETRY_LIMIT`, and `AI_REPORT_CAPACITY`. A separate provider response cap is 96 KiB. An attempt is reserved before transmission, including an attempt that subsequently fails. Optional retries apply only to rate-limit responses. Interrupted or ambiguous attempts retain deterministic output without automatic resubmission.

The report key, analysis, evidence fingerprint, generation settings, and optional explicit regeneration ID control reuse. Refresh retrieves persistent status. Updated evidence creates a new snapshot when generation is requested. Daily limits and retention are application controls. Provider quota eligibility, usage charges, and the INR 0 target require separate verification.

Apply the current Alembic head `1e9d7b86c420` before serving this profile. The earlier reporting revision `7a5d12bb9e30` creates the report and AI quota tables. Disposable PostgreSQL 16.15 over TLS verified the schema and the mocked persistent workflow. Automated tests use harmless fixtures and provider mocks. Live Gemini, OpenAI, and Triage calls remain pending separate authorization and verified account configuration.
