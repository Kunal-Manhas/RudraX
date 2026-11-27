# RudraX evaluator demonstration and viva

**Detect. Dissect. Dominate.**

## Demonstration sequence

1. Open the hosted demo and enter your privately supplied evaluator token. Show the dashboard and explain workspace scope. For a local demonstration, use the development guide. [Hosted demo](https://rudrax-indol.vercel.app) · [Development guide](../deployment/development.md)
2. Under **New analysis**, choose `workstation-notes.txt`, upload it, and start static analysis. Point out SHA-256, IOC categories, completion, and static risk contributions.
3. Select **Dynamic evidence** and load prepared synthetic behavior. Show the evidence label, N/A risk, and the report statement that the sample was never transferred or executed.
4. Repeat static analysis with `gateway-notes.txt`. Enter its analysis ID in **Relationships** to find the shared indicators. Explain why a shared IOC is an investigative lead.
5. Reopen a static record and generate the deterministic report in **Reports**. Download JSON and printable HTML, then print the HTML to PDF. For a harmless fixture and with consent, generate a Gemini report and explain its evidence references and deterministic fallback.
6. Explain the hosted measurements and free-tier limits. Keep tokens, keys, and private filenames off the presentation screen. [Project summary](../../FINAL_PROJECT_SUMMARY.md)

## Viva questions and answers

| Question | Answer |
| --- | --- |
| Why use SHA-256? | It supports file identity, deduplication, and exact digest allowlisting without using the untrusted filename. |
| Does static risk prove maliciousness? | Static risk is a deterministic summary of weighted signals that helps prioritize review. |
| Why is synthetic evidence N/A? | Prepared behavior shows the interface and telemetry contract. It supplies no verified behavior for scoring. |
| How are repeat requests handled? | The cloud reuses active jobs and durable claims. Report fingerprints support reuse, and the worker avoids replaying an uncertain external submission. |
| What happens on restart? | PostgreSQL persists jobs, results, consent, provider task IDs, quotas, and reports. The worker resumes eligible work from database state. |
| How can testers share a demo token safely? | Each browser also has an independent workspace key, and each report has a separate access guard. The demo bearer should still be distributed privately. |
| What does Gemini do? | Its optional adapter chooses references from sanitized typed evidence. Deterministic templates and validated references control the report content and score. |
| What does hosting cost? | The demo uses Render Free, Vercel Hobby, and Neon Free. Idle starts, monthly allowances, and provider quotas bound the workload. |
