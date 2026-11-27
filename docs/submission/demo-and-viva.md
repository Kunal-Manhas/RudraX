# RudraX evaluator demonstration and viva

**Detect. Dissect. Dominate.**

## Demonstration sequence

1. Launch the authorized local profile using the [development guide](../deployment/development.md). Use a hosted link only after a verified deployment. Show the live dashboard and explain workspace scope.
2. Under **New analysis**, choose `workstation-notes.txt`, upload it, and start static analysis. Point out SHA-256, IOC categories, completion, and static risk contributions.
3. Select **Dynamic evidence** and load prepared synthetic behavior. Show the evidence label, N/A risk, and the report statement that the sample was never transferred or executed.
4. Repeat static analysis with `gateway-notes.txt`. Enter its analysis ID in **Relationships** to find the shared indicators. Explain why a shared IOC is an investigative lead.
5. Reopen a static record and generate the deterministic report in **Reports**. Download JSON and printable HTML, then open the HTML and print to PDF. Use the deterministic path and show its provenance. Google rejected the configured Gemini key, and the saved evidence report remained available.
6. Explain the current local verification results and identify hosted or provider steps still pending. Keep tokens, keys, and private filenames off the presentation screen.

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
| Is the project proven to cost zero? | The architecture targets free tiers. Actual workspace usage, billing, and quotas require an authorized hosted test. |
