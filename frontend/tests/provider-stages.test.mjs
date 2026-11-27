import assert from "node:assert/strict";
import test from "node:test";
import { formatBehaviorRisk, getProviderStage } from "../src/services/api.js";
import { describeExternalStage, hasVerifiedTaskEvidence } from "../src/services/external-analysis.js";

test("optional stage failures keep the provider explanation", async (t) => {
  t.mock.method(globalThis, "fetch", async (url) => {
    assert.equal(url, "/api/v1/analyses/fixture/external");
    return Response.json({ detail: "Explicit consent is required." }, { status: 403 });
  });
  await assert.rejects(getProviderStage("fixture", "external"), /Explicit consent/);
});

test("external failure is returned independently and null risk displays N/A", async (t) => {
  t.mock.method(globalThis, "fetch", async () => Response.json({
    status: "failed", error_code: "terminal_timeout", risk: { status: "not_assessed", score: null },
  }));
  const stage = await getProviderStage("fixture", "external");
  assert.equal(stage.error_code, "terminal_timeout");
  assert.equal(formatBehaviorRisk(stage.risk).score, "N/A");
});

test("Hybrid Analysis is labeled as the adapter's provider and requires matching consent", () => {
  const ready = {status: "not_requested", provider: "hybrid_analysis", eligible: true,
    consent: "hybrid-analysis-public-v1"};
  assert.deepEqual(describeExternalStage(ready), {label: "Hybrid Analysis", throughAdapter: true,
    status: "not requested", consent: "hybrid-analysis-public-v1"});
  assert.equal(describeExternalStage({...ready, consent: "triage-public-v1"}).consent, null);
  assert.equal(describeExternalStage({...ready, status: "unavailable"}).consent, null);
  assert.equal(describeExternalStage({...ready, provider: "constructor"}).consent, null);
});

test("disabled providers and identity-verified summaries cannot claim observed task evidence", () => {
  assert.equal(describeExternalStage({status: "unavailable", availability: "disabled"}).status, "disabled");
  assert.equal(hasVerifiedTaskEvidence({coverage: "summary_only", evidence_verified: true}), false);
  assert.equal(hasVerifiedTaskEvidence({coverage: "task_report", evidence_verified: true}), true);
});
