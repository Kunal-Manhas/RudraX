import assert from "node:assert/strict";
import test from "node:test";
import { formatBehaviorRisk, getProviderStage } from "../src/services/api.js";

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
