import assert from "node:assert/strict";
import test from "node:test";
import { formatBehaviorRisk, getDynamicAnalysis } from "../src/services/api.js";

const behavior = { execution_mode: "synthetic", correlations: [{}] };

test("telemetry is available while the risk request is pending", async (t) => {
  let resolveRisk;
  const pendingRisk = new Promise((resolve) => { resolveRisk = resolve; });
  t.mock.method(globalThis, "fetch", async (url) => {
    if (url.endsWith("/behavior")) return Response.json({ behavior });
    assert.ok(url.endsWith("/behavior-risk"));
    return pendingRisk;
  });

  const result = await getDynamicAnalysis("analysis-id");
  assert.deepEqual(result.behavior, behavior);
  resolveRisk(Response.json({ risk: { status: "not_assessed", score: null } }));
  assert.equal(formatBehaviorRisk(await result.riskRequest).score, "N/A");
});

for (const variant of ["missing", "HTTP error", "network error"]) {
  test(`telemetry survives a ${variant} risk response`, async (t) => {
    t.mock.method(globalThis, "fetch", async (url) => {
      if (url.endsWith("/behavior")) return Response.json({ behavior });
      assert.ok(url.endsWith("/behavior-risk"));
      if (variant === "network error") throw new Error("offline");
      if (variant === "HTTP error") return Response.json({}, { status: 503 });
      return Response.json(null);
    });

    const result = await getDynamicAnalysis("analysis-id");
    assert.deepEqual(result.behavior, behavior);
    assert.equal(await result.riskRequest, null);
    assert.deepEqual(formatBehaviorRisk(null), {
      score: "N/A", severity: "N/A", findings: [],
    });
  });
}

test("null or unassessed risk cannot show a severity or scored findings", () => {
  for (const risk of [
    { status: "not_assessed", score: 20 },
    { status: "assessed", score: null },
  ]) {
    assert.deepEqual(
      formatBehaviorRisk({ ...risk, severity: "low", findings: [{ points: 20 }] }),
      { score: "N/A", severity: "N/A", findings: [] },
    );
  }
});

test("a verified zero score is displayed as an assessed result", () => {
  assert.deepEqual(formatBehaviorRisk({
    status: "assessed", score: 0, severity: "minimal", findings: [],
  }), { score: "0 / 100", severity: "Minimal", findings: [] });
});
