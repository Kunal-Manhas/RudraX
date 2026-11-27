import assert from "node:assert/strict";
import test from "node:test";
import { investigationReportRequest } from "../src/services/api.js";
import { printableReport, reportJson } from "../src/services/report-export.js";

test("report requests use a scoped access header and return pending state", async (t) => {
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "/api/v1/analyses/fixture/investigation-reports");
    assert.equal(options.headers.get("X-Report-Access"), "fixture-access");
    assert.deepEqual(JSON.parse(options.body), { external: true, consent: true });
    return Response.json({ status: "pending" }, { status: 202 });
  });
  assert.equal((await investigationReportRequest("fixture", "fixture-access", "", {
    method: "POST", body: { external: true, consent: true },
  })).status, "pending");
});

test("exports preserve structured JSON and escape printable HTML", () => {
  const report = {
    schema_version: "1.0", source: "deterministic", generated_at: "2026-11-26",
    analysis_timestamp: "2026-11-25",
    sections: [{ title: "<risk>", lines: ["<script>alert('x')</script>"], evidence_refs: ["static_risk"] }],
  };
  assert.deepEqual(JSON.parse(reportJson(report)), { ...report, product: "RudraX" });
  const html = printableReport(report);
  assert.match(html, /RudraX/);
  assert.match(html, /Deterministic evidence report/);
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script>/);
});
