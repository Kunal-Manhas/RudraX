import assert from "node:assert/strict";
import test from "node:test";
import { getAnalysisStatus, makeApiFetch } from "../src/services/api.js";

test("cloud demo sends access only to its configured backend API", async (t) => {
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "https://backend.example.test/api/v1/capabilities");
    assert.equal(options.headers.get("Authorization"), "Bearer fixture-access");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers.get("X-Workspace-Access"), "a".repeat(64));
    return Response.json({});
  });
  const request = makeApiFetch("https://backend.example.test", () => "fixture-access", () => "a".repeat(64));
  await request("/api/v1/capabilities");
  assert.throws(() => request("https://other.example.test/api/v1/health"));
  assert.throws(() => makeApiFetch("http://backend.example.test", () => ""));
});

test("missing analysis status keeps the HTTP code for terminal polling errors", async (t) => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ detail: "Analysis not found." }, { status: 404 }));
  await assert.rejects(getAnalysisStatus("missing-id"), { message: "Analysis not found.", status: 404 });
});

test("the local Vite proxy stays relative and receives no cloud access token", async (t) => {
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "/api/v1/capabilities");
    assert.equal(options.headers.has("Authorization"), false);
    assert.equal(options.headers.has("X-Workspace-Access"), false);
    return Response.json({});
  });
  await makeApiFetch("", () => "fixture-access", () => "b".repeat(64))("/api/v1/capabilities");
});
