import assert from "node:assert/strict";
import test from "node:test";
import { makeApiFetch } from "../src/services/api.js";

test("cloud demo sends access only to its configured backend API", async (t) => {
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "https://backend.example.test/api/v1/capabilities");
    assert.equal(options.headers.get("Authorization"), "Bearer fixture-access");
    assert.equal(options.redirect, "error");
    return Response.json({});
  });
  const request = makeApiFetch("https://backend.example.test", () => "fixture-access");
  await request("/api/v1/capabilities");
  assert.throws(() => request("https://other.example.test/api/v1/health"));
  assert.throws(() => makeApiFetch("http://backend.example.test", () => ""));
});

test("the local Vite proxy stays relative and receives no cloud access token", async (t) => {
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "/api/v1/capabilities");
    assert.equal(options.headers.has("Authorization"), false);
    return Response.json({});
  });
  await makeApiFetch("", () => "fixture-access")("/api/v1/capabilities");
});
