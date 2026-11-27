import assert from "node:assert/strict";
import test from "node:test";
import { checkCloudAccess } from "../src/services/api.js";

test("cloud access requires capabilities JSON instead of a cold-start HTML page", async () => {
  assert.equal(await checkCloudAccess(new Response("<html>Starting</html>")), "unavailable");
  assert.equal(await checkCloudAccess(new Response(null, { status: 401 })), "denied");
  assert.equal(await checkCloudAccess(new Response(null, { status: 503 })), "unavailable");
  assert.equal(await checkCloudAccess(Response.json({ profile: "local" })), "unavailable");
  assert.equal(await checkCloudAccess(Response.json({ profile: "cloud", providers: {
    static: { provider: "python", status: "available" },
  } })), "ready");
});
