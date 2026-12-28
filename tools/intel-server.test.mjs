import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import test from "node:test";
import { createIntelServer } from "../src/intel-server.js";
import { createSharedIntelClient } from "../src/shared-intel.js";

const nodeId = "test-node";
const nodeSecret = "node-secret-that-is-at-least-16-bytes";
const feedSecret = "integration-feed-secret-with-at-least-32-bytes";

function signedHeaders(method, target, body = "", timestamp = Date.now(), nonce = randomBytes(16).toString("hex")) {
  const canonical = `${method}\n${target}\n${timestamp}\n${nonce}\n${body}`;
  const signature = createHmac("sha256", nodeSecret).update(canonical).digest("hex");
  return {
    "x-edgeaegis-node": nodeId,
    "x-edgeaegis-ts": String(timestamp),
    "x-edgeaegis-nonce": nonce,
    "x-edgeaegis-sig": signature,
  };
}

async function withServer(options, run) {
  const app = createIntelServer({ host: "127.0.0.1", port: 0, nodeKeys: { [nodeId]: nodeSecret }, ...options });
  const address = await app.start();
  try {
    await run(`http://127.0.0.1:${address.port}`);
  } finally {
    await app.close();
  }
}

test("feed and signal requests require valid node signatures and reject replay", async () => {
  await withServer({}, async (base) => {
    assert.equal((await fetch(`${base}/v1/feed`)).status, 401);

    const body = JSON.stringify({ signals: [] });
    const headers = signedHeaders("POST", "/v1/signals", body);
    const first = await fetch(`${base}/v1/signals`, {
      method: "POST", headers: { ...headers, "content-type": "application/json" }, body,
    });
    const replay = await fetch(`${base}/v1/signals`, {
      method: "POST", headers: { ...headers, "content-type": "application/json" }, body,
    });
    assert.equal(first.status, 202);
    assert.equal(replay.status, 401);

    const feedHeaders = signedHeaders("GET", "/v1/feed");
    assert.equal((await fetch(`${base}/v1/feed`, { headers: feedHeaders })).status, 200);
    assert.equal((await fetch(`${base}/v1/feed`, { headers: feedHeaders })).status, 401);

    for (const since of ["NaN", "-1", ""]) {
      const target = `/v1/feed?since=${since}`;
      const invalidFeed = await fetch(`${base}${target}`, { headers: signedHeaders("GET", target) });
      assert.equal(invalidFeed.status, 400, `invalid since=${since} must be rejected`);
    }
  });
});

test("shared-intel client signs uploads and authenticated feed reads", async () => {
  await withServer({ feedSigningSecret: feedSecret }, async (base) => {
    const client = createSharedIntelClient({
      endpoint: base,
      nodeId,
      signingSecret: nodeSecret,
      feedSigningSecret: feedSecret,
      uploadEnabled: true,
      subscribeEnabled: true,
    });
    client.queueSignal({ category: "sqli", ruleId: "942100", confidence: 0.8 });
    const result = await client.sync();
    assert.equal(result.ok, true);
    assert.equal(result.uploaded, 1);
    assert.equal(result.fetched, 1);
  });
});

test("revocations stay bounded and the admin endpoint accepts only its token", async () => {
  await withServer({ maxRevoked: 1, adminToken: "admin-token-that-is-long-enough" }, async (base) => {
    const revoke = (sigHash, token) => fetch(`${base}/v1/revoke`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ sigHash }),
    });
    assert.equal((await revoke("deadbeef", "wrong-token")).status, 401);
    assert.equal((await revoke("deadbeef", "admin-token-that-is-long-enough")).status, 200);
    assert.equal((await revoke("cafebabe", "admin-token-that-is-long-enough")).status, 503);
    const health = await fetch(`${base}/health`).then((response) => response.json());
    assert.equal(health.revoked, 1);
  });
});

test("oversized nonces and stale signed requests are rejected", async () => {
  await withServer({}, async (base) => {
    const body = JSON.stringify({ signals: [] });
    const oversized = signedHeaders("POST", "/v1/signals", body, Date.now(), "x".repeat(129));
    const stale = signedHeaders("POST", "/v1/signals", body, Date.now() - 120_000);
    for (const headers of [oversized, stale]) {
      const response = await fetch(`${base}/v1/signals`, {
        method: "POST", headers: { ...headers, "content-type": "application/json" }, body,
      });
      assert.equal(response.status, 401);
    }
  });
});
