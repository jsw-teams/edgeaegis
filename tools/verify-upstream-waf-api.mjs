import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createUpstreamWafApi } from "../src/upstream-waf-api.js";
import { createReviewedProtection } from "../src/reviewed-protection.js";

const NOW = 1_800_000_000_000;

test("upstream connector sends bounded aggregated evidence and accepts a versioned L0 policy", async () => {
  let now = NOW;
  let sent;
  const tasks = [];
  const limiter = createReviewedProtection({ now: () => now });
  const connector = createUpstreamWafApi({
    endpoint: "https://waf-control.example/v1/edgeaegis/events",
    tokenBinding: "WAF_TOKEN",
    service: "api-prod",
  }, {
    fetchImpl: async (url, init) => {
      sent = { url, init };
      return Response.json({ policy: {
        version: 1,
        issuedAt: NOW,
        expiresAt: NOW + 60_000,
        policies: [{ routeId: "api", burst: 60, refillPerSec: 1, evidenceId: "l2:api:abc" }],
      } });
    },
    tokenProvider: () => "test-shared-webhook-secret-at-least-32-bytes",
  });
  const report = {
    routeId: "api",
    evidenceId: "l2:api:abc",
    model: "robust-baseline-v1",
    anomalyDetected: true,
    confirmedRuleIds: ["seclang-932100", "stream-libinjection-sqli", "invalid"],
    suggestedPolicy: { burst: 4, refillPerSec: 1 },
  };
  connector.publish(report, {
    env: {},
    executionContext: { waitUntil(task) { tasks.push(task); } },
    onPolicy: (policy) => limiter.installPolicy(policy),
  });
  assert.equal(tasks.length, 1);
  await tasks[0];
  assert.equal(sent.url, "https://waf-control.example/v1/edgeaegis/events");
  assert.equal(sent.init.headers.authorization, undefined);
  const payload = JSON.parse(sent.init.body);
  assert.equal(payload.action, "l2_report");
  assert.equal(payload.schema, "edgeaegis.l2.v1");
  assert.equal(payload.service, "api-prod");
  assert.deepEqual(payload.confirmedRuleIds, ["932100", "stream-libinjection-sqli"]);
  const expectedSignature = createHmac("sha256", "test-shared-webhook-secret-at-least-32-bytes")
    .update(sent.init.headers["x-edgeaegis-timestamp"] + "." + sent.init.body).digest("hex");
  assert.equal(sent.init.headers["x-edgeaegis-signature"], "sha256=" + expectedSignature);
  assert.equal(JSON.stringify(payload).includes("clientIp"), false);
  assert.equal(JSON.stringify(payload).includes("test-shared-webhook-secret"), false);
  for (let i = 0; i < 60; i++) assert.equal(limiter.check({ routeId: "api", clientIp: "192.0.2.1", env: {} }).allowed, true);
  assert.equal(limiter.check({ routeId: "api", clientIp: "192.0.2.1", env: {} }).allowed, false);
  now += 60_001;
  assert.equal(limiter.check({ routeId: "api", clientIp: "192.0.2.1", env: {} }).allowed, true);
});

test("connector is inert without its deployment secret and rejects unsafe endpoints", () => {
  let calls = 0;
  const connector = createUpstreamWafApi({ endpoint: "https://waf.example/events" }, {
    fetchImpl: async () => { calls++; return new Response(null, { status: 204 }); },
  });
  connector.publish({ routeId: "api", evidenceId: "e-1" }, { env: {} });
  assert.equal(calls, 0);
  assert.throws(() => createUpstreamWafApi({ endpoint: "http://waf.example/events" }), /HTTPS/);
  assert.throws(() => createUpstreamWafApi({ endpoint: "https://user:pass@waf.example/events" }), /without credentials/);
});

test("remote policies below the learned L0 safety floor are ignored", async () => {
  let installed = false;
  const connector = createUpstreamWafApi({ endpoint: "https://waf.example/events" }, {
    fetchImpl: async () => Response.json({ policy: {
      version: 1,
      issuedAt: NOW,
      expiresAt: NOW + 60_000,
      policies: [{ routeId: "api", burst: 59, refillPerSec: 1, evidenceId: "l2:api:abc" }],
    } }),
  });
  const task = connector.publish({ routeId: "api", evidenceId: "l2:api:abc" }, {
    env: { EDGEAEGIS_UPSTREAM_WAF_TOKEN: "test-shared-webhook-secret-at-least-32-bytes" },
    onPolicy: () => { installed = true; },
  });
  await task;
  assert.equal(installed, false);
});
