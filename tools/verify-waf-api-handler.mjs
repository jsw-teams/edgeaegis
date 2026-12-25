import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createWafApiHandler } from "../src/waf-api-handler.js";

const NOW = 1_800_000_000_000;
const SECRET = "test-shared-webhook-secret-at-least-32-bytes";

function signedRequest(payload, { secret = SECRET, now = NOW, timestamp = String(Math.floor(now / 1000)) } = {}) {
  const body = JSON.stringify(payload);
  const signature = createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");
  return new Request("https://api.example/WAF", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-edgeaegis-timestamp": timestamp,
      "x-edgeaegis-signature": `sha256=${signature}`,
    },
    body,
  });
}

const report = (overrides = {}) => ({
  action: "l2_report",
  schema: "edgeaegis.l2.v1",
  service: "api-example",
  routeId: "api",
  evidenceId: "l2:api:test-evidence",
  model: "route-client-p95-mad-v1",
  training: {
    complete: true,
    observedMinutes: 10,
    requiredMinutes: 10,
    acceptedRequests: 1200,
    distinctClients: 24,
  },
  baseline: { medianRpm: 12, madRpm: 3, thresholdRpm: 30, currentRpm: 12, sampleMinutes: 10 },
  anomalyDetected: false,
  confirmedRuleIds: ["932100"],
  suggestedPolicy: {
    routeId: "api",
    burst: 60,
    refillPerSec: 1,
    windowSeconds: 60,
    evidenceId: "l2:api:test-evidence",
    expiresAt: NOW + 10 * 60_000,
  },
  ...overrides,
});

function firewallFixture() {
  const calls = [];
  return {
    calls,
    value: {
      ttlSeconds: 900,
      async apply(ip, options) { calls.push(["apply", ip, options]); },
      async remove(ip) { calls.push(["remove", ip]); },
      async sweep() { calls.push(["sweep"]); return [{ ip: "192.0.2.1" }]; },
    },
  };
}

const ok = (response) => assert.equal(response.status, 202);

{
  const firewall = firewallFixture();
  const handle = createWafApiHandler({ secret: SECRET, getFirewall: () => firewall.value, now: () => NOW });
  const response = await handle(signedRequest({ action: "apply", ip: "192.0.2.4", ttlSeconds: 60 }));
  ok(response);
  assert.deepEqual(firewall.calls, [["apply", "192.0.2.4", { ttlSeconds: 60, issuedAt: NOW / 1000 }]]);
  assert.equal((await (await handle(signedRequest({ action: "remove", ip: "192.0.2.4" }))).json()).action, "remove");
  assert.equal((await (await handle(signedRequest({ action: "sweep" }))).json()).activeEntries, 1);
  console.log("PASS shared WAF protocol applies, removes, and sweeps through its provider");
}

{
  let firewallCalls = 0;
  const handle = createWafApiHandler({ secret: SECRET, getFirewall: () => { firewallCalls++; throw new Error("unused"); }, now: () => NOW });
  const response = await handle(signedRequest(report()));
  ok(response);
  const result = await response.json();
  assert.equal(result.action, "l2_report");
  assert.equal(result.policy.expiresAt, NOW + 10 * 60_000);
  assert.deepEqual(result.policy.policies, [{
    routeId: "api", burst: 60, refillPerSec: 1, evidenceId: "l2:api:test-evidence",
  }]);
  assert.equal(firewallCalls, 0);

  const featureReport = await handle(signedRequest(report({
    confirmedRuleIds: ["stream-libinjection-sqli", "stream-libinjection-xss"],
  })));
  assert.equal(featureReport.status, 202,
    "high-confidence streaming feature IDs must stay correlated through the L2 report API");

  const unsafe = await handle(signedRequest(report({ anomalyDetected: true })));
  assert.equal(unsafe.status, 400);
  assert.equal((await unsafe.json()).error, "invalid_l2_policy");
  console.log("PASS shared WAF protocol validates L2 evidence and issues bounded L0 policy");
}

{
  const handle = createWafApiHandler({ secret: SECRET, getFirewall: () => firewallFixture().value, now: () => NOW });
  const valid = signedRequest({ action: "sweep" });
  const tampered = new Request(valid, { headers: { ...Object.fromEntries(valid.headers), "x-edgeaegis-signature": `sha256=${"0".repeat(64)}` } });
  const rejected = await handle(tampered);
  assert.equal(rejected.status, 401);
  assert.equal((await handle(signedRequest(report(), { timestamp: "1" }))).status, 401);
  console.log("PASS shared WAF protocol rejects tampered and expired signatures");
}
