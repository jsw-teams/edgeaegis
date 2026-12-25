import test from "node:test";
import assert from "node:assert/strict";
import { createAdaptiveProtection } from "../src/adaptive-protection.js";

const MINUTE = 60_000;
const START = 1_800_000_000_000;
const options = (now) => ({
  now,
  windowMs: 5 * MINUTE,
  baselineWindowMs: 10 * MINUTE,
  minTrainingMinutes: 2,
  maxRoutes: 8,
  maxClients: 16,
  minAccepted: 4,
  minConfirmed: 3,
  minClients: 2,
  minAnomalyRpm: 10,
});

function accepted(engine, routeId, clientIp, count) {
  for (let index = 0; index < count; index++) {
    engine.observe({ routeId, outcome: "accepted" });
    engine.observeClient({ routeId, clientIp });
  }
}

test("MAD baseline waits for training, derives a client P95 bucket, and expires stale evidence", () => {
  let now = START;
  const engine = createAdaptiveProtection(options(() => now));
  accepted(engine, "api", "192.0.2.10", 2);
  accepted(engine, "api", "192.0.2.20", 2);
  now += MINUTE;
  accepted(engine, "api", "192.0.2.10", 2);
  accepted(engine, "api", "192.0.2.20", 2);
  assert.deepEqual(engine.evaluate("api"), []);

  now += MINUTE;
  const [report] = engine.evaluate("api");
  assert.equal(report.model, "route-client-p95-mad-v1");
  assert.equal(report.reviewSuggested, true);
  assert.equal(report.training.complete, true);
  assert.equal(report.training.acceptedRequests, 8);
  assert.equal(report.training.distinctClients, 2);
  assert.deepEqual(report.automaticPolicy, {
    routeId: "api",
    burst: 60,
    refillPerSec: 1,
    windowSeconds: 60,
    evidenceId: `l2:api:${Math.floor(now / MINUTE).toString(36)}:rate`,
  });
  assert.equal(JSON.stringify(report).includes("192.0.2."), false);

  for (let index = 0; index < 60; index++) assert.equal(engine.check({ routeId: "api", clientIp: "192.0.2.30" }).allowed, true);
  const blocked = engine.check({ routeId: "api", clientIp: "192.0.2.30" });
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.automatic, true);
  assert.equal(blocked.retryAfter, 1);
  assert.equal(engine.check({ routeId: "api", clientIp: "192.0.2.31" }).allowed, true);

  now += 11 * MINUTE;
  assert.deepEqual(engine.check({ routeId: "api", clientIp: "192.0.2.30" }), { allowed: true });
});

test("only validated CRS and edge feature signal IDs contribute confirmed attack signals", () => {
  let now = START;
  const engine = createAdaptiveProtection(options(() => now));
  accepted(engine, "api", "192.0.2.10", 2);
  accepted(engine, "api", "192.0.2.20", 2);
  now += MINUTE;
  accepted(engine, "api", "192.0.2.10", 2);
  accepted(engine, "api", "192.0.2.20", 2);
  now += MINUTE;

  engine.observe({ routeId: "api", outcome: "confirmed", ruleId: "seclang-932100" });
  engine.observe({ routeId: "api", outcome: "confirmed", ruleId: "seclang-932100" });
  engine.observe({ routeId: "api", outcome: "confirmed", ruleId: "seclang-941100" });
  engine.observe({ routeId: "api", outcome: "confirmed", ruleId: "edge-partial-lfi-path" });
  engine.observe({ routeId: "api", outcome: "confirmed", ruleId: "not-a-crs-rule" });
  engine.observe({ routeId: "bad/id", outcome: "confirmed", ruleId: "seclang-932100" });

  const [report] = engine.evaluate("api");
  assert.equal(report.anomalyDetected, true);
  assert.equal(report.confirmedWindow, 4);
  assert.deepEqual(report.confirmedRuleIds, ["seclang-932100", "edge-partial-lfi-path", "seclang-941100"]);
  assert.equal(report.training.acceptedRequests, 8);
  assert.equal(JSON.stringify(report).includes("192.0.2."), false);
});

test("bad clocks and impossible training bounds fail closed without learned enforcement", () => {
  assert.throws(() => createAdaptiveProtection({ minClients: 17, maxClients: 16 }), /cannot exceed/);
  const engine = createAdaptiveProtection({ now: () => Number.NaN });
  engine.observe({ routeId: "api", outcome: "accepted" });
  assert.deepEqual(engine.evaluate(), []);
  assert.deepEqual(engine.check({ routeId: "api", clientIp: "192.0.2.1" }), { allowed: true });
});
