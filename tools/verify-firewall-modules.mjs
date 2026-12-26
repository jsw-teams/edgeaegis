import test from "node:test";
import assert from "node:assert/strict";
import { createShield } from "../src/shield.js";

test("an unavailable optional L1 module stays isolated while the shared CRS inspector keeps running", async () => {
  const failedModules = [];
  const inspected = [];
  const headerInspected = [];
  const shield = createShield({
    publicHosts: ["service.example"],
    routes: [{ pattern: "/health", target: "function:health", methods: ["GET"] }],
    rateLimit: { enabled: false },
    // Invalid optional IP data must disable only L1 instead of stopping the API.
    ipGroups: [{ id: "broken", action: "block", cidrs: ["not-an-ip"] }],
    waf: { engine: "crs", enabled: true, mode: "block" },
  }, {
    functions: { health: () => Response.json({ status: "ok" }) },
    wafInspector: {
      inspectHeaders({ request }) { headerInspected.push(new URL(request.url).pathname); return null; },
      inspect({ request }) {
        inspected.push(new URL(request.url).pathname);
        return new URL(request.url).searchParams.has("attack")
          ? { rule: { id: "seclang-942100" }, target: "request", status: 403 }
          : null;
      },
      inspectResponse() { return null; },
    },
    onModuleFailure(name) { failedModules.push(name); },
  });

  const normal = await shield.handle(new Request("https://service.example/health"), { clientIp: "192.0.2.1" });
  assert.equal(normal.status, 200);
  assert.deepEqual(await normal.json(), { status: "ok" });

  const attack = await shield.handle(new Request("https://service.example/health?attack=1"), { clientIp: "192.0.2.1" });
  assert.equal(attack.status, 403);
  assert.deepEqual(inspected, ["/health", "/health"]);
  assert.deepEqual(headerInspected, [], "bodyless requests should run CRS phases 1 and 2 together");
  assert.deepEqual(failedModules, ["l1"]);

  const modules = shield.getStats().firewallModules;
  assert.equal(modules.l1.ready, false);
  assert.equal(modules.crs.ready, true);
  assert.equal(modules.l0.ready, true);
});

test("an unconfigured upstream connector does not send control-plane requests", async () => {
  let requests = 0;
  const shield = createShield({
    publicHosts: ["service.example"],
    routes: [{ pattern: "/health", target: "function:health", methods: ["GET"] }],
    rateLimit: { enabled: false },
    waf: { engine: "crs", enabled: true, mode: "block" },
  }, {
    functions: { health: () => Response.json({ status: "ok" }) },
    wafInspector: { inspect() { return null; }, inspectResponse() { return null; } },
    fetchImpl: async () => { requests++; throw new Error("unexpected control-plane call"); },
  });

  const response = await shield.handle(new Request("https://service.example/health"));
  assert.equal(response.status, 200);
  assert.equal(requests, 0);
});

test("buffered requests run full CRS body rules without a duplicate feature scan", async () => {
  let featureScans = 0;
  const inspections = [];
  const shield = createShield({
    publicHosts: ["service.example"],
    routes: [{ pattern: "/upload", target: "function:upload", methods: ["POST"] }],
    rateLimit: { enabled: false },
    waf: { engine: "crs", enabled: true, mode: "block", inspectBody: true },
  }, {
    functions: { upload: async (_request, context) => new Response(context.bodyText || "ok") },
    wafInspector: {
      stats: { inspectionTier: "complete-crs" },
      createRequestScanner() { featureScans++; throw new Error("buffered full CRS should not create a feature scanner"); },
      inspectHeaders() { inspections.push("headers-phase"); return null; },
      inspect({ bodyBytes, inspectBody }) {
        inspections.push(inspectBody && bodyBytes?.byteLength ? "full-body" : "missing-body");
        return null;
      },
      inspectResponse() { return null; },
    },
  });

  const response = await shield.handle(new Request("https://service.example/upload", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: "name=example",
  }), { clientIp: "192.0.2.1" });
  assert.equal(response.status, 200);
  assert.equal(featureScans, 0);
  assert.deepEqual(inspections, ["headers-phase", "full-body"]);
  assert.equal(shield.getStats().crsCompleteRequests, 1);
});
