import assert from "node:assert/strict";
import { createFirewallModules } from "../src/firewall/modules.js";
import { createShield } from "../src/shield.js";
import { createRequestFeatureScanner } from "../src/request-features.js";

const BODY_BYTES = 6 * 1024 * 1024;
const CHUNK_BYTES = 256 * 1024;
const marker = new TextEncoder().encode("CRS-CROSSES-CHUNK-BOUNDARY");
const markerOffset = CHUNK_BYTES - 7;
let inspectCount = 0;
let headerInspectCount = 0;
let functionActive = 0;
let maxFunctionActive = 0;
let earlyBlockedBodyPulls = 0;

function makeBody({ contentLength, onPull = () => {} }) {
  let offset = 0;
  return new ReadableStream({
    pull(controller) {
      onPull();
      if (offset >= BODY_BYTES) {
        controller.close();
        return;
      }
      const length = Math.min(CHUNK_BYTES, BODY_BYTES - offset);
      const bytes = new Uint8Array(length).fill(0x61);
      const markerStart = markerOffset - offset;
      if (markerStart >= 0 && markerStart < length) {
        bytes.set(marker.subarray(0, length - markerStart), markerStart);
      }
      if (markerStart < 0 && markerStart + marker.length > 0) {
        bytes.set(marker.subarray(-markerStart), 0);
      }
      offset += length;
      controller.enqueue(bytes);
    },
  }, { highWaterMark: 0 });
}

const wafInspector = {
  inspectHeaders({ request }) {
    headerInspectCount++;
    if (new URL(request.url).searchParams.has("header-attack")) {
      return { rule: { id: "seclang-1001003" }, target: "request", status: 403 };
    }
    return null;
  },
  inspect({ bodyBytes, inspectBody }) {
    inspectCount++;
    assert.equal(inspectBody, false, "large bodies use the bounded streaming feature path");
    assert.equal(bodyBytes, undefined, "the firewall must not retain the whole upload for CRS");
    return null;
  },
  inspectInjectionText() { return { sqli: { matched: false, fingerprint: "" }, xss: false }; },
  async inspectResponse() { return null; },
};

const config = {
  publicHosts: ["edge.test"],
  limits: { maxBufferedBodyBytes: 1024 * 1024, maxConcurrentRequests: 8 },
  rateLimit: { enabled: false },
  waf: { engine: "crs", enabled: true, mode: "block", inspectBody: true },
  routes: [{
    pattern: "edge.test/upload",
    target: "function:upload",
    methods: ["POST"],
    maxBodyBytes: BODY_BYTES,
    // Legacy configuration must no longer disable body inspection.
    bodyInspection: "passthrough",
  }],
};

const shield = createShield(config, {
  firewallModules: createFirewallModules(config, { wafInspector }),
  functions: {
    async upload(request) {
      functionActive++;
      maxFunctionActive = Math.max(maxFunctionActive, functionActive);
      try {
        const bytes = new Uint8Array(await request.arrayBuffer());
        assert.equal(bytes.byteLength, BODY_BYTES);
        assert.deepEqual(bytes.subarray(markerOffset, markerOffset + marker.length), marker);
        return Response.json({ bytes: bytes.byteLength });
      } finally {
        functionActive--;
      }
    },
  },
});

function request(withContentLength, { headerAttack = false, onPull } = {}) {
  const headers = { "content-type": "application/octet-stream" };
  if (withContentLength) headers["content-length"] = String(BODY_BYTES);
  return new Request(`https://edge.test/upload${headerAttack ? "?header-attack=1" : ""}`, {
    method: "POST",
    headers,
    body: makeBody({ contentLength: withContentLength, onPull }),
    duplex: "half",
  });
}

const responses = await Promise.all([
  shield.handle(request(true)),
  shield.handle(request(false)),
]);
for (const response of responses) {
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { bytes: BODY_BYTES });
}
assert.equal(inspectCount, 2);
assert.equal(maxFunctionActive, 2, "streamed bodies must not serialize all uploads behind one memory slot");
assert.equal(shield.getStats().streamingInspectionRequests, 2);
assert.equal(shield.getStats().streamingInspectionBytes, BODY_BYTES * 2);
assert.equal(shield.getStats().streamingInspectionIncomplete, 0);
assert.equal(shield.getStats().streamingDeepScanCapped, 2);
assert.equal(shield.getStats().streamingLexicalScanCapped, 2);
assert.equal(shield.getStats().bufferedBodyBytes, 0, "streamed uploads must not consume the shared buffer budget");
assert.equal(shield.getStats().largeBodyBufferActive, false);
assert.equal(shield.getStats().largeBodyBufferWaiters, 0);
const earlyBlocked = await shield.handle(request(true, {
  headerAttack: true,
  onPull: () => earlyBlockedBodyPulls++,
}));
assert.equal(earlyBlocked.status, 403);
assert.equal(earlyBlockedBodyPulls, 0,
  "a phase-1 CRS block should return before reading a large request stream");
assert.equal(headerInspectCount, 3);

const boundaryScanner = createRequestFeatureScanner({
  inspectInjectionText(text) {
    const matched = text.toLowerCase().includes("union select");
    return { sqli: { matched, fingerprint: matched ? "UNION" : "" }, xss: false };
  },
});
boundaryScanner.write(new TextEncoder().encode("x".repeat(16 * 1024 - 6) + "UNION "));
boundaryScanner.write(new TextEncoder().encode("SELECT"));
assert.equal(boundaryScanner.finish().hits[0]?.id, "stream-libinjection-sqli",
  "the bounded overlap must detect a signature split across stream chunks");

let tailWindowLength = 0;
const tailScanner = createRequestFeatureScanner({
  maxDeepScanChars: 24,
  inspectInjectionText(text) {
    tailWindowLength = text.length;
    const matched = /union\s+select/i.test(text);
    return { sqli: { matched, fingerprint: matched ? "TAIL" : "" }, xss: false };
  },
});
tailScanner.write(new TextEncoder().encode("x".repeat(80) + " UNION SELECT"));
const tailProfile = tailScanner.finish();
assert.equal(tailProfile.deepScanChars, 24, "the final deep-scan window must use only the remaining budget");
assert.equal(tailWindowLength, 24);
assert.equal(tailProfile.hits[0]?.id, "stream-libinjection-sqli",
  "a signature in the permitted tail window must still be inspected");

// The admission scheduler rotates across size classes instead of allowing one
// global FIFO to hide short requests behind uploads.
let releaseGate;
const gate = new Promise((resolve) => { releaseGate = resolve; });
const serviceOrder = [];
const queueConfig = {
  publicHosts: ["edge.test"],
  limits: { maxConcurrentRequests: 1, maxQueuedRequests: 16, maxQueuedPerClient: 16, maxQueueWaitMs: 250 },
  rateLimit: { enabled: false },
  waf: { engine: "crs", enabled: true, mode: "block", inspectBody: true },
  routes: [{ pattern: "edge.test/*", target: "function:service", methods: ["GET", "POST"], maxBodyBytes: BODY_BYTES }],
};
const queueShield = createShield(queueConfig, {
  firewallModules: createFirewallModules(queueConfig, { wafInspector: {
    inspectHeaders() { return null; },
    inspect() { return null; },
    inspectResponse() { return null; },
  } }),
  functions: { async service(request) {
    const path = new URL(request.url).pathname;
    if (path === "/gate") await gate;
    else serviceOrder.push(path.slice(1));
    return new Response("ok");
  } },
});
const startGate = queueShield.handle(new Request("https://edge.test/gate"), { clientIp: "198.51.100.1" });
while (queueShield.getStats().activeRequests !== 1) await new Promise((resolve) => setTimeout(resolve, 0));
const queuedRequests = [];
for (let index = 1; index <= 6; index++) {
  queuedRequests.push(queueShield.handle(new Request(`https://edge.test/s${index}`), { clientIp: `198.51.100.${10 + index}` }));
}
for (let index = 1; index <= 3; index++) {
  queuedRequests.push(queueShield.handle(new Request(`https://edge.test/n${index}`, { method: "POST", body: "x" }), { clientIp: `198.51.101.${index}` }));
}
for (let index = 1; index <= 2; index++) {
  queuedRequests.push(queueShield.handle(new Request(`https://edge.test/l${index}`, {
    headers: { "content-length": "262145" },
  }), { clientIp: `198.51.102.${index}` }));
}
assert.equal(queueShield.getStats().admissionQueueLength, 11);
releaseGate();
await startGate;
const queuedResponses = await Promise.all(queuedRequests);
assert.deepEqual(serviceOrder, ["s1", "s2", "s3", "s4", "n1", "n2", "l1", "s5", "s6", "n3", "l2"],
  JSON.stringify({ statuses: queuedResponses.map((response) => response.status), stats: queueShield.getStats() }));
assert.deepEqual(queueShield.getStats().queuedRequestsByClass, [0, 0, 0]);

let maliciousPulls = 0;
let maliciousCalls = 0;
const streamingAttackConfig = {
  publicHosts: ["edge.test"],
  limits: { maxBodyBytes: BODY_BYTES, maxBufferedBodyBytes: 1024 * 1024 },
  rateLimit: { enabled: false },
  waf: { engine: "crs", enabled: true, mode: "block", inspectBody: true },
  routes: [{ pattern: "edge.test/upload", target: "function:upload", methods: ["POST"], maxBodyBytes: BODY_BYTES }],
};
const streamingAttackShield = createShield(streamingAttackConfig, {
  firewallModules: createFirewallModules(streamingAttackConfig, { wafInspector: {
    inspectHeaders() { return null; },
    inspect() { return null; },
    inspectResponse() { return null; },
    inspectInjectionText(text) {
      const matched = text.toLowerCase().includes("union select");
      return { sqli: { matched, fingerprint: matched ? "UNION" : "" }, xss: false };
    },
  } }),
  functions: { async upload(request) {
    maliciousCalls++;
    await request.arrayBuffer();
    return new Response("unexpected");
  } },
});
let attackOffset = 0;
const attackBody = new ReadableStream({
  pull(controller) {
    maliciousPulls++;
    if (attackOffset >= BODY_BYTES) return controller.close();
    const bytes = new Uint8Array(Math.min(CHUNK_BYTES, BODY_BYTES - attackOffset)).fill(0x61);
    if (attackOffset === 0) bytes.set(new TextEncoder().encode("UNION SELECT"), 0);
    attackOffset += bytes.byteLength;
    controller.enqueue(bytes);
  },
}, { highWaterMark: 0 });
const streamingAttack = await streamingAttackShield.handle(new Request("https://edge.test/upload", {
  method: "POST",
  headers: { "content-type": "text/plain", "content-length": String(BODY_BYTES) },
  body: attackBody,
  duplex: "half",
}), { clientIp: "198.51.100.90" });
assert.equal(streamingAttack.status, 403, "a high-confidence stream hit must stop the request");
assert.equal(maliciousCalls, 1, "the business function may receive the request but must not succeed after the hit");
assert.equal(maliciousPulls, 1, "the stream must stop pulling after the first high-confidence hit");
assert.equal(streamingAttackShield.getStats().streamingFeatureBlocks, 1);

console.log("Verified early request checks, bounded stream inspection, cross-chunk features, and weighted fair admission.");
