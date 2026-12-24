import assert from "node:assert/strict";
import { createFirewallModules } from "../src/firewall/modules.js";
import { createShield } from "../src/shield.js";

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
    assert.equal(inspectBody, true, "registered function bodies must reach CRS inspection");
    assert.equal(bodyBytes.byteLength, BODY_BYTES);
    assert.deepEqual(bodyBytes.subarray(markerOffset, markerOffset + marker.length), marker);
    return null;
  },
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
assert.equal(maxFunctionActive, 1, "oversized bodies must use the serialized memory slot");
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
console.log("Verified pre-body CRS phase, complete inspection, cross-chunk bytes, replay, and large-body buffering.");
