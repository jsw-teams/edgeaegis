import { readFile } from "node:fs/promises";
import { performance } from "node:perf_hooks";
import { createCrsFeatureInspector } from "../src/crs-feature-engine.js";
import { createRequestFeatureScannerForRequest } from "../src/request-features.js";

const wasmBytes = await readFile(new URL("../scr/seclang/vendor/libinjection.wasm", import.meta.url));
const initCpu = process.cpuUsage();
const initStart = performance.now();
const injectionModule = await WebAssembly.compile(wasmBytes);
const inspector = createCrsFeatureInspector({ injectionModule });
const initDelta = process.cpuUsage(initCpu);
const initWallMs = performance.now() - initStart;
const detectorCpu = process.cpuUsage();
const detectorStart = performance.now();
inspector.inspectInjectionText("q=' OR 1=1 --", { sqli: true, xss: false });
const detectorWallMs = performance.now() - detectorStart;
const detectorDelta = process.cpuUsage(detectorCpu);

function percentile(values, fraction) {
  return values[Math.min(values.length - 1, Math.ceil(values.length * fraction) - 1)];
}

function measure(name, iterations, createCase) {
  for (let i = 0; i < 100; i++) createCase();
  globalThis.gc?.();
  const samples = [];
  const cpuStart = process.cpuUsage();
  for (let i = 0; i < iterations; i++) {
    const { request, bodyBytes } = createCase();
    const start = performance.now();
    const headerHit = inspector.inspectHeaders({ request });
    if (!headerHit) inspector.inspect({ request, bodyBytes });
    samples.push(performance.now() - start);
  }
  const cpu = process.cpuUsage(cpuStart);
  samples.sort((left, right) => left - right);
  return {
    name,
    iterations,
    p50WallMs: Number(percentile(samples, 0.5).toFixed(3)),
    p95WallMs: Number(percentile(samples, 0.95).toFixed(3)),
    meanCpuMs: Number(((cpu.user + cpu.system) / 1000 / iterations).toFixed(4)),
  };
}

const smallJson = new TextEncoder().encode(JSON.stringify({ account: "sample", action: "list", limit: 20 }));
const sqliUrl = "https://example.test/api/items?q=%27%20OR%201%3D1--";
const xssBody = new TextEncoder().encode(JSON.stringify({ query: "<img src=x onerror=alert(1)>" }));
const cases = [
  measure("get-url-headers", 2_000, () => ({ request: new Request("https://example.test/api/items?page=2") })),
  measure("small-json", 2_000, () => ({
    request: new Request("https://example.test/api/items", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: smallJson,
    }),
    bodyBytes: smallJson,
  })),
  measure("sqli-confirmed", 1_000, () => ({ request: new Request(sqliUrl) })),
  measure("xss-confirmed", 1_000, () => ({
    request: new Request("https://example.test/api/items", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: xssBody,
    }),
    bodyBytes: xssBody,
  })),
];

globalThis.gc?.();
const streamRequest = new Request("https://example.test/api/upload", {
  method: "POST",
  headers: { "content-type": "text/plain" },
});
const streamScanner = createRequestFeatureScannerForRequest(streamRequest, {
  inspectInjectionText: inspector.inspectInjectionText,
  stopOnHit: false,
});
const streamBytes = new Uint8Array(512 * 1024).fill(0x61);
const streamCpu = process.cpuUsage();
const streamStart = performance.now();
for (let offset = 0; offset < streamBytes.byteLength; offset += 16 * 1024)
  streamScanner.write(streamBytes.subarray(offset, offset + 16 * 1024));
const streamResult = streamScanner.finish();
const streamDelta = process.cpuUsage(streamCpu);

console.log(JSON.stringify({
  runtime: `Node ${process.version}`,
  engine: "selected-crs-signals",
  startup: {
    wallMs: Number(initWallMs.toFixed(3)),
    cpuMs: Number(((initDelta.user + initDelta.system) / 1000).toFixed(4)),
  },
  firstLibinjectionCall: {
    wallMs: Number(detectorWallMs.toFixed(3)),
    cpuMs: Number(((detectorDelta.user + detectorDelta.system) / 1000).toFixed(4)),
  },
  requestCases: cases,
  stream512KiB: {
    wallMs: Number((performance.now() - streamStart).toFixed(3)),
    cpuMs: Number(((streamDelta.user + streamDelta.system) / 1000).toFixed(4)),
    lexicalScanBytes: streamResult.lexicalScanBytes,
    deepScanChars: streamResult.deepScanChars,
    deepScanComplete: streamResult.completeDeepScan,
  },
}));
