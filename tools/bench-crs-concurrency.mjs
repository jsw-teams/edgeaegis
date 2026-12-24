import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { performance } from "node:perf_hooks";

const [totalText = "20000", concurrencyText = "128"] = process.argv.slice(2);
const total = Number(totalText);
const concurrency = Number(concurrencyText);
assert(Number.isSafeInteger(total) && total >= 1 && total <= 1_000_000);
assert(Number.isSafeInteger(concurrency) && concurrency >= 1 && concurrency <= 4096);
const root = process.env.EDGEAEGIS_BENCH_ROOT
  ? pathToFileURL(resolve(process.env.EDGEAEGIS_BENCH_ROOT) + sep)
  : new URL("../", import.meta.url);
const read = (path) => readFile(new URL(path, root));
const [{ createCrsWaf: createInspector }, bundleBytes, pcre2Bytes, injectionBytes] = await Promise.all([
  import(new URL("src/crs-engine.js", root)),
  read("rules/seclang-bundle.json"),
  read("scr/seclang/vendor/pcre2.wasm"),
  read("scr/seclang/vendor/libinjection.wasm"),
]);
const [pcre2Module, injectionModule] = await Promise.all([
  WebAssembly.compile(pcre2Bytes),
  WebAssembly.compile(injectionBytes),
]);
const inspector = await createInspector(JSON.parse(bundleBytes), { pcre2Module, injectionModule });
assert(inspector.stats.sourceRules >= 700, "the benchmark must run the complete upstream CRS corpus");
const url = "https://api.test/health";
let nextId = 0;
const durations = [];
async function one() {
  const started = performance.now();
  const request = new Request(`${url}?n=${nextId++}`, {
    headers: { accept: "application/json" },
  });
  const requestHit = inspector.inspect({ request, clientIp: "192.0.2.4", inspectBody: true });
  if (requestHit) throw new Error(`Benign request was blocked by ${requestHit.rule?.id}`);
  const responseHit = await inspector.inspectResponse({
    request,
    response: Response.json({ ok: true }),
  });
  if (responseHit) throw new Error(`Benign response was blocked by ${responseHit.rule?.id}`);
  return performance.now() - started;
}

for (let index = 0; index < concurrency * 2; index += concurrency)
  await Promise.all(Array.from({ length: Math.min(concurrency, concurrency * 2 - index) }, one));

const started = performance.now();
const cpuStarted = process.cpuUsage();
for (let completed = 0; completed < total; completed += concurrency) {
  const count = Math.min(concurrency, total - completed);
  durations.push(...await Promise.all(Array.from({ length: count }, one)));
}
const cpu = process.cpuUsage(cpuStarted);
const cpuMs = (cpu.user + cpu.system) / 1000;
const wallMs = performance.now() - started;
const sorted = durations.sort((a, b) => a - b);
const quantile = (q) => +sorted[Math.max(0, Math.ceil(sorted.length * q) - 1)].toFixed(3);
inspector.dispose();
console.log(JSON.stringify({
  upstream: JSON.parse(bundleBytes).upstreams?.[0]?.ref,
  sourceRules: inspector.stats.sourceRules,
  totalRequests: total,
  concurrency,
  wallMs: +wallMs.toFixed(2),
  requestsPerSecond: +(total * 1000 / wallMs).toFixed(1),
  cpuMsPerRequest: +(cpuMs / total).toFixed(4),
  requestWallP50Ms: quantile(0.5),
  requestWallP95Ms: quantile(0.95),
  allPassed: true,
}));
