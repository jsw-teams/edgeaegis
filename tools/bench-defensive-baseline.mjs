
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";
import { resolve, sep } from "node:path";

const fixture = "https://api.test";
const ip = "192.0.2.4";
const bodyTypes = {
  json: ["application/json", JSON.stringify({ title: "Notebook", units: 2, label: "stationery" })],
  form: ["application/x-www-form-urlencoded", "title=Notebook&units=2&label=stationery"],
};
const cases = ["get", "json", "form"];
const quantile = (data, q) => {
  assert(data.length);
  const sorted = [...data].sort((a, b) => a - b);
  return +sorted[Math.max(0, Math.ceil(sorted.length * q) - 1)].toFixed(3);
};
const summary = samples => ({ samples: samples.length, median: quantile(samples, .50), p95: quantile(samples, .95) });
function point() { return { wall: performance.now(), cpu: process.cpuUsage() }; }
function elapsed(start) {
  const cpu = process.cpuUsage(start.cpu);
  return { wallMs: performance.now() - start.wall, cpuMs: (cpu.user + cpu.system) / 1000 };
}
async function main(which, perBatch, batches) {
  const cold = {};
  const root = process.env.EDGEAEGIS_BENCH_ROOT
    ? pathToFileURL(resolve(process.env.EDGEAEGIS_BENCH_ROOT) + sep)
    : new URL("../", import.meta.url);
  const read = relative => readFile(new URL(relative, root));
  let t = point();
  const [{ createShield }, { createCrsWaf }, loaded, manifest] = await Promise.all([
    import(new URL("src/shield.js", root)),
    import(new URL("src/crs-engine.js", root)),
    Promise.all(["rules/seclang-bundle.json", "scr/seclang/vendor/pcre2.wasm", "scr/seclang/vendor/libinjection.wasm"].map(read)),
    read("package.json"),
  ]);
  const [bundleJson, pcre2, injection] = loaded;
  const engineVersion = JSON.parse(manifest).version;
  const bundle = JSON.parse(bundleJson);
  cold.modulesReadAndParse = elapsed(t);
  t = point();
  const [pcre2Module, injectionModule] = await Promise.all([WebAssembly.compile(pcre2), WebAssembly.compile(injection)]);
  cold.wasmCompile = elapsed(t);
  t = point();
  const inspector = await createCrsWaf(bundle, { pcre2Module, injectionModule, bundleVerifiedAtBuild: true });
  cold.crsInitialize = elapsed(t);
  t = point();
  const secondInspector = await createCrsWaf(bundle, { pcre2Module, injectionModule, bundleVerifiedAtBuild: true });
  cold.secondCrsInitialize = elapsed(t);
  secondInspector.dispose();
  const inventory = {
    format: bundle.format,
    files: Object.keys(bundle.files).length,
    astStatements: bundle.ast.length,
    sourceRules: inspector.stats.sourceRules,
    executableRoots: inspector.stats.executableRules,
    upstream: bundle.upstreams[0]?.ref,
  };
  assert(inventory.sourceRules >= 700 && inventory.executableRoots >= 600);

  const route = {
    publicHosts: ["api.test"],
    // This is a single trusted local fixture. Do not measure repeated-request bans.
    rateLimit: { enabled: false },
    waf: { engine: "crs", enabled: true, mode: "block", inspectBody: true },
    routes: [{ pattern: "api.test/inventory", target: "function:upstreamFixture", methods: ["GET", "POST"] }],
  };
  let handled = 0;
  const l2Mode = process.env.EDGEAEGIS_BENCH_L2 || "off";
  let adaptiveProtection, reviewedProtection;
  if (l2Mode !== "off") {
    const {createAdaptiveProtection}=await import(new URL("src/adaptive-protection.js", root));
    adaptiveProtection=createAdaptiveProtection({routes:["inventory"]});
    if (l2Mode==="enforce") {
      const {createReviewedProtection}=await import(new URL("src/reviewed-protection.js", root));
      reviewedProtection=createReviewedProtection();
    }
    route.routes[0].adaptiveId="inventory";
  }
  const now=Date.now();
  const env={EDGEAEGIS_L2_POLICY:JSON.stringify({version:1,issuedAt:now,expiresAt:now+60_000,
    policies:[{routeId:"inventory",burst:500,refillPerSec:500,evidenceId:"benign-benchmark"}]})};
  const app = createShield(route, {
    adaptiveProtection,reviewedProtection,
    wafInspector: inspector,
    functions: {
      upstreamFixture: async request => {
        handled++;
        assert.equal(new URL(request.url).pathname, "/inventory");
        if (request.method === "POST") {
          const parsed = request.headers.get("content-type") === bodyTypes.json[0]
            ? await request.json() : Object.fromEntries(new URLSearchParams(await request.text()));
          assert.equal(parsed.title, "Notebook");
          assert.equal(+parsed.units, 2);
          assert.equal(parsed.label, "stationery");
        } else assert.equal(new URL(request.url).searchParams.get("category"), "stationery");
        return Response.json({ label: "stationery", units: 2, ok: true }, { status: 200 });
      },
    },
  });
  async function one(kind) {
    const type = bodyTypes[kind];
    const request = new Request(fixture + "/inventory" + (type ? "" : "?category=stationery"), {
      method: type ? "POST" : "GET",
      headers: { accept: "application/json", ...(type ? { "content-type": type[0] } : {}) },
      ...(type ? { body: type[1] } : {}),
    });
    const answer = await app.handle(request, { clientIp: ip, env });
    if (answer.status !== 200) throw new Error("Unexpected fixture status " + answer.status + ": " + await answer.text());
    assert.equal(answer.headers.get("content-type"), "application/json");
    assert.deepEqual(await answer.json(), { label: "stationery", units: 2, ok: true });
  }
  t = point();
  await one(which);
  cold.firstRequest = elapsed(t);
  for (let i = 0; i < 12; i++) await one(which);
  const wall = [];
  const cpuBatchMean = [];
  for (let i = 0; i < batches; i++) {
    const start = point();
    for (let j = 0; j < perBatch; j++) {
      const before = performance.now();
      await one(which);
      wall.push(performance.now() - before);
    }
    cpuBatchMean.push(elapsed(start).cpuMs / perBatch);
  }
  assert.equal(handled, 13 + perBatch * batches);
  inspector.dispose();
  return { case: which, engineVersion, cold, inventory, warm: { wall, cpuBatchMean }, requests: handled };
}

const [mode = "all", countText = "5", perBatchText = "40", batchesText = "5"] = process.argv.slice(2);
const [samples, perBatch, batches] = [countText, perBatchText, batchesText].map(Number);
assert(Number.isSafeInteger(samples) && samples >= 1 && samples <= 20);
assert(Number.isSafeInteger(perBatch) && perBatch >= 1 && perBatch <= 300);
assert(Number.isSafeInteger(batches) && batches >= 1 && batches <= 25);
if (cases.includes(mode)) {
  console.log(JSON.stringify(await main(mode, perBatch, batches)));
} else {
  assert.equal(mode, "all");
  const root = fileURLToPath(import.meta.url);
  const reports = {};
  let inventory;
  let engineVersion;
  for (const kind of cases) {
    const result = [];
    for (let i = 0; i < samples; i++) {
      const child = spawnSync(process.execPath, [root, kind, String(samples), String(perBatch), String(batches)], { encoding: "utf8" });
      if (child.status !== 0) throw new Error("Benchmark process failed: " + child.stderr);
      result.push(JSON.parse(child.stdout));
    }
    const cold = Object.fromEntries(
      Object.keys(result[0].cold).map(stage => [stage, {
        wallMs: summary(result.map(r => r.cold[stage].wallMs)),
        cpuMs: summary(result.map(r => r.cold[stage].cpuMs)),
      }])
    );
    inventory ??= result[0].inventory;
    engineVersion ??= result[0].engineVersion;
    for (const run of result) assert.deepEqual(run.inventory, inventory);
    reports[kind] = {
      cold,
      warm: {
        wallMsPerRequest: summary(result.flatMap(r => r.warm.wall)),
        cpuMsPerRequestBatchMean: summary(result.flatMap(r => r.warm.cpuBatchMean)),
      }
    };
  }
  console.log(JSON.stringify({ node: process.version, platform: process.platform, l2Mode: process.env.EDGEAEGIS_BENCH_L2 || "off", engineVersion, inventory, reports }, null, 2));
}
