import test from "node:test";
import assert from "node:assert/strict";
import { createFunctionRegistry, createLazyFunctionModules, preloadFunctionModules } from "../src/function-registry.js";
import { createShield } from "../src/shield.js";
import { generateTransactionUuid } from "../scr/seclang/index.js";

const inspector = { inspect: () => null, inspectResponse: () => null };

test("SecLang transaction IDs use secure UUID sources without mutating platform crypto", () => {
  const randomUUID = () => { throw new Error("the unified path must use getRandomValues"); };
  const fixedRandom = Object.freeze({
    randomUUID,
    getRandomValues: (bytes) => bytes.fill(255),
  });
  assert.equal(generateTransactionUuid(fixedRandom), "ffffffff-ffff-4fff-bfff-ffffffffffff");
  assert.equal(fixedRandom.randomUUID, randomUUID);
  assert.throws(() => generateTransactionUuid(Object.freeze({})), /cryptographically secure random source/);
});

test("function dispatch uses only static own registry entries", async () => {
  assert.throws(() => createFunctionRegistry({ "not safe": () => new Response() }), /invalid function module/);
  const inherited = Object.create({ toString() { return new Response("unsafe"); } });
  assert.deepEqual(Object.keys(createFunctionRegistry(inherited)), []);
  const shield = createShield({
    routes: [{ pattern: "/invoke", target: "function:constructor" }],
    rateLimit: { enabled: false },
    waf: { engine: "crs" },
  }, { functions: createFunctionRegistry({}) , wafInspector: inspector });
  const response = await shield.handle(new Request("https://unit.example/invoke"));
  assert.equal(response.status, 500);
  assert.match(await response.text(), /function_not_found/);
  assert.throws(() => createShield({ routes: [{ pattern: "/", target: "function:bad name" }] }), /invalid function name/);
});

test("lazy function plugins load only on their route and isolate module failures", async () => {
  let loads = 0;
  const plugin = createLazyFunctionModules(async () => {
    loads++;
    if (loads === 1) throw new Error("private plugin loader detail");
    return {
      dquery: async () => Response.json({ service: "dquery" }),
      dqueryStats: async () => { throw new Error("private plugin request detail"); },
    };
  }, ["dquery", "dqueryStats"]);
  const shield = createShield({
    routes: [
      { pattern: "/health", target: "function:health" },
      { pattern: "/connect/dquery", target: "function:dquery" },
      { pattern: "/connect/stats", target: "function:dqueryStats" },
    ],
    rateLimit: { enabled: false },
    waf: { engine: "crs" },
  }, {
    functions: createFunctionRegistry({
      health: async () => Response.json({ status: "ok" }),
      ...plugin,
    }),
    wafInspector: inspector,
  });

  assert.deepEqual(await (await shield.handle(new Request("https://unit.example/health"))).json(), { status: "ok" });
  assert.equal(loads, 0, "unrelated routes must not load a plugin");
  const failed = await shield.handle(new Request("https://unit.example/connect/dquery"));
  assert.equal(failed.status, 503);
  assert.equal(failed.headers.get("cache-control"), "no-store");
  assert.deepEqual(await failed.json(), { error: "upstream_error" });
  assert.equal(loads, 1);

  assert.deepEqual(await (await shield.handle(new Request("https://unit.example/health"))).json(), { status: "ok" });
  assert.deepEqual(await (await shield.handle(new Request("https://unit.example/connect/dquery"))).json(), { service: "dquery" });
  const failedHandler = await shield.handle(new Request("https://unit.example/connect/stats"));
  assert.equal(failedHandler.status, 503);
  assert.deepEqual(await failedHandler.json(), { error: "upstream_error" });
  assert.deepEqual(await (await shield.handle(new Request("https://unit.example/connect/dquery"))).json(), { service: "dquery" });
  assert.equal(loads, 2, "a successful plugin module is shared by its handlers");
});

test("plugin module preload never invokes handlers and keeps a broken plugin isolated", async () => {
  let loads = 0;
  let calls = 0;
  const plugin = createLazyFunctionModules(async () => {
    loads++;
    return { dquery: async () => { calls++; return Response.json({ ok: true }); } };
  }, ["dquery"]);
  assert.equal(await preloadFunctionModules(plugin), true);
  assert.equal(loads, 1);
  assert.equal(calls, 0);
  assert.equal((await plugin.dquery()).status, 200);
  assert.equal(calls, 1);

  const broken = createLazyFunctionModules(async () => { throw new Error("private load error"); }, ["dquery"]);
  assert.equal(await preloadFunctionModules(broken), false);
  assert.equal((await broken.dquery()).status, 503);
});

test("function execution receives only route-granted bindings and capabilities", async () => {
  let context, firstEnvironment;
  const shield = createShield({
    routes: [{
      pattern: "/query",
      target: "function:dquery",
      functionBindings: ["DB"],
      functionCapabilities: ["waitUntil"],
    }],
    rateLimit: { enabled: false },
    waf: { engine: "crs" },
  }, {
    functions: createFunctionRegistry({ dquery: (_request, value) => {
      context = value;
      firstEnvironment ??= value.env;
      value.waitUntil(Promise.resolve());
      return Response.json({
        hasDb: Boolean(value.env.DB),
        hasSecret: Object.hasOwn(value.env, "SECRET"),
        hasSafeContext: Object.keys(value.ctx || {}).join(",") === "waitUntil",
        hasContextEnvironment: Object.hasOwn(value.ctx || {}, "env"),
      });
    } }),
    wafInspector: inspector,
  });
  const waitUntilCalls = [];
  const platformEnv = Object.assign(Object.create({ DB: { query() {} } }), { SECRET: "not passed" });
  const response = await shield.handle(new Request("https://unit.example/query"), {
    env: platformEnv,
    ctx: { waitUntil(task) { waitUntilCalls.push(task); } },
  });
  assert.deepEqual(await response.json(), {
    hasDb: true,
    hasSecret: false,
    hasSafeContext: true,
    hasContextEnvironment: false,
  });
  assert.equal(Object.isFrozen(context), true);
  assert.equal(Object.isFrozen(context.env), true);
  assert.equal(typeof context.waitUntil, "function");
  assert.equal(Object.isFrozen(context.ctx), true);
  assert.equal(waitUntilCalls.length, 1);
  await shield.handle(new Request("https://unit.example/query"), { env: platformEnv, ctx: { waitUntil() {} } });
  assert.equal(context.env, firstEnvironment, "the same platform binding projection is reused by route");
  assert.throws(() => createShield({ routes: [{
    pattern: "/proxy", target: "https://origin.example", functionBindings: ["DB"],
  }] }), /require a function target/);
});

test("business function wall time is recorded in bounded millisecond buckets", async () => {
  const shield = createShield({
    routes: [
      { pattern: "/ok", target: "function:ok" },
      { pattern: "/fail", target: "function:fail" },
    ],
    rateLimit: { enabled: false },
    waf: { engine: "crs" },
  }, {
    functions: createFunctionRegistry({
      ok: async () => Response.json({ ok: true }),
      fail: async () => { throw new Error("private handler detail"); },
    }),
    wafInspector: inspector,
  });

  assert.equal((await shield.handle(new Request("https://unit.example/ok"))).status, 200);
  assert.equal((await shield.handle(new Request("https://unit.example/fail"))).status, 500);
  const runtime = shield.getStats().functionRuntime;
  assert.equal(runtime.calls, 2);
  assert.equal(runtime.failures, 1);
  assert.ok(runtime.meanMs >= 0);
  assert.ok(runtime.maxMs >= 0);
  assert.ok(["<=0.1ms", "<=0.5ms", "<=1ms", "<=5ms", ">5ms"].includes(runtime.p95Bucket));
  assert.ok(runtime.p95UpperBoundMs === null || [0.1, 0.5, 1, 5].includes(runtime.p95UpperBoundMs));
  assert.equal(runtime.buckets.reduce((total, value) => total + value, 0), 2);
});
