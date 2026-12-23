import test from "node:test";
import assert from "node:assert/strict";
import { createFunctionRegistry } from "../src/function-registry.js";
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
