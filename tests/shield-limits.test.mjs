import test from "node:test";
import assert from "node:assert/strict";
import { createShield } from "../src/shield.js";

const jsonPost = (path, body, extraHeaders = {}) => new Request(`https://site.example${path}`, {
  method: "POST",
  headers: { "content-type": "application/json", ...extraHeaders },
  body,
});

const echoConfig = (limits = {}) => ({
  rateLimit: { enabled: false },
  limits,
  routes: [{ pattern: "/echo", target: "function:echo", methods: ["POST"] }],
});

test("enforces streamed body and normalized header-count limits", async () => {
  const shield = createShield(echoConfig({ maxBodyBytes: 4, maxHeadersCount: 8 }), {
    functions: { echo: async () => new Response("unexpected") },
  });

  const tooLarge = await shield.handle(jsonPost("/echo", "12345"));
  assert.equal(tooLarge.status, 413);
  assert.deepEqual(await tooLarge.json(), { error: "payload_too_large" });
  const tooLargeHtml = await shield.handle(jsonPost("/echo", "12345", { accept: "text/html" }));
  assert.equal(tooLargeHtml.status, 413);
  assert.match(tooLargeHtml.headers.get("content-type"), /text\/html/);
  assert.match(await tooLargeHtml.text(), /HTTP 413/);
  assert.equal(tooLargeHtml.headers.get("cache-control"), "no-store");

  const headers = new Headers();
  for (let index = 0; index < 9; index += 1) headers.set(`x-probe-${index}`, "1");
  const tooManyHeaders = await shield.handle(new Request("https://site.example/echo", {
    method: "POST",
    headers,
    body: "{}",
  }));
  assert.equal(tooManyHeaders.status, 431);
  assert.deepEqual(await tooManyHeaders.json(), { error: "too_many_headers" });
  const tooManyHeadersHtml = await shield.handle(new Request("https://site.example/echo", {
    method: "POST",
    headers: new Headers([...headers, ["accept", "text/html"]]),
    body: "{}",
  }));
  assert.equal(tooManyHeadersHtml.status, 431);
  assert.match(tooManyHeadersHtml.headers.get("content-type"), /text\/html/);
  assert.match(await tooManyHeadersHtml.text(), /HTTP 431/);
  assert.equal(shield.getStats().activeRequests, 0);
  assert.equal(shield.getStats().bufferedBodyBytes, 0);
});

test("does not hold the request slot while a rejected body stream is cancelling", async () => {
  const shield = createShield(echoConfig({ maxBodyBytes: 4, maxBufferedBodyBytes: 1024 }), {
    functions: { echo: async () => new Response("unexpected") },
  });
  const body = new ReadableStream({
    start(controller) { controller.enqueue(new TextEncoder().encode("oversized")); },
    cancel() { return new Promise(() => {}); },
  });
  const request = new Request("https://site.example/echo", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body,
    duplex: "half",
  });
  let timer;
  const response = await Promise.race([
    shield.handle(request),
    new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("body cancellation stalled the request")), 250); }),
  ]).finally(() => clearTimeout(timer));

  assert.equal(response.status, 413);
  assert.equal(shield.getStats().activeRequests, 0);
  assert.equal(shield.getStats().bufferedBodyBytes, 0);
});

test("rebuilds function requests with the buffered body and releases reservation after completion", async () => {
  let observed;
  const body = "x".repeat(400);
  const shield = createShield(echoConfig({ maxBodyBytes: 1024, maxBufferedBodyBytes: 1024 }), {
    functions: {
      echo: async (request) => {
        observed = {
          url: request.url,
          method: request.method,
          contentType: request.headers.get("content-type"),
          marker: request.headers.get("x-marker"),
          body: await request.text(),
        };
        return Response.json(observed);
      },
    },
  });

  const response = await shield.handle(jsonPost("/echo", body, { "x-marker": "kept" }));
  assert.equal(response.status, 200);
  const payload = await response.json();
  assert.deepEqual(payload, {
    url: "https://site.example/echo",
    method: "POST",
    contentType: "application/json",
    marker: "kept",
    body,
  });
  assert.deepEqual(observed, payload);
  assert.equal(shield.getStats().activeRequests, 0);
  assert.equal(shield.getStats().bufferedBodyBytes, 0);
});

test("bounds aggregate buffered bodies and releases memory when a function throws", async () => {
  let enterFunction;
  let unblock;
  const entered = new Promise((resolve) => { enterFunction = resolve; });
  const gate = new Promise((resolve) => { unblock = resolve; });
  const body = "x".repeat(400);
  const shield = createShield({
    ...echoConfig({ maxBodyBytes: 1024, maxBufferedBodyBytes: 1024, maxConcurrentRequests: 4 }),
    routes: [
      { pattern: "/hold", target: "function:hold", methods: ["POST"] },
      { pattern: "/fail", target: "function:fail", methods: ["POST"] },
    ],
  }, {
    functions: {
      hold: async (request) => {
        await request.text();
        enterFunction();
        await gate;
        return new Response("released");
      },
      fail: async () => { throw new Error("private diagnostic"); },
    },
  });

  const pending = shield.handle(jsonPost("/hold", body));
  await entered;
  assert.equal(shield.getStats().bufferedBodyBytes, 400);

  const overBudget = await shield.handle(jsonPost("/hold", body, { accept: "text/html" }));
  assert.equal(overBudget.status, 503);
  assert.equal(overBudget.headers.get("retry-after"), "1");
  assert.match(await overBudget.text(), /body_buffer_capacity/);
  assert.equal(shield.getStats().bufferedBodyBytes, 400);

  unblock();
  assert.equal((await pending).status, 200);
  assert.equal(shield.getStats().bufferedBodyBytes, 0);

  const failed = await shield.handle(jsonPost("/fail", body));
  assert.equal(failed.status, 500);
  assert.equal(shield.getStats().bufferedBodyBytes, 0);
  assert.equal(shield.getStats().activeRequests, 0);
});

test("returns a static retryable 503 when response inspection reports buffer pressure", async () => {
  const shield = createShield({
    ...echoConfig(),
    waf: { engine: "crs", enabled: true, mode: "block" },
    limits: { maxBufferedBodyBytes: 1024 },
    routes: [{ pattern: "/origin", target: "https://origin.example", methods: ["GET"] }],
    errorPages: {
      "5xx": "<!doctype html><html><body><p>Failure {{status}}: {{errorCode}}</p></body></html>",
    },
  }, {
    wafInspector: {
      inspect: () => null,
      inspectResponse: async ({ tryReserveBuffer, releaseBuffer }) => {
        assert.equal(tryReserveBuffer(1024), true);
        assert.equal(tryReserveBuffer(1), false);
        releaseBuffer(1024);
        return { error: "response_buffer_capacity" };
      },
    },
    fetch: async () => new Response("origin body"),
  });

  const response = await shield.handle(new Request("https://site.example/origin", {
    headers: { accept: "text/html" },
  }));
  assert.equal(response.status, 503);
  assert.equal(response.headers.get("retry-after"), "1");
  assert.match(await response.text(), /Failure 503: response_buffer_capacity/);
  assert.equal(shield.getStats().rejectedOverload, 1);
  assert.equal(shield.getStats().bufferedBodyBytes, 0);
});
