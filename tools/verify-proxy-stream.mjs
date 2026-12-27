import assert from "node:assert/strict";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createProxyHandler } from "../src/proxy.js";
import { createRouter } from "../src/router.js";
import { createShield } from "../src/shield.js";

const target = "https://origin.test";
const endpoint = "https://a.test/resource";
const publicHeaders = { "cache-control": "public, max-age=30", "content-type": "text/plain" };
const encode = (text) => new TextEncoder().encode(text);

function route(proxy = {}, overrides = {}) {
  return createRouter([{ pattern: "/*", target, proxy, ...overrides }]).match("a.test", "/resource");
}

function send(proxy, selected, init, address = endpoint, context) {
  const request = new Request(address, init);
  return proxy(request, new URL(request.url), selected, undefined, context);
}

test("wildcard routes isolate public objects by scheme, host, port and query", async () => {
  const selected = route();
  let calls = 0;
  const proxy = createProxyHandler({
    fetchImpl: async () => new Response(String(++calls), { headers: publicHeaders }),
  });
  for (const address of [endpoint, "http://a.test/resource", "https://b.test/resource",
    "https://a.test:1234/resource", endpoint + "?a=1"]) {
    const response = await send(proxy, selected, {}, address);
    assert.equal(response.headers.get("x-edgeaegis-cache"), "MISS");
    await response.text();
  }
  assert.equal(await (await send(proxy, selected)).text(), "1");
  assert.equal(calls, 5);
});

test("neither route rewriting nor ambiguous metadata can make a sensitive response public", async () => {
  for (const [options, extra] of [
    [{ hideResponseHeaders: ["set-cookie"] }, { "set-cookie": "sid=xxx" }],
    [{ hideResponseHeaders: ["vary"] }, { vary: "accept-language" }],
    [{ responseHeaders: publicHeaders }, { "cache-control": "private, no-store" }],
    [{ requestHeaders: { authorization: "Bearer test" } }, {}],
    [{}, { "cache-control": "public, max-age=60, max-age=0" }],
    [{}, { "cache-control": "public, max-age=60, s-maxage=0" }],
    [{}, { "content-length": "100" }],
    [{}, { date: "Wed, 21 Oct 2015 07:28:00 GMT" }],
  ]) {
    const proxy = createProxyHandler({
      fetchImpl: async () => new Response("value", { headers: { ...publicHeaders, ...extra } }),
    });
    await (await send(proxy, route(options))).text();
    assert.equal(proxy.getStats().responseCache.stores, 0, JSON.stringify(extra));
  }
});

test("forwarding metadata comes only from trusted inputs", async () => {
  for (const forwardHeaders of [false, true]) {
    let forwarded;
    const proxy = createProxyHandler({
      fetchImpl: async (_, { headers }) => {
        forwarded = headers;
        return new Response(null, { status: 204 });
      },
    });
    const headers = {
      forwarded: "for=untrusted", "x-real-ip": "untrusted", "x-forwarded-for": "untrusted",
      "x-forwarded-host": "untrusted", "x-forwarded-port": "1", "cf-connecting-ip": "untrusted",
      "x-edgeaegis-request-id": "untrusted", "x-custom": "keep",
    };
    await send(proxy, route({ forwardHeaders }), { headers }, endpoint, { clientIp: "192.0.2.1" });
    assert.equal(forwarded.get("x-custom"), "keep");
    assert.equal(forwarded.get("x-forwarded-for"), forwardHeaders ? "192.0.2.1" : null);
    assert.equal(forwarded.get("x-forwarded-host"), forwardHeaders ? "a.test" : null);
    for (const key of ["forwarded", "cf-connecting-ip", "x-forwarded-port", "x-edgeaegis-request-id"])
      assert.equal(forwarded.has(key), false);
  }
});

test("public streams deliver the first chunk before EOF and retain an independent bounded copy", async () => {
  let source;
  const selected = route({ readTimeoutMs: 500 });
  const proxy = createProxyHandler({
    fetchImpl: async () => new Response(new ReadableStream({
      start(controller) {
        source = controller;
        source.enqueue(encode("first"));
      },
    }), { headers: publicHeaders }),
  });
  const response = await send(proxy, selected);
  const reader = response.body.getReader();
  const first = await reader.read();
  assert.equal(new TextDecoder().decode(first.value), "first");
  assert.equal(proxy.getStats().responseCache.entries, 0);
  first.value.fill(0);
  source.enqueue(encode("second"));
  source.close();
  await reader.read();
  assert.equal((await reader.read()).done, true);
  assert.equal(proxy.getStats().responseCache.entries, 1);
  assert.equal(await (await send(proxy, selected)).text(), "firstsecond");
  assert.equal(proxy.getStats().upstreamCapacity.active, 0);
});

test("successful writes invalidate both stored replicas and outstanding GET fills", async () => {
  const selected = route({}, { upstreams: ["https://replica.test"] });
  let value = "before";
  const proxy = createProxyHandler({
    fetchImpl: async (_, { method }) => {
      if (method === "PUT") {
        value = "after";
        return new Response(null, { status: 204 });
      }
      return new Response(value, { headers: publicHeaders });
    },
  });
  await (await send(proxy, selected)).text();
  const inFlight = await send(proxy, selected);
  await send(proxy, selected, { method: "PUT" });
  assert.equal(await inFlight.text(), "before");
  assert.equal(proxy.getStats().responseCache.entries, 0);
  assert.equal(await (await send(proxy, selected)).text(), "after");
});

test("queue cancellation and tighter shared-origin limits do not leak or oversubscribe slots", async () => {
  const proxy = createProxyHandler({ fetchImpl: async () => new Response("held") });
  const settings = { maxQueuedPerOrigin: 1, upstreamQueueWaitMs: 1000 };
  const loose = route({ ...settings, maxConcurrentPerOrigin: 2 });
  const strict = route({ ...settings, maxConcurrentPerOrigin: 1 });
  const first = await send(proxy, loose);
  const second = await send(proxy, loose);
  const abort = new AbortController();
  const waiting = send(proxy, strict, { signal: abort.signal });
  assert.equal(proxy.getStats().upstreamCapacity.queued, 1);
  assert.equal((await send(proxy, loose)).status, 503);
  abort.abort();
  assert.equal((await waiting).status, 400);
  const queued = send(proxy, loose);
  await first.body.cancel();
  assert.equal(proxy.getStats().upstreamCapacity.queued, 1);
  await second.body.cancel();
  assert.equal(await (await queued).text(), "held");
  assert.deepEqual(proxy.getStats().upstreamCapacity, { active: 0, queued: 0, gates: 1, rejected: 1 });
});

test("timeouts and client aborts release stalled upstream reads even when cancellation stalls", async () => {
  for (const clientAbort of [true, false]) {
    const abort = new AbortController();
    let cancelled = false;
    const proxy = createProxyHandler({
      failureThreshold: 1,
      fetchImpl: async () => new Response(new ReadableStream({
        cancel() { cancelled = true; return new Promise(() => {}); },
      }), { headers: publicHeaders }),
    });
    const selected = route({ readTimeoutMs: clientAbort ? 1000 : 15 });
    const response = await send(proxy, selected, { signal: abort.signal });
    const reading = response.text();
    if (clientAbort) abort.abort();
    await assert.rejects(reading, { name: clientAbort ? "AbortError" : "UpstreamTimeoutError" });
    assert.equal(cancelled, true);
    assert.equal(proxy.getStats().upstreamCapacity.active, 0);
    assert.equal(proxy.getStats().responseCache.entries, 0);
    const next = await send(proxy, selected);
    assert.equal(next.status, clientAbort ? 200 : 503);
    await next.body.cancel();
  }
});

test("cancelling a half-open probe allows the next probe without caching partial data", async () => {
  const selected = route();
  let calls = 0;
  const proxy = createProxyHandler({
    failureThreshold: 1, openDurationMs: 1,
    fetchImpl: async () => ++calls === 1
      ? new Response(null, { status: 598 })
      : new Response("ok", { headers: publicHeaders }),
  });
  assert.equal((await send(proxy, selected)).status, 503);
  await delay(5);
  await (await send(proxy, selected)).body.cancel();
  assert.equal(proxy.getStats().responseCache.entries, 0);
  assert.equal(await (await send(proxy, selected)).text(), "ok");
  assert.equal(calls, 3);
});

test("client upload limits do not trip the origin breaker", async () => {
  for (const requestBuffering of ["on", "off"]) {
    const selected = route({ requestBuffering }, { maxBodyBytes: 4 });
    const proxy = createProxyHandler({
      failureThreshold: 1,
      fetchImpl: async (_, { body }) => {
        if (body) await new Response(body).arrayBuffer();
        return new Response(null, { status: 204 });
      },
    });
    assert.equal((await send(proxy, selected, { method: "POST", body: "12345" })).status, 413);
    assert.equal((await send(proxy, selected)).status, 204);
    assert.equal(proxy.getStats().upstreamCapacity.active, 0);
  }
});

test("buffering respects byte limits across small chunks and releases stalled reads", async () => {
  const selected = route({ requestBuffering: "on", responseBuffering: "on",
    maxResponseBufferBytes: 1024, readTimeoutMs: 20, sendTimeoutMs: 20 });
  function chunks(count) {
    return new ReadableStream({
      pull(controller) {
        if (count-- > 0) controller.enqueue(encode("x"));
        else controller.close();
      },
    });
  }
  const proxy = createProxyHandler({
    fetchImpl: async (_, { body }) => new Response(body ? chunks(body.length) : new ReadableStream()),
  });
  const upload = (body) => send(proxy, selected, { method: "POST", body, duplex: "half" });
  assert.equal(await (await upload(chunks(1024))).text(), "x".repeat(1024));
  assert.equal((await upload(chunks(1025))).status, 502);
  assert.equal((await upload(new ReadableStream())).status, 504);
  assert.equal((await send(proxy, selected)).status, 504);
  assert.equal(proxy.getStats().upstreamCapacity.active, 0);
});

test("concurrent misses allow the first completed response to populate a bounded cache", async () => {
  const selected = route();
  const proxy = createProxyHandler({
    fetchImpl: async () => new Response("x".repeat(8192), { headers: publicHeaders }),
  });
  const one = await send(proxy, selected);
  const two = await send(proxy, selected);
  await one.arrayBuffer();
  assert.equal((await send(proxy, selected)).headers.get("x-edgeaegis-cache"), "HIT");
  await two.arrayBuffer();
  assert.equal(proxy.getStats().responseCache.stores, 1);
  for (let i = 0; i < 40; i++) await (await send(proxy, selected, {}, endpoint + "?q=" + i)).arrayBuffer();
  const stats = proxy.getStats().responseCache;
  assert.equal(stats.entries, 32);
  assert.equal(stats.bytes, stats.maxBytes);
});

test("shield preserves overload hints while replacing upstream error bodies", async () => {
  const shield = createShield({
    waf: { enabled: false }, rateLimit: { enabled: false },
    routes: [{ pattern: "/*", target }],
  }, { fetchImpl: async () => new Response("internal details", { status: 599 }) });
  const response = await shield.handle(new Request(endpoint), { clientIp: "192.0.2.1" });
  assert.equal(response.status, 503);
  assert.equal(response.headers.get("retry-after"), "1");
  assert.equal(response.headers.get("x-edgeaegis-upstream-status"), "599");
  assert.doesNotMatch(await response.text(), /internal details/);
  assert.equal(shield.getStats().proxy.upstreamCapacity.active, 0);
});
