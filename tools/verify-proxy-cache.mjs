import assert from "node:assert/strict";
import { createProxyHandler } from "../src/proxy.js";

const route = {
  target: "https://origin.example.test",
  proxy: {
    removeRequestHeaders: [],
    requestHeaders: {},
    forwardHeaders: false,
    preserveHost: false,
    nextUpstream: { tries: 1, retryNonIdempotent: false, statuses: [] },
    connectTimeoutMs: 1000,
    sendTimeoutMs: 1000,
    readTimeoutMs: 1000,
    requestBuffering: "off",
    responseBuffering: "off",
    maxResponseBufferBytes: 1024 * 1024,
    responseHeaders: {},
    hideResponseHeaders: [],
    redirect: "off",
  },
};

let upstreamCalls = 0;
const proxy = createProxyHandler({
  fetchImpl: async () => {
    upstreamCalls++;
    return new Response('{"ok":true}', {
      headers: { "content-type": "application/json", "cache-control": "public, max-age=60" },
    });
  },
});

const send = (headers = {}) => proxy(
  new Request("https://api.example.test/public?b=2&a=1", { headers }),
  new URL("https://api.example.test/public?b=2&a=1"),
  route,
  undefined,
);

const first = await send();
assert.equal(first.status, 200);
assert.equal(first.headers.get("x-edgeaegis-cache"), "MISS");
await first.arrayBuffer();
const hit = await send();
assert.equal(hit.status, 200);
assert.equal(hit.headers.get("x-edgeaegis-cache"), "HIT");
assert.equal(hit.headers.get("cache-status"), "EdgeAegis; hit");
assert.equal((await hit.text()), '{"ok":true}');
assert.equal(upstreamCalls, 1, "public small JSON GET responses should reuse the bounded isolate cache");
assert.deepEqual(proxy.getStats().responseCache, {
  lookups: 2, hits: 1, misses: 1, stores: 1, entries: 1, bytes: 11, maxBytes: 256 * 1024,
});

for (const headers of [
  { cookie: "session=x" },
  { authorization: "Bearer x" },
  { "x-api-key": "test" },
  { connection: "upgrade", upgrade: "websocket" },
  { vary: "accept-language" },
  { "if-match": '"v1"' },
  { "if-none-match": '"v1"' },
  { "if-modified-since": "Wed, 21 Oct 2015 07:28:00 GMT" },
  { "if-unmodified-since": "Wed, 21 Oct 2015 07:28:00 GMT" },
  { "if-range": '"v1"' },
  { range: "bytes=0-5" },
  { "cache-control": "no-store" },
  { "cache-control": 'max-age="0"' },
  { pragma: "no-cache" },
]) {
  const response = await send(headers);
  await response.arrayBuffer();
}
assert.equal(upstreamCalls, 15, "credentialed, varied, conditional, range and bypass requests must not hit cache");

const largeProxy = createProxyHandler({
  fetchImpl: async () => new Response("x".repeat(8 * 1024 + 1), {
    headers: { "content-type": "text/plain", "cache-control": "public, max-age=30" },
  }),
});
const large = await largeProxy(
  new Request("https://api.example.test/large"),
  new URL("https://api.example.test/large"),
  route,
  undefined,
);
await large.arrayBuffer();
assert.equal(largeProxy.getStats().responseCache.entries, 0, "objects over 8 KiB must not enter Worker heap cache");

console.log(JSON.stringify({ publicSmallGetCached: true, sensitiveAndConditionalBypass: true, largeObjectSkipped: true }));
