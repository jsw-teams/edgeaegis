import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
if (!globalThis.crypto) globalThis.crypto = webcrypto;
import { createEncryptedCache } from "../src/encrypted-cache.js";

const secret = "test-cache-encryption-key-for-unit-tests-32";

function memoryCache() {
  const entries = new Map();
  return {
    entries,
    async match(request) { return entries.get(request.url)?.clone() || null; },
    async put(request, response) { entries.set(request.url, response.clone()); },
    async delete(request) { return entries.delete(request.url); },
  };
}

test("encrypted cache hides response metadata and keeps deterministic cache hits", async () => {
  const store = memoryCache();
  const cache = createEncryptedCache(store, secret);
  const request = new Request("https://api.test/__dns_cache/v1/stable-key");
  const body = new Uint8Array([0, 1, 2, 3, 4, 5]);
  await cache.put(request, new Response(body, { headers: {
    "content-type": "application/dns-message",
    "cache-control": "public, max-age=60",
    "x-dns-source": "private-resolver",
    "x-dns-ttl": "60",
  } }));

  const stored = await store.match(request);
  assert.deepEqual([...stored.headers.keys()], ["cache-control"]);
  const envelope = new Uint8Array(await stored.arrayBuffer());
  assert.deepEqual([...envelope.subarray(0, 4)], [0x45, 0x41, 0x43, 0x32]);
  assert.equal(Buffer.from(envelope).includes(Buffer.from("private-resolver")), false);

  const hit = await cache.match(request);
  assert.deepEqual(new Uint8Array(await hit.arrayBuffer()), body);
  assert.equal(hit.headers.get("x-dns-source"), "private-resolver");
  assert.equal(hit.headers.get("x-dns-ttl"), "60");
});

test("encrypted cache rejects altered expiry and legacy plaintext entries", async () => {
  const store = memoryCache();
  const cache = createEncryptedCache(store, secret);
  const request = new Request("https://api.test/__dns_cache/v1/another-key");
  await cache.put(request, new Response("answer", { headers: { "cache-control": "public, max-age=60" } }));
  const sealed = await store.match(request);
  store.entries.set(request.url, new Response(await sealed.arrayBuffer(), {
    headers: { "cache-control": "public, max-age=600" },
  }));
  assert.equal(await cache.match(request), null);
  assert.equal(store.entries.has(request.url), false);

  store.entries.set(request.url, new Response("plaintext", { headers: { "cache-control": "public, max-age=60" } }));
  assert.equal(await cache.match(request), null);
  assert.equal(store.entries.has(request.url), false);
});

test("encrypted cache rejects unbounded, private, and cookie-bearing responses", async () => {
  const cache = createEncryptedCache(memoryCache(), secret);
  const request = new Request("https://api.test/__dns_cache/v1/no-store");
  await assert.rejects(cache.put(request, new Response("answer")), /bounded Cache-Control/);
  await assert.rejects(cache.put(request, new Response("answer", {
    headers: { "cache-control": "private, max-age=60" },
  })), /bounded Cache-Control/);
  await assert.rejects(cache.put(request, new Response("answer", {
    headers: { "cache-control": "public, max-age=60", "set-cookie": "user=1" },
  })), /cookie-free/);
  await assert.rejects(cache.put(request, new Response(new Uint8Array(16 * 1024 * 1024 + 1), {
    headers: { "cache-control": "public, max-age=60" },
  })), /limited to 16777216 bytes/);
});
