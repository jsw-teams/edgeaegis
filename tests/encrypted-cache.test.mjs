import test from "node:test";
import assert from "node:assert/strict";
import { createEncryptedCache } from "../src/encrypted-cache.js";

const secret = "test-cache-encryption-key-for-unit-tests-32";

function memoryCache() {
  const entries = new Map();
  return {
    entries,
    async match(request) { return entries.get(request.url)?.clone() || null; },
    async put(request, response) { entries.set(request.url, response.clone()); },
    async delete(request) { return entries.delete(request.url); }
  };
}

test("encrypted cache hides response metadata and restores it on a deterministic hit", async () => {
  const store = memoryCache();
  const cache = createEncryptedCache(store, secret);
  const request = new Request("https://api.test/__dns_cache/v1/stable-key");
  const body = new Uint8Array([0, 1, 2, 3, 4, 5]);

  await cache.put(request, new Response(body, { headers: {
    "content-type": "application/dns-message",
    "cache-control": "public, max-age=60",
    "x-dns-source": "private-resolver",
    "x-dns-stored": "1730000000000",
    "x-dns-ttl": "60"
  } }));

  const stored = await store.match(request);
  assert.deepEqual([...stored.headers.keys()], ["cache-control"]);
  assert.equal(stored.headers.get("cache-control"), "public, max-age=60");
  const envelope = new Uint8Array(await stored.arrayBuffer());
  assert.deepEqual([...envelope.subarray(0, 4)], [0x45, 0x41, 0x43, 0x32]);
  assert.notDeepEqual(envelope.subarray(16), body);
  assert.equal(Buffer.from(envelope).includes(Buffer.from("private-resolver")), false);

  const hit = await cache.match(request);
  assert.deepEqual(new Uint8Array(await hit.arrayBuffer()), body);
  assert.equal(hit.headers.get("x-dns-source"), "private-resolver");
  assert.equal(hit.headers.get("x-dns-stored"), "1730000000000");
  assert.equal(hit.headers.get("x-dns-ttl"), "60");
});

test("legacy plaintext and tampered entries are purged and treated as misses", async () => {
  const store = memoryCache();
  const cache = createEncryptedCache(store, secret);
  const request = new Request("https://api.test/__dns_cache/v1/old-key");

  store.entries.set(request.url, new Response("plaintext", {
    headers: { "cache-control": "public, max-age=60", "x-dns-source": "alidns" }
  }));
  assert.equal(await cache.match(request), null);
  assert.equal(store.entries.has(request.url), false);

  await cache.put(request, new Response("answer", { headers: { "cache-control": "public, max-age=60" } }));
  const sealed = await store.match(request);
  store.entries.set(request.url, new Response(await sealed.arrayBuffer(), {
    headers: { "cache-control": "public, max-age=600" }
  }));
  assert.equal(await cache.match(request), null);
  assert.equal(store.entries.has(request.url), false);
});

test("encrypted cache refuses private or unbounded entries", async () => {
  const cache = createEncryptedCache(memoryCache(), secret);
  const request = new Request("https://api.test/__dns_cache/v1/private-key");
  await assert.rejects(cache.put(request, new Response("answer")), /bounded Cache-Control/);
  await assert.rejects(cache.put(request, new Response("answer", {
    headers: { "cache-control": "private, max-age=60" }
  })), /bounded Cache-Control/);
});
