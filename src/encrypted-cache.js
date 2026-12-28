const encoder = new TextEncoder();
const decoder = new TextDecoder();
const magic = Uint8Array.of(0x45, 0x41, 0x43, 0x32); // EAC2
const nonceLength = 12;
const MAX_BODY_BYTES = 16 * 1024 * 1024;
const MAX_ENVELOPE_BYTES = MAX_BODY_BYTES + 64 * 1024;

function importEncryptionKey(secret) {
  if (typeof secret !== "string" || encoder.encode(secret).byteLength < 32)
    throw new TypeError("Encrypted cache keys must contain at least 32 UTF-8 bytes");
  return crypto.subtle.digest("SHA-256", encoder.encode(secret))
    .then((material) => crypto.subtle.importKey("raw", material, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]));
}

function cacheControl(headers) {
  const value = headers.get("cache-control") || "";
  if (!/(?:^|,)\s*(?:s-maxage|max-age)\s*=\s*\d+\b/i.test(value) ||
      /(?:^|,)\s*(?:no-store|private)\b/i.test(value)) {
    throw new TypeError("Encrypted cache requires a public, bounded Cache-Control lifetime");
  }
  return value;
}

function additionalData(request, status, lifetime) {
  return encoder.encode(`${request.url}\n${status}\n${lifetime}`);
}

function packPayload(body, headers) {
  const metadata = encoder.encode(JSON.stringify([...headers]));
  const payload = new Uint8Array(4 + metadata.byteLength + body.byteLength);
  new DataView(payload.buffer).setUint32(0, metadata.byteLength, false);
  payload.set(metadata, 4);
  payload.set(body, 4 + metadata.byteLength);
  return payload;
}

function unpackPayload(payload) {
  if (payload.byteLength < 4) return null;
  const metadataLength = new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint32(0, false);
  if (metadataLength > payload.byteLength - 4) return null;
  let entries;
  try { entries = JSON.parse(decoder.decode(payload.subarray(4, 4 + metadataLength))); }
  catch { return null; }
  if (!Array.isArray(entries) || entries.some((entry) => !Array.isArray(entry) || entry.length !== 2 ||
      typeof entry[0] !== "string" || typeof entry[1] !== "string")) return null;
  const headers = new Headers();
  try { for (const [name, value] of entries) headers.append(name, value); }
  catch { return null; }
  headers.delete("content-length");
  return { body: payload.subarray(4 + metadataLength), headers };
}

function hasMagic(bytes) {
  return bytes.length >= magic.length + nonceLength + 16 && magic.every((value, index) => bytes[index] === value);
}

async function readBoundedResponse(response, limit) {
  const declared = response.headers.get("content-length");
  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > limit) {
    void response.body?.cancel().catch(() => {});
    return null;
  }
  const reader = response.body?.getReader();
  if (!reader) return new Uint8Array();
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      void reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function discard(cache, request, stored) {
  await stored.body?.cancel().catch(() => {});
  if (typeof cache.delete === "function") {
    try { await cache.delete(request); } catch { /* Cache cleanup cannot block a later refresh. */ }
  }
}

/**
 * Encrypt shared cache bodies and response metadata with AES-GCM. The stable
 * cache key and bounded Cache-Control lifetime remain usable by each platform;
 * all other stored metadata is authenticated and encrypted. The caller owns
 * the key and should keep it in its private runtime configuration.
 */
export function createEncryptedCache(cache, secret) {
  if (!cache || typeof cache.match !== "function" || typeof cache.put !== "function")
    throw new TypeError("Encrypted cache requires match() and put() methods");
  const key = importEncryptionKey(secret);

  return Object.freeze({
    async match(request) {
      const stored = await cache.match(request);
      if (!stored) return null;
      if (stored.status !== 200) {
        await discard(cache, request, stored);
        return null;
      }
      let lifetime;
      try { lifetime = cacheControl(stored.headers); }
      catch {
        await discard(cache, request, stored);
        return null;
      }
      const envelope = await readBoundedResponse(stored, MAX_ENVELOPE_BYTES);
      if (!envelope || !hasMagic(envelope)) {
        await discard(cache, request, stored);
        return null;
      }
      const iv = envelope.subarray(magic.length, magic.length + nonceLength);
      const ciphertext = envelope.subarray(magic.length + nonceLength);
      let plaintext;
      try {
        plaintext = await crypto.subtle.decrypt({
          name: "AES-GCM",
          iv,
          additionalData: additionalData(request, stored.status, lifetime),
        }, await key, ciphertext);
      } catch {
        await discard(cache, request, stored);
        return null;
      }
      const unpacked = unpackPayload(new Uint8Array(plaintext));
      if (!unpacked) {
        await discard(cache, request, stored);
        return null;
      }
      return new Response(unpacked.body, { status: stored.status, statusText: stored.statusText, headers: unpacked.headers });
    },

    async put(request, response) {
      if (response.status !== 200 || response.headers.has("set-cookie"))
        throw new TypeError("Encrypted cache only accepts cookie-free 200 responses");
      const lifetime = cacheControl(response.headers);
      const headers = new Headers(response.headers);
      headers.delete("content-length");
      const body = await readBoundedResponse(response.clone(), MAX_BODY_BYTES);
      if (!body) throw new RangeError(`Encrypted cache bodies are limited to ${MAX_BODY_BYTES} bytes`);
      const plaintext = packPayload(body, headers);
      const iv = crypto.getRandomValues(new Uint8Array(nonceLength));
      const ciphertext = new Uint8Array(await crypto.subtle.encrypt({
        name: "AES-GCM", iv, additionalData: additionalData(request, response.status, lifetime),
      }, await key, plaintext));
      const envelope = new Uint8Array(magic.length + iv.length + ciphertext.length);
      envelope.set(magic);
      envelope.set(iv, magic.length);
      envelope.set(ciphertext, magic.length + iv.length);
      return cache.put(request, new Response(envelope, {
        status: response.status,
        statusText: response.statusText,
        headers: { "cache-control": lifetime },
      }));
    },
  });
}
