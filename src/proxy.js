/** Fetch API reverse proxy with bounded bodies, safe upstream retries and streaming responses. */

const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
]);
const IDEMPOTENT_METHODS = new Set(["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]);
const CACHE_MAX_ENTRIES = 128;
const CACHE_MAX_BYTES = 256 * 1024;
const CACHE_MAX_ENTRY_BYTES = 8 * 1024;
const CACHE_MAX_AGE_MS = 30_000;
const CONDITIONAL_REQUEST_HEADERS = Object.freeze([
  "if-match",
  "if-none-match",
  "if-modified-since",
  "if-unmodified-since",
  "if-range",
]);

function hasConditionalRequest(request) {
  return CONDITIONAL_REQUEST_HEADERS.some((name) => request.headers.has(name));
}

function connectionTokens(headers) {
  return new Set((headers.get("connection") || "")
    .split(",")
    .map((token) => token.trim().toLowerCase())
    .filter((token) => /^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(token)));
}

function copyEndToEndHeaders(source, destination) {
  const nominated = connectionTokens(source);
  source.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (nominated.has(lower) || HOP_BY_HOP.has(lower)) return;
    destination.append(key, value);
  });
}

function isWebSocketUpgrade(request) {
  return request.method.toUpperCase() === "GET" &&
    (request.headers.get("upgrade") || "").trim().toLowerCase() === "websocket" &&
    connectionTokens(request.headers).has("upgrade");
}

function retryableRequest(request, bodyBytes, retryNonIdempotent) {
  const method = request.method.toUpperCase();
  if (IDEMPOTENT_METHODS.has(method) && (!request.body || bodyBytes !== undefined || ["GET", "HEAD", "OPTIONS"].includes(method)))
    return true;
  return retryNonIdempotent && bodyBytes !== undefined;
}

function targetUrlFor(targetBase, requestUrl, route) {
  let suffix = requestUrl.pathname;
  if (route.stripPrefix && route.prefix && route.prefix !== "/")
    suffix = suffix.slice(route.prefix.length) || "/";
  suffix = "/" + suffix.replace(/^\/+/, "");
  const basePath = targetBase.pathname === "/" ? "" : targetBase.pathname.replace(/\/+$/, "");
  const result = new URL(basePath + suffix + requestUrl.search, targetBase.origin);
  if (result.origin !== targetBase.origin) throw new Error("invalid_upstream_url");
  return result;
}

function makeRequestHeaders(request, url, route, clientIp, websocketUpgrade, requestId) {
  const headers = new Headers();
  copyEndToEndHeaders(request.headers, headers);
  for (const name of route.proxy.removeRequestHeaders) headers.delete(name);
  for (const [name, value] of Object.entries(route.proxy.requestHeaders)) headers.set(name, value);
  if (typeof requestId === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(requestId))
    headers.set("x-edgeaegis-request-id", requestId);

  if (route.proxy.forwardHeaders) {
    // The adapter supplies a platform-verified address. Incoming client values
    // are replaced so they cannot forge the forwarded chain.
    if (clientIp) {
      headers.set("x-real-ip", clientIp);
      headers.set("x-forwarded-for", clientIp);
    } else {
      headers.delete("x-real-ip");
      headers.delete("x-forwarded-for");
    }
    headers.set("x-forwarded-proto", url.protocol.slice(0, -1));
    headers.set("x-forwarded-host", url.host);
  }
  if (route.preserveHost || route.proxy.preserveHost) headers.set("host", url.host);
  if (websocketUpgrade) {
    headers.set("connection", "Upgrade");
    headers.set("upgrade", "websocket");
  }
  return headers;
}

function redirectLocation(value, mapping) {
  if (mapping === "off" || !value || !value.startsWith(mapping.from)) return value;
  return mapping.to + value.slice(mapping.from.length);
}

function responseHeaders(source, route) {
  const headers = new Headers();
  copyEndToEndHeaders(source, headers);
  for (const name of route.proxy.hideResponseHeaders) headers.delete(name);
  const location = headers.get("location");
  if (location) headers.set("location", redirectLocation(location, route.proxy.redirect));
  const refresh = headers.get("refresh");
  if (refresh && route.proxy.redirect !== "off") {
    const match = /^(\s*\d+\s*;\s*url\s*=\s*)(["']?)(.*?)(\2\s*)$/i.exec(refresh);
    if (match) headers.set("refresh", match[1] + match[2] + redirectLocation(match[3], route.proxy.redirect) + match[4]);
  }
  for (const [name, value] of Object.entries(route.proxy.responseHeaders)) headers.set(name, value);
  return headers;
}

function publicCacheRequest(request) {
  const directives = request.headers.get("cache-control") || "";
  return request.method === "GET" && !request.body && !request.headers.has("authorization") &&
    !request.headers.has("cookie") && !request.headers.has("range") &&
    !request.headers.has("vary") && !hasConditionalRequest(request) &&
    !/(?:^|,)\s*(?:no-cache|no-store)\b/i.test(directives) &&
    !/(?:^|,)\s*max-age\s*=\s*0\b/i.test(directives) &&
    !/\bno-cache\b/i.test(request.headers.get("pragma") || "");
}

function publicCacheLifetime(request, response) {
  if (request.method !== "GET" || request.body || request.headers.has("authorization") ||
      request.headers.has("cookie") || request.headers.has("range") || request.headers.has("vary") ||
      hasConditionalRequest(request) ||
      /(?:^|,)\s*(?:no-cache|no-store)\b/i.test(request.headers.get("cache-control") || "") ||
      response.status !== 200 || response.headers.has("set-cookie") || response.headers.has("vary")) return 0;
  const type = (response.headers.get("content-type") || "").toLowerCase();
  if (!(type.startsWith("text/") || /(?:^|\s|;)application\/(?:[a-z0-9.+-]+\+)?json\b/.test(type))) return 0;
  const directives = (response.headers.get("cache-control") || "").toLowerCase();
  if (!/(?:^|,)\s*public\b/.test(directives) || /(?:^|,)\s*(?:private|no-store|no-cache)\b/.test(directives)) return 0;
  const sharedAge = /(?:^|,)\s*s-maxage\s*=\s*"?(\d+)"?/.exec(directives)?.[1];
  const maxAge = /(?:^|,)\s*max-age\s*=\s*"?(\d+)"?/.exec(directives)?.[1];
  const seconds = Number(sharedAge ?? maxAge);
  if (!Number.isSafeInteger(seconds) || seconds < 1) return 0;
  const age = Number(response.headers.get("age") || 0);
  const remainingMs = seconds * 1000 - (Number.isSafeInteger(age) && age > 0 ? age * 1000 : 0);
  return remainingMs > 0 ? Math.min(CACHE_MAX_AGE_MS, remainingMs) : 0;
}

async function readCacheCandidate(body) {
  if (!body) return new Uint8Array();
  const reader = body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > CACHE_MAX_ENTRY_BYTES) {
        await reader.cancel().catch(() => {});
        return undefined;
      }
      chunks.push(value);
    }
  } finally {
    try { reader.releaseLock(); } catch { /* already released */ }
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

function readBoundedWithTimeout(body, maxBytes, timeoutMs, controller, tooLargeName = "ResponseTooLargeError") {
  const reader = body.getReader();
  const chunks = [];
  let size = 0;
  return new Promise((resolve, reject) => {
    let timer;
    const onAbort = () => {
      void reader.cancel(controller.signal.reason).catch(() => {});
      reject(controller.signal.reason instanceof Error ? controller.signal.reason : new Error("request_aborted"));
    };
    const arm = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        const error = new Error("upstream_timeout");
        error.name = "UpstreamTimeoutError";
        controller.abort(error);
        void reader.cancel(error).catch(() => {});
        reject(error);
      }, timeoutMs);
    };
    const pump = async () => {
      try {
        while (true) {
          arm();
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > maxBytes) {
            const error = new Error("response_too_large");
            error.name = tooLargeName;
            controller.abort(error);
            void reader.cancel(error).catch(() => {});
            throw error;
          }
          chunks.push(value);
        }
        const output = new Uint8Array(size);
        let offset = 0;
        for (const chunk of chunks) {
          output.set(chunk, offset);
          offset += chunk.byteLength;
        }
        resolve(output);
      } catch (error) {
        reject(error);
      } finally {
        clearTimeout(timer);
        controller.signal.removeEventListener("abort", onAbort);
        try { reader.releaseLock(); } catch { /* already released */ }
      }
    };
    controller.signal.addEventListener("abort", onAbort, { once: true });
    void pump();
  });
}

async function readOneWithTimeout(reader, timeoutMs, controller) {
  let timer;
  let onAbort;
  try {
    return await Promise.race([
      reader.read(),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          const error = new Error("upstream_send_timeout");
          error.name = "UpstreamTimeoutError";
          controller.abort(error);
          void reader.cancel(error).catch(() => {});
          reject(error);
        }, timeoutMs);
      }),
      new Promise((_, reject) => {
        onAbort = () => reject(controller.signal.reason instanceof Error
          ? controller.signal.reason
          : new Error("request_aborted"));
        controller.signal.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
  } finally {
    clearTimeout(timer);
    if (onAbort) controller.signal.removeEventListener("abort", onAbort);
  }
}

function streamWithIdleTimeout(body, timeoutMs, controller, request, abortFromRequest) {
  const reader = body.getReader();
  let timer;
  let settled = false;
  const cleanup = () => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    request.signal?.removeEventListener("abort", abortFromRequest);
  };
  const arm = () => {
    clearTimeout(timer);
    timer = setTimeout(() => controller.abort(new Error("upstream_read_timeout")), timeoutMs);
  };
  return new ReadableStream({
    async pull(streamController) {
      arm();
      try {
        const { done, value } = await reader.read();
        if (done) {
          cleanup();
          streamController.close();
        } else {
          arm();
          streamController.enqueue(value);
        }
      } catch (error) {
        cleanup();
        streamController.error(error);
      }
    },
    async cancel(reason) {
      cleanup();
      controller.abort(reason);
      await reader.cancel(reason).catch(() => {});
    },
  });
}

export class CircuitBreaker {
  constructor({ failureThreshold = 5, openDurationMs = 15000, halfOpenMaxProbes = 1 } = {}) {
    this.failureThreshold = Math.max(1, failureThreshold | 0);
    this.openDurationMs = Math.max(1, openDurationMs | 0);
    this.halfOpenMaxProbes = Math.max(1, halfOpenMaxProbes | 0);
    this.failures = 0;
    this.state = "closed";
    this.openUntil = 0;
    this.probesInFlight = 0;
  }

  acquire(now = Date.now()) {
    if (this.state === "open") {
      if (now < this.openUntil) return { allowed: false, state: "open" };
      this.state = "half-open";
      this.probesInFlight = 0;
    }
    if (this.state === "half-open") {
      if (this.probesInFlight >= this.halfOpenMaxProbes) return { allowed: false, state: "half-open" };
      this.probesInFlight++;
      return { allowed: true, probe: true, state: "half-open" };
    }
    return { allowed: true, probe: false, state: "closed" };
  }

  isOpen(now = Date.now()) { return this.state === "open" && now < this.openUntil; }

  recordSuccess(probe = false) {
    if (probe) {
      this.probesInFlight = Math.max(0, this.probesInFlight - 1);
      if (this.state !== "half-open") return;
      this.state = "closed";
      this.failures = 0;
      this.openUntil = 0;
      return;
    }
    if (this.state === "closed") this.failures = 0;
  }

  recordFailure(now = Date.now(), probe = false) {
    if (probe) this.probesInFlight = Math.max(0, this.probesInFlight - 1);
    if (probe && this.state !== "half-open") return;
    if (this.state === "half-open" || this.state === "open") {
      this.state = "open";
      this.openUntil = now + this.openDurationMs;
      return;
    }
    this.failures++;
    if (this.failures >= this.failureThreshold) {
      this.state = "open";
      this.openUntil = now + this.openDurationMs;
    }
  }
}

export function createProxyHandler({
  timeoutMs = 10000,
  fetchImpl = globalThis.fetch,
  failureThreshold = 5,
  openDurationMs = 15000,
  halfOpenMaxProbes = 1,
  failureStatuses = [502, 503, 504],
} = {}) {
  const breakers = new Map();
  const cursors = new WeakMap();
  const routeCacheIds = new WeakMap();
  const responseCache = new Map();
  const cacheStats = { lookups: 0, hits: 0, stores: 0, bytes: 0 };
  let nextRouteCacheId = 0;
  const failureStatusSet = new Set(failureStatuses);

  function getBreaker(origin) {
    let breaker = breakers.get(origin);
    if (!breaker) {
      breaker = new CircuitBreaker({ failureThreshold, openDurationMs, halfOpenMaxProbes });
      breakers.set(origin, breaker);
    }
    return breaker;
  }

  function cacheKey(route, targetUrl) {
    let id = routeCacheIds.get(route);
    if (id === undefined) {
      id = ++nextRouteCacheId;
      routeCacheIds.set(route, id);
    }
    return `${id}\0${targetUrl}`;
  }

  function removeCacheEntry(key, entry) {
    responseCache.delete(key);
    cacheStats.bytes -= entry.bytes.byteLength;
  }

  function pruneExpiredCache(now) {
    for (const [key, entry] of responseCache) {
      if (entry.expiresAt <= now) removeCacheEntry(key, entry);
    }
  }

  function getCachedResponse(key, now) {
    const entry = responseCache.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= now) {
      removeCacheEntry(key, entry);
      return undefined;
    }
    responseCache.delete(key);
    responseCache.set(key, entry);
    const headers = new Headers(entry.headers);
    const initialAge = Number(headers.get("age") || 0);
    headers.set("age", String((Number.isSafeInteger(initialAge) && initialAge > 0 ? initialAge : 0) +
      Math.floor((now - entry.storedAt) / 1000)));
    headers.set("cache-status", "EdgeAegis; hit");
    headers.set("x-edgeaegis-cache", "HIT");
    return new Response(entry.bytes, { status: 200, headers });
  }

  async function storeCacheResponse(request, key, response) {
    const lifetime = publicCacheLifetime(request, response);
    if (!lifetime) return response;
    const length = Number(response.headers.get("content-length"));
    if (Number.isFinite(length) && length > CACHE_MAX_ENTRY_BYTES) return response;
    let bytes;
    try { bytes = await readCacheCandidate(response.clone().body); }
    catch { return response; }
    if (!bytes || bytes.byteLength > CACHE_MAX_ENTRY_BYTES || bytes.byteLength > CACHE_MAX_BYTES) return response;

    const now = Date.now();
    pruneExpiredCache(now);
    const previous = responseCache.get(key);
    if (previous) removeCacheEntry(key, previous);
    while (responseCache.size >= CACHE_MAX_ENTRIES || cacheStats.bytes + bytes.byteLength > CACHE_MAX_BYTES) {
      const oldestKey = responseCache.keys().next().value;
      if (oldestKey === undefined) return response;
      removeCacheEntry(oldestKey, responseCache.get(oldestKey));
    }
    responseCache.set(key, {
      bytes,
      headers: [...response.headers],
      storedAt: now,
      expiresAt: now + lifetime,
    });
    cacheStats.bytes += bytes.byteLength;
    cacheStats.stores += 1;
    const headers = new Headers(response.headers);
    headers.set("cache-status", "EdgeAegis; fwd=uri-miss");
    headers.set("x-edgeaegis-cache", "MISS");
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  }

  const forwardRequest = async function forwardRequest(request, url, route, bodyBytes, { clientIp = "", requestId } = {}) {
    const rawTargets = [route.target, ...(route.upstreams || [])];
    const targets = rawTargets.map((raw) => new URL(raw));
    const first = cursors.get(route) ?? 0;
    cursors.set(route, (first + 1) % targets.length);
    const order = targets.map((_, offset) => (first + offset) % targets.length);
    const configuredTries = route.proxy.nextUpstream.tries;
    const maxTries = Math.min(targets.length, configuredTries);
    const retryable = retryableRequest(request, bodyBytes, route.proxy.nextUpstream.retryNonIdempotent);
    const retryStatuses = new Set(route.proxy.nextUpstream.statuses);
    const hasBody = request.method !== "GET" && request.method !== "HEAD" && Boolean(request.body || bodyBytes);
    const maxBodyBytes = route.maxBodyBytes ?? 1024 * 1024;
    let attempted = 0;
    let lastError;
    let hadCandidate = false;
    const cacheableRequest = publicCacheRequest(request);
    if (cacheableRequest) cacheStats.lookups += 1;

    for (const index of order) {
      if (attempted >= maxTries) break;
      const targetBase = targets[index];
      let targetUrl;
      try {
        targetUrl = targetUrlFor(targetBase, url, route);
      } catch {
        return Response.json({ error: "invalid_upstream_url" }, { status: 400, headers: { "cache-control": "no-store" } });
      }
      if (cacheableRequest) {
        const cached = getCachedResponse(cacheKey(route, targetUrl.toString()), Date.now());
        if (cached) {
          cacheStats.hits += 1;
          return cached;
        }
      }
      const breaker = getBreaker(targetBase.origin);
      const admission = breaker.acquire();
      if (!admission.allowed) continue;
      hadCandidate = true;
      attempted++;

      const websocketUpgrade = isWebSocketUpgrade(request);
      const headers = makeRequestHeaders(request, url, route, clientIp, websocketUpgrade, requestId);
      const controller = new AbortController();
      const abortFromRequest = () => controller.abort(request.signal.reason);
      let requestBodyError;
      if (request.signal?.aborted) abortFromRequest();
      else request.signal?.addEventListener("abort", abortFromRequest, { once: true });
      let connectTimer;

      try {
        let sendBody = bodyBytes;
        if (hasBody && bodyBytes === undefined) {
          if (route.proxy.requestBuffering === "on") {
            sendBody = await readBoundedWithTimeout(
              request.body,
              maxBodyBytes,
              route.proxy.sendTimeoutMs,
              controller,
              "PayloadTooLargeError",
            );
          } else {
            // Enforce the request limit while preserving back pressure. Full
            // CRS inspection still buffers first in shield.js when enabled.
            const reader = request.body.getReader();
            let total = 0;
            sendBody = new ReadableStream({
              async pull(streamController) {
                let item;
                try {
                  item = await readOneWithTimeout(reader, Math.min(route.proxy.sendTimeoutMs, route.timeoutMs ?? timeoutMs), controller);
                } catch (error) {
                  streamController.error(error);
                  void reader.cancel(error).catch(() => {});
                  try { reader.releaseLock(); } catch { /* already released */ }
                  return;
                }
                const { done, value } = item;
                if (done) {
                  try { reader.releaseLock(); } catch { /* already released */ }
                  streamController.close();
                  return;
                }
                total += value.byteLength;
                if (total > maxBodyBytes) {
                  const error = new Error("payload_too_large");
                  error.name = "PayloadTooLargeError";
                  requestBodyError = error;
                  controller.abort(error);
                  void reader.cancel(error).catch(() => {});
                  streamController.error(error);
                  return;
                }
                streamController.enqueue(value);
              },
              async cancel(reason) {
                await reader.cancel(reason).catch(() => {});
                try { reader.releaseLock(); } catch { /* already released */ }
              },
            });
          }
        }
        const init = {
          method: request.method,
          headers,
          redirect: "manual",
          signal: controller.signal,
        };
        if (hasBody) {
          init.body = sendBody;
          if (sendBody && typeof sendBody.getReader === "function") init.duplex = "half";
        }

        connectTimer = setTimeout(() => {
          const error = new Error("upstream_connect_timeout");
          error.name = "UpstreamTimeoutError";
          controller.abort(error);
        }, hasBody && bodyBytes === undefined && route.proxy.requestBuffering === "off"
          ? Math.max(route.proxy.connectTimeoutMs, route.proxy.sendTimeoutMs)
          : Math.min(route.proxy.connectTimeoutMs, route.timeoutMs ?? timeoutMs));
        const upstreamRes = await fetchImpl(targetUrl.toString(), init);
        clearTimeout(connectTimer);
        if (upstreamRes.status === 101) {
          request.signal?.removeEventListener("abort", abortFromRequest);
          breaker.recordSuccess(admission.probe);
          return upstreamRes;
        }

        const failed = failureStatusSet.has(upstreamRes.status);
        const retryStatus = retryStatuses.has(upstreamRes.status);
        if (retryable && retryStatus && attempted < maxTries) {
          breaker.recordFailure(Date.now(), admission.probe);
          try { await upstreamRes.body?.cancel(); } catch { /* Best effort */ }
          request.signal?.removeEventListener("abort", abortFromRequest);
          continue;
        }
        if (failed) breaker.recordFailure(Date.now(), admission.probe);
        else breaker.recordSuccess(admission.probe);

        let responseBody = upstreamRes.body;
        if (route.proxy.responseBuffering === "on" && responseBody) {
          try {
            responseBody = await readBoundedWithTimeout(
              responseBody,
              route.proxy.maxResponseBufferBytes,
              route.proxy.readTimeoutMs,
              controller,
            );
            request.signal?.removeEventListener("abort", abortFromRequest);
          } catch (error) {
            request.signal?.removeEventListener("abort", abortFromRequest);
            return Response.json({ error: error?.name === "ResponseTooLargeError" ? "upstream_response_too_large" : "upstream_timeout" }, {
              status: error?.name === "ResponseTooLargeError" ? 502 : 504,
              headers: { "cache-control": "no-store" },
            });
          }
        } else if (responseBody) {
          responseBody = streamWithIdleTimeout(
            responseBody,
            route.proxy.readTimeoutMs,
            controller,
            request,
            abortFromRequest,
          );
        } else {
          clearTimeout(connectTimer);
          request.signal?.removeEventListener("abort", abortFromRequest);
        }
        const response = new Response(responseBody, {
          status: upstreamRes.status,
          statusText: upstreamRes.statusText,
          headers: responseHeaders(upstreamRes.headers, route),
        });
        if (!cacheableRequest) return response;
        return await storeCacheResponse(request, cacheKey(route, targetUrl.toString()), response);
      } catch (error) {
        clearTimeout(connectTimer);
        request.signal?.removeEventListener("abort", abortFromRequest);
        breaker.recordFailure(Date.now(), admission.probe);
        if (error?.name === "PayloadTooLargeError" || requestBodyError?.name === "PayloadTooLargeError") {
          return Response.json({ error: "payload_too_large" }, { status: 413, headers: { "cache-control": "no-store" } });
        }
        lastError = error;
        if (!retryable || attempted >= maxTries) break;
      }
    }

    if (!hadCandidate) {
      const retryAfter = Math.max(1, Math.ceil(Math.min(...targets.map((target) => {
        const breaker = getBreaker(target.origin);
        return breaker.state === "open" ? Math.max(1, (breaker.openUntil - Date.now()) / 1000) : 1;
      }))));
      return Response.json({ error: "upstream_circuit_open", message: "Upstream temporarily unavailable" }, {
        status: 503,
        headers: { "cache-control": "no-store", "retry-after": String(retryAfter) },
      });
    }
    const isTimeout = lastError?.name === "AbortError" || lastError?.name === "UpstreamTimeoutError";
    return Response.json({
      error: isTimeout ? "upstream_timeout" : "upstream_error",
      message: isTimeout ? "Upstream request timed out" : "Failed to reach upstream",
    }, { status: isTimeout ? 504 : 502, headers: { "cache-control": "no-store" } });
  };
  forwardRequest.getStats = () => ({
    responseCache: {
      lookups: cacheStats.lookups,
      hits: cacheStats.hits,
      misses: cacheStats.lookups - cacheStats.hits,
      stores: cacheStats.stores,
      entries: responseCache.size,
      bytes: cacheStats.bytes,
      maxBytes: CACHE_MAX_BYTES,
    },
  });
  return forwardRequest;
}
