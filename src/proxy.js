/** Fetch proxy with bounded upstream concurrency, backpressured bodies, and safe retries. */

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
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS", "TRACE"]);
const NO_UPSTREAMS = Object.freeze([]);
const CLIENT_METADATA = new Set([
  "forwarded", "x-real-ip", "x-edgeaegis-request-id", "true-client-ip",
  "cf-connecting-ip", "ali-real-client-ip", "eo-connecting-ip",
  "x-vercel-forwarded-for", "x-nf-client-connection-ip",
]);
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

function hasConditionalRequest(headers) {
  return CONDITIONAL_REQUEST_HEADERS.some((name) => headers.has(name));
}

function connectionTokens(headers) {
  const value = headers.get("connection");
  if (!value) return undefined;
  return new Set(value
    .split(",")
    .map((token) => token.trim().toLowerCase())
    .filter((token) => /^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(token)));
}

function copyEndToEndHeaders(source, destination, fromClient = false) {
  const nominated = connectionTokens(source);
  source.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (nominated?.has(lower) || HOP_BY_HOP.has(lower)) return;
    if (fromClient && (CLIENT_METADATA.has(lower) || lower.startsWith("x-forwarded-"))) return;
    destination.append(key, value);
  });
}

function isWebSocketUpgrade(request) {
  return request.method.toUpperCase() === "GET" &&
    (request.headers.get("upgrade") || "").trim().toLowerCase() === "websocket" &&
    connectionTokens(request.headers)?.has("upgrade");
}

function retryableRequest(request, bodyBytes, retryNonIdempotent) {
  const method = request.method.toUpperCase();
  if (IDEMPOTENT_METHODS.has(method) && (!request.body || bodyBytes !== undefined))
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
  if (basePath && result.pathname !== basePath && !result.pathname.startsWith(`${basePath}/`))
    throw new Error("upstream_path_escaped_base_path");
  return result;
}

function makeRequestHeaders(request, url, route, clientIp, websocketUpgrade, requestId) {
  const headers = new Headers();
  // Only trusted configuration and the adapter may supply forwarding metadata.
  copyEndToEndHeaders(request.headers, headers, true);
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

function publicCacheHeaders(headers) {
  const directives = headers.get("cache-control") || "";
  return !headers.has("authorization") &&
    !headers.has("cookie") && !headers.has("x-api-key") && !headers.has("upgrade") &&
    !headers.has("range") && !headers.has("vary") && !hasConditionalRequest(headers) &&
    !/(?:^|,)\s*(?:no-cache|no-store)\b/i.test(directives) &&
    !/(?:^|,)\s*max-age\s*=\s*"?0+\b/i.test(directives) &&
    !/\bno-cache\b/i.test(headers.get("pragma") || "");
}

function publicCacheLifetime(headers, now) {
  if (headers.has("set-cookie") || headers.has("vary") || headers.has("content-range")) return 0;
  const type = (headers.get("content-type") || "").toLowerCase();
  if (!(type.startsWith("text/") || /(?:^|\s|;)application\/(?:[a-z0-9.+-]+\+)?json\b/.test(type))) return 0;
  const directives = (headers.get("cache-control") || "").toLowerCase();
  if (!/(?:^|,)\s*public\s*(?:,|$)/.test(directives) || /(?:^|,)\s*(?:private|no-store|no-cache)\b/.test(directives)) return 0;
  let sharedAge, maxAge;
  for (const part of directives.split(",")) {
    const directive = part.trim();
    if (!/^(?:s-maxage|max-age)\b/.test(directive)) {
      if (directive.includes('"')) return 0;
      continue;
    }
    const match = /^(s-maxage|max-age)\s*=\s*(?:"(\d+)"|(\d+))$/.exec(directive);
    if (!match) return 0;
    const value = match[2] ?? match[3];
    if (match[1] === "s-maxage") {
      if (sharedAge !== undefined) return 0;
      sharedAge = value;
    } else {
      if (maxAge !== undefined) return 0;
      maxAge = value;
    }
  }
  const seconds = Number(sharedAge ?? maxAge);
  if (!Number.isSafeInteger(seconds) || seconds < 1) return 0;
  const age = Number(headers.get("age") || 0);
  if (!Number.isSafeInteger(age) || age < 0) return 0;
  const date = headers.get("date");
  const apparentAge = date ? Math.max(0, now - Date.parse(date)) : 0;
  const ageMs = Math.max(age * 1000, apparentAge);
  const remainingMs = seconds * 1000 - ageMs;
  return remainingMs > 0 ? { ageMs, ttl: Math.min(CACHE_MAX_AGE_MS, remainingMs) } : null;
}

// A fixed byte budget also bounds metadata when the source sends tiny chunks.
function byteBuffer(limit, initialSize = 0) {
  let bytes = new Uint8Array(initialSize);
  let size = 0;
  return {
    append(chunk) {
      if (!bytes) return false;
      const next = size + chunk.byteLength;
      if (next > limit) {
        bytes = undefined;
        return false;
      }
      if (next > bytes.length) {
        const grown = new Uint8Array(Math.min(limit, Math.max(next, bytes.length * 2)));
        grown.set(bytes);
        bytes = grown;
      }
      bytes.set(chunk, size);
      size = next;
      return true;
    },
    take() {
      if (!bytes) return undefined;
      return size === bytes.length ? bytes : bytes.slice(0, size);
    },
  };
}

function timedReader(body, timeoutMs, controller, message) {
  const reader = body.getReader();
  const { signal } = controller;
  let timer;
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    signal.removeEventListener("abort", onAbort);
    reader.releaseLock();
  };
  const cancel = (reason) => {
    if (closed) return;
    // Cancelling resolves pending reads even if the source's cancel promise stalls.
    void reader.cancel(reason).catch(() => {});
    close();
  };
  const onAbort = () => cancel(signal.reason);
  if (signal.aborted) onAbort();
  else signal.addEventListener("abort", onAbort, { once: true });
  return {
    async read() {
      if (signal.aborted) throw signal.reason;
      timer = setTimeout(() => {
        const error = new Error(message);
        error.name = "UpstreamTimeoutError";
        controller.abort(error);
      }, timeoutMs);
      try {
        const item = await reader.read();
        if (signal.aborted) throw signal.reason;
        if (item.done) close();
        return item;
      } catch (error) {
        close();
        throw error;
      } finally {
        clearTimeout(timer);
      }
    },
    cancel,
  };
}

async function readBoundedWithTimeout(body, maxBytes, timeoutMs, controller, tooLargeName = "ResponseTooLargeError") {
  const reader = timedReader(body, timeoutMs, controller, "upstream_timeout");
  const buffer = byteBuffer(maxBytes);
  while (true) {
    const { done, value } = await reader.read();
    if (done) return buffer.take();
    if (!buffer.append(value)) {
      const error = new Error("payload_too_large");
      error.name = tooLargeName;
      controller.abort(error);
      throw error;
    }
  }
}

function streamWithIdleTimeout(body, timeoutMs, controller, finish, cacheWriter) {
  const reader = body.getReader();
  const { signal } = controller;
  let timer, output;
  let settled = false;
  let reading = false;
  const cleanup = (outcome) => {
    settled = true;
    clearTimeout(timer);
    signal.removeEventListener("abort", onAbort);
    finish(outcome);
  };
  const onAbort = () => {
    // An idle downstream can stop pulling even if the origin has data ready.
    cleanup(reading && signal.reason?.name === "UpstreamTimeoutError" ? "failure" : "cancel");
    output.error(signal.reason);
    void reader.cancel(signal.reason).catch(() => {});
  };
  const arm = () => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      const error = new Error("upstream_read_timeout");
      error.name = "UpstreamTimeoutError";
      controller.abort(error);
    }, timeoutMs);
  };
  return new ReadableStream({
    start(streamController) {
      output = streamController;
      if (signal.aborted) onAbort();
      else signal.addEventListener("abort", onAbort, { once: true });
    },
    async pull() {
      reading = true;
      arm();
      try {
        const { done, value } = await reader.read();
        if (settled) return;
        reading = false;
        if (done) {
          cacheWriter?.commit();
          cleanup("success");
          output.close();
        } else {
          cacheWriter?.append(value);
          output.enqueue(value);
          arm();
        }
      } catch (error) {
        if (settled) return;
        cleanup("failure");
        output.error(error);
      }
    },
    cancel(reason) {
      cleanup("cancel");
      controller.abort(reason);
      void reader.cancel(reason).catch(() => {});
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

  cancelProbe() {
    this.probesInFlight = Math.max(0, this.probesInFlight - 1);
  }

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

function createOriginGate({ maxActive, maxQueued, queueWaitMs }) {
  let active = 0;
  const queue = new Set();

  function tighten(settings) {
    maxActive = Math.min(maxActive, settings.maxConcurrentPerOrigin ?? 16);
    maxQueued = Math.min(maxQueued, settings.maxQueuedPerOrigin ?? 32);
    queueWaitMs = Math.min(queueWaitMs, settings.upstreamQueueWaitMs ?? 25);
  }

  function makeRelease() {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      active--;
      if (active < maxActive && queue.size) {
        const next = queue.values().next().value;
        active++;
        next(makeRelease());
      }
    };
  }

  function acquire(signal) {
    if (signal?.aborted) return undefined;
    if (active < maxActive) {
      active++;
      return makeRelease();
    }
    if (queue.size >= maxQueued || queueWaitMs === 0) return undefined;

    return new Promise((resolve) => {
      const settle = (release) => {
        if (!queue.delete(settle)) return;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        resolve(release);
      };
      const onAbort = () => settle(undefined);
      const timer = setTimeout(onAbort, queueWaitMs);
      queue.add(settle);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }

  return Object.freeze({
    acquire,
    tighten,
    getStats() { return { inFlight: active, queued: queue.size, maxConcurrent: maxActive, maxQueued }; },
  });
}

export function createProxyHandler({
  timeoutMs = 10000,
  fetchImpl = globalThis.fetch,
  failureThreshold = 5,
  openDurationMs = 15000,
  halfOpenMaxProbes = 1,
  failureStatuses = [502, 503, 504, 598, 599],
} = {}) {
  const breakers = new Map();
  const originGates = new Map();
  const routes = new WeakMap();
  const responseCache = new Map();
  const pendingFills = new Map();
  const cacheStats = { lookups: 0, hits: 0, stores: 0, bytes: 0 };
  const upstreamErErrors = { 598: 0, 599: 0 };
  let capacityRejected = 0;
  let nextRouteCacheId = 0;
  const failureStatusSet = new Set([...failureStatuses, 598, 599]);

  function getBreaker(origin) {
    let breaker = breakers.get(origin);
    if (!breaker) {
      breaker = new CircuitBreaker({ failureThreshold, openDurationMs, halfOpenMaxProbes });
      breakers.set(origin, breaker);
    }
    return breaker;
  }

  function getOriginGate(origin, proxyConfig) {
    const maxConcurrentPerOrigin = proxyConfig.maxConcurrentPerOrigin ?? 16;
    const maxQueuedPerOrigin = proxyConfig.maxQueuedPerOrigin ?? 32;
    const upstreamQueueWaitMs = proxyConfig.upstreamQueueWaitMs ?? 25;
    let gate = originGates.get(origin);
    if (!gate) {
      gate = createOriginGate({
        maxActive: maxConcurrentPerOrigin,
        maxQueued: maxQueuedPerOrigin,
        queueWaitMs: upstreamQueueWaitMs,
      });
      originGates.set(origin, gate);
    } else gate.tighten(proxyConfig);
    return gate;
  }

  function routeState(route) {
    let state = routes.get(route);
    const upstreams = route.upstreams ?? NO_UPSTREAMS;
    if (!state || state.target !== route.target || state.proxy !== route.proxy ||
        (state.upstreams !== upstreams && (state.upstreams.length !== upstreams.length ||
          state.upstreams.some((value, index) => value !== upstreams[index])))) {
      state = {
        id: ++nextRouteCacheId,
        target: route.target,
        proxy: route.proxy,
        cacheAllowed: Object.isFrozen(route.proxy.requestHeaders)
          ? publicCacheHeaders(new Headers(route.proxy.requestHeaders)) : undefined,
        upstreams: Object.isFrozen(upstreams) ? upstreams : [...upstreams],
        targets: [route.target, ...upstreams].map((raw) => new URL(raw)),
        cursor: 0,
      };
      routes.set(route, state);
    }
    return state;
  }

  function removeCacheEntry(key, entry) {
    responseCache.delete(key);
    cacheStats.bytes -= entry.bytes.byteLength;
  }

  function cacheKey(state, index, url) {
    return `${state.id}\0${index}\0${url.href}`;
  }

  function beginFill(key) {
    let token = pendingFills.get(key);
    if (!token) {
      token = { readers: 0 };
      pendingFills.set(key, token);
    }
    token.readers++;
    return token;
  }

  function invalidate(state, url) {
    // A write affects every replica, including GETs still streaming an older value.
    for (let index = 0; index < state.targets.length; index++) {
      const key = cacheKey(state, index, url);
      pendingFills.delete(key);
      const entry = responseCache.get(key);
      if (entry) removeCacheEntry(key, entry);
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
    headers.set("age", String(Math.max(0, Math.floor((now - entry.generatedAt) / 1000))));
    headers.set("cache-status", "EdgeAegis; hit");
    headers.set("x-edgeaegis-cache", "HIT");
    return new Response(entry.bytes, { status: 200, headers });
  }

  function storeCacheResponse(key, bytes, headers, generatedAt, expiresAt) {
    if (expiresAt <= Date.now()) return;
    const previous = responseCache.get(key);
    if (previous) removeCacheEntry(key, previous);
    while (responseCache.size >= CACHE_MAX_ENTRIES || cacheStats.bytes + bytes.byteLength > CACHE_MAX_BYTES) {
      const oldestKey = responseCache.keys().next().value;
      if (oldestKey === undefined) return;
      removeCacheEntry(oldestKey, responseCache.get(oldestKey));
    }
    responseCache.set(key, {
      bytes,
      headers,
      generatedAt,
      expiresAt,
    });
    cacheStats.bytes += bytes.byteLength;
    cacheStats.stores += 1;
  }

  function createCacheWriter(key, token, source, headers) {
    // Header rewriting must never turn a private origin response into a cacheable one.
    const storedAt = Date.now();
    const lifetime = publicCacheLifetime(source, storedAt);
    if (!lifetime || headers.has("set-cookie") || headers.has("vary") || headers.has("content-range") ||
        headers.get("cache-control") !== source.get("cache-control") ||
        headers.get("age") !== source.get("age") || headers.get("content-type") !== source.get("content-type")) return;
    const length = source.has("content-length") ? Number(source.get("content-length")) : undefined;
    if (length !== undefined && (!Number.isSafeInteger(length) || length < 0 || length > CACHE_MAX_ENTRY_BYTES)) return;

    const snapshot = [...headers];
    headers.set("cache-status", "EdgeAegis; fwd=uri-miss");
    headers.set("x-edgeaegis-cache", "MISS");
    // Copy before enqueue: downstream readers may change or transfer their chunks.
    const buffer = byteBuffer(length ?? CACHE_MAX_ENTRY_BYTES, length);
    return {
      append: buffer.append,
      commit() {
        if (pendingFills.get(key) !== token) return;
        const bytes = buffer.take();
        if (!bytes || (length !== undefined && bytes.length !== length)) return;
        pendingFills.delete(key);
        storeCacheResponse(key, bytes, snapshot, storedAt - lifetime.ageMs, storedAt + lifetime.ttl);
      },
    };
  }

  const forwardRequest = async function forwardRequest(request, url, route, bodyBytes, { clientIp = "", requestId } = {}) {
    const state = routeState(route);
    const { targets } = state;
    const first = state.cursor;
    state.cursor = (first + 1) % targets.length;
    const configuredTries = route.proxy.nextUpstream.tries;
    const maxTries = Math.min(targets.length, configuredTries);
    const retryable = retryableRequest(request, bodyBytes, route.proxy.nextUpstream.retryNonIdempotent);
    const retryStatuses = route.proxy.nextUpstream.statuses;
    const hasBody = request.method !== "GET" && request.method !== "HEAD" && Boolean(request.body || bodyBytes);
    const maxBodyBytes = route.maxBodyBytes ?? 1024 * 1024;
    let attempted = 0;
    let lastError;
    let hadCandidate = false;
    let capacityLimited = false;
    const cacheableRequest = request.method === "GET" && !request.body && publicCacheHeaders(request.headers) &&
      (state.cacheAllowed ?? publicCacheHeaders(new Headers(route.proxy.requestHeaders)));
    if (cacheableRequest) cacheStats.lookups += 1;

    for (let offset = 0; offset < targets.length && attempted < maxTries; offset++) {
      if (request.signal?.aborted) break;
      const index = (first + offset) % targets.length;
      const targetBase = targets[index];
      // A wildcard route may serve multiple hosts and schemes through the same origin.
      const key = cacheableRequest ? cacheKey(state, index, url) : undefined;
      if (key) {
        const cached = getCachedResponse(key, Date.now());
        if (cached) {
          cacheStats.hits += 1;
          return cached;
        }
      }
      let targetUrl;
      try {
        targetUrl = targetUrlFor(targetBase, url, route);
      } catch {
        return Response.json({ error: "invalid_upstream_url" }, { status: 400, headers: { "cache-control": "no-store" } });
      }
      const breaker = getBreaker(targetBase.origin);
      if (breaker.isOpen()) continue;
      const gate = getOriginGate(targetBase.origin, route.proxy);
      const slot = gate.acquire(request.signal);
      const releaseOrigin = !slot || typeof slot === "function" ? slot : await slot;
      if (request.signal?.aborted) {
        releaseOrigin?.();
        break;
      }
      if (!releaseOrigin) {
        capacityLimited = true;
        capacityRejected++;
        continue;
      }
      const admission = breaker.acquire();
      if (!admission.allowed) {
        releaseOrigin();
        continue;
      }
      hadCandidate = true;
      attempted++;

      const controller = new AbortController();
      const fill = key && beginFill(key);
      const abortFromRequest = () => controller.abort(request.signal.reason);
      request.signal?.addEventListener("abort", abortFromRequest, { once: true });
      let connectTimer, requestBodyError;
      let settled = false;
      let failed = false;
      const finish = (outcome) => {
        if (settled) return;
        settled = true;
        if (fill && --fill.readers === 0 && pendingFills.get(key) === fill) pendingFills.delete(key);
        clearTimeout(connectTimer);
        request.signal?.removeEventListener("abort", abortFromRequest);
        if (!failed) {
          if (outcome === "success") breaker.recordSuccess(admission.probe);
          else if (outcome === "failure" && !request.signal?.aborted) breaker.recordFailure(Date.now(), admission.probe);
          else if (admission.probe) breaker.cancelProbe();
        }
        releaseOrigin();
      };

      let fetching = false;
      try {
        const headers = makeRequestHeaders(request, url, route, clientIp, isWebSocketUpgrade(request), requestId);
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
            const sendTimeout = Math.min(route.proxy.sendTimeoutMs, route.timeoutMs ?? timeoutMs);
            const reader = timedReader(request.body, sendTimeout, controller, "upstream_send_timeout");
            let total = 0;
            sendBody = new ReadableStream({
              async pull(streamController) {
                try {
                  const { done, value } = await reader.read();
                  if (done) {
                    streamController.close();
                    return;
                  }
                  total += value.byteLength;
                  if (total > maxBodyBytes) {
                    const error = new Error("payload_too_large");
                    error.name = "PayloadTooLargeError";
                    throw error;
                  }
                  streamController.enqueue(value);
                } catch (error) {
                  requestBodyError = error;
                  controller.abort(error);
                  streamController.error(error);
                }
              },
              cancel: reader.cancel,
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
        fetching = true;
        const upstreamRes = await fetchImpl(targetUrl.toString(), init);
        clearTimeout(connectTimer);
        if (!SAFE_METHODS.has(request.method) && upstreamRes.status >= 200 && upstreamRes.status < 400)
          invalidate(state, url);
        if (upstreamRes.status === 598 || upstreamRes.status === 599)
          upstreamErErrors[upstreamRes.status]++;
        if (upstreamRes.status === 101) {
          finish("success");
          return upstreamRes;
        }

        if (retryable && retryStatuses.includes(upstreamRes.status) && attempted < maxTries) {
          finish("failure");
          void upstreamRes.body?.cancel().catch(() => {});
          continue;
        }
        failed = failureStatusSet.has(upstreamRes.status);
        if (failed) breaker.recordFailure(Date.now(), admission.probe);

        if (upstreamRes.status === 598 || upstreamRes.status === 599) {
          finish("failure");
          void upstreamRes.body?.cancel().catch(() => {});
          return Response.json({
            error: upstreamRes.status === 598 ? "upstream_overloaded" : "upstream_runtime_error",
            message: "Upstream temporarily unavailable",
          }, {
            status: 503,
            headers: {
              "cache-control": "no-store",
              "retry-after": "1",
              "x-edgeaegis-upstream-status": String(upstreamRes.status),
            },
          });
        }

        const outgoing = responseHeaders(upstreamRes.headers, route);
        const writer = key && upstreamRes.status === 200
          ? createCacheWriter(key, fill, upstreamRes.headers, outgoing)
          : undefined;
        let responseBody = upstreamRes.body;
        if (responseBody && route.proxy.responseBuffering !== "on") {
          responseBody = streamWithIdleTimeout(responseBody, route.proxy.readTimeoutMs, controller, finish, writer);
        } else {
          if (responseBody) {
            try {
              responseBody = await readBoundedWithTimeout(
                responseBody,
                route.proxy.maxResponseBufferBytes,
                route.proxy.readTimeoutMs,
                controller,
              );
            } catch (error) {
              finish("failure");
              const tooLarge = error?.name === "ResponseTooLargeError";
              return Response.json({ error: tooLarge ? "upstream_response_too_large" : "upstream_timeout" }, {
                status: tooLarge ? 502 : 504,
                headers: { "cache-control": "no-store" },
              });
            }
            writer?.append(responseBody);
          }
          writer?.commit();
          finish("success");
        }
        return new Response(responseBody, {
          status: upstreamRes.status,
          statusText: upstreamRes.statusText,
          headers: outgoing,
        });
      } catch (error) {
        const tooLarge = error?.name === "PayloadTooLargeError" || requestBodyError?.name === "PayloadTooLargeError";
        finish(!fetching || tooLarge || requestBodyError ? "cancel" : "failure");
        controller.abort(error);
        if (tooLarge) {
          return Response.json({ error: "payload_too_large" }, { status: 413, headers: { "cache-control": "no-store" } });
        }
        lastError = error;
        if (!retryable || attempted >= maxTries) break;
      }
    }

    if (request.signal?.aborted) {
      return Response.json({ error: "request_aborted" }, { status: 400, headers: { "cache-control": "no-store" } });
    }
    if (!hadCandidate) {
      if (capacityLimited) {
        return Response.json({ error: "upstream_capacity", message: "Upstream temporarily at capacity" }, {
          status: 503,
          headers: { "cache-control": "no-store", "retry-after": "1" },
        });
      }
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
    upstreamErErrors: { ...upstreamErErrors },
    upstreamCapacity: {
      rejected: capacityRejected,
      active: [...originGates.values()].reduce((total, gate) => total + gate.getStats().inFlight, 0),
      queued: [...originGates.values()].reduce((total, gate) => total + gate.getStats().queued, 0),
      gates: originGates.size,
    },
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
