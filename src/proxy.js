/**
 * High concurrency reverse proxy with bounded upstream circuit breakers.
 * Response bodies remain streamed; WebSocket 101 responses are returned as-is.
 */

const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host"
]);

function connectionTokens(headers) {
  return new Set((headers.get("connection") || "")
    .split(",")
    .map((token) => token.trim().toLowerCase())
    .filter((token) => /^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(token)));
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

  isOpen(now = Date.now()) {
    return this.state === "open" && now < this.openUntil;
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
    // Ignore late completions from requests started before the breaker opened.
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

function isWebSocketUpgrade(request) {
  if (request.method.toUpperCase() !== "GET" ||
      (request.headers.get("upgrade") || "").trim().toLowerCase() !== "websocket") return false;
  return connectionTokens(request.headers).has("upgrade");
}

function copyEndToEndHeaders(source, destination, websocketUpgrade = false) {
  const nominated = connectionTokens(source);
  source.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (nominated.has(lower)) return;
    if (HOP_BY_HOP.has(lower)) {
      if (websocketUpgrade && (lower === "connection" || lower === "upgrade")) return;
      return;
    }
    destination.append(key, value);
  });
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
  const failureStatusSet = new Set(failureStatuses);

  function getBreaker(origin) {
    let breaker = breakers.get(origin);
    if (!breaker) {
      breaker = new CircuitBreaker({ failureThreshold, openDurationMs, halfOpenMaxProbes });
      breakers.set(origin, breaker);
    }
    return breaker;
  }

  return async function forwardRequest(request, url, route, bodyBytes) {
    const targetBase = new URL(route.target);
    const breaker = getBreaker(targetBase.origin);
    const admission = breaker.acquire();
    if (!admission.allowed) {
      const retryAfter = Math.max(1, Math.ceil((breaker.openUntil - Date.now()) / 1000));
      return Response.json(
        { error: "upstream_circuit_open", message: "Upstream temporarily unavailable" },
        { status: 503, headers: { "cache-control": "no-store", "retry-after": String(retryAfter) } }
      );
    }

    const websocketUpgrade = isWebSocketUpgrade(request);
    let upstreamPath = url.pathname;
    if (route.stripPrefix && route.prefix && route.prefix !== "/") {
      upstreamPath = upstreamPath.slice(route.prefix.length) || "/";
      // A URL beginning with // is a network-path reference and would replace
      // the trusted upstream host in the URL constructor.
    }
    upstreamPath = "/" + upstreamPath.replace(/^\/+/, "");

    let targetUrl;
    try {
      targetUrl = new URL(upstreamPath + url.search, targetBase.origin);
    } catch {
      breaker.recordFailure(Date.now(), admission.probe);
      return Response.json({ error: "invalid_upstream_url" }, { status: 400, headers: { "cache-control": "no-store" } });
    }
    if (targetUrl.origin !== targetBase.origin) {
      breaker.recordFailure(Date.now(), admission.probe);
      return Response.json({ error: "invalid_upstream_url" }, { status: 400, headers: { "cache-control": "no-store" } });
    }

    const headers = new Headers();
    copyEndToEndHeaders(request.headers, headers, websocketUpgrade);
    if (websocketUpgrade) {
      headers.set("connection", "Upgrade");
      headers.set("upgrade", "websocket");
    }
    if (route.preserveHost) headers.set("host", url.host);

    const controller = new AbortController();
    const abortFromRequest = () => controller.abort(request.signal.reason);
    if (request.signal?.aborted) abortFromRequest();
    else request.signal?.addEventListener("abort", abortFromRequest, { once: true });
    const timer = setTimeout(() => controller.abort(), route.timeoutMs ?? timeoutMs);

    try {
      const hasBody = request.method !== "GET" && request.method !== "HEAD";
      const init = {
        method: request.method,
        headers,
        redirect: "manual",
        signal: controller.signal
      };
      if (hasBody) {
        init.body = bodyBytes !== undefined ? bodyBytes : request.body;
        if (init.body && typeof init.body.getReader === "function") init.duplex = "half";
      }

      const upstreamRes = await fetchImpl(targetUrl.toString(), init);
      const countsAsFailure = failureStatusSet.has(upstreamRes.status);
      if (countsAsFailure) breaker.recordFailure(Date.now(), admission.probe);
      else breaker.recordSuccess(admission.probe);

      // A 101 response owns a live WebSocket endpoint. Never rebuild it.
      if (upstreamRes.status === 101) return upstreamRes;

      const resHeaders = new Headers();
      copyEndToEndHeaders(upstreamRes.headers, resHeaders);
      return new Response(upstreamRes.body, {
        status: upstreamRes.status,
        statusText: upstreamRes.statusText,
        headers: resHeaders
      });
    } catch (err) {
      breaker.recordFailure(Date.now(), admission.probe);
      const isTimeout = err && err.name === "AbortError";
      return Response.json(
        {
          error: isTimeout ? "upstream_timeout" : "upstream_error",
          message: isTimeout ? "Upstream request timed out" : "Failed to reach upstream"
        },
        { status: isTimeout ? 504 : 502, headers: { "cache-control": "no-store" } }
      );
    } finally {
      clearTimeout(timer);
      request.signal?.removeEventListener("abort", abortFromRequest);
    }
  };
}
