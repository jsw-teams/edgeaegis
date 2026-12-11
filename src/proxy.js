/**
 * 高并发反向代理与熔断器
 * 特性：
 * - Hop-by-hop 头自动剥离，防止连接复用污染
 * - 每上游独立熔断器（连续失败 5 次自动半开/熔断 15 秒，保护边缘 CPU 与连接池）
 * - 超时中止（AbortController）防止慢上游拖垮高并发队列
 * - 响应流直接透传（零缓冲拷贝），大幅降低运行内存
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

export class CircuitBreaker {
  constructor({ failureThreshold = 5, openDurationMs = 15000 } = {}) {
    this.failureThreshold = failureThreshold;
    this.openDurationMs = openDurationMs;
    this.failures = 0;
    this.openUntil = 0;
  }

  isOpen(now = Date.now()) {
    return now < this.openUntil;
  }

  recordSuccess() {
    this.failures = 0;
    this.openUntil = 0;
  }

  recordFailure(now = Date.now()) {
    this.failures += 1;
    if (this.failures >= this.failureThreshold) {
      this.openUntil = now + this.openDurationMs;
    }
  }
}

function isWebSocketUpgrade(request) {
  if (request.method.toUpperCase() !== "GET" ||
      (request.headers.get("upgrade") || "").trim().toLowerCase() !== "websocket") return false;
  return (request.headers.get("connection") || "")
    .split(",")
    .some((token) => token.trim().toLowerCase() === "upgrade");
}

export function createProxyHandler({ timeoutMs = 10000, fetchImpl = globalThis.fetch } = {}) {
  const breakers = new Map();

  function getBreaker(origin) {
    let breaker = breakers.get(origin);
    if (!breaker) {
      breaker = new CircuitBreaker();
      breakers.set(origin, breaker);
    }
    return breaker;
  }

  return async function forwardRequest(request, url, route, bodyBytes) {
    const targetBase = new URL(route.target);
    const breaker = getBreaker(targetBase.origin);
    const websocketUpgrade = isWebSocketUpgrade(request);

    if (breaker.isOpen()) {
      return Response.json(
        { error: "upstream_circuit_open", message: "Upstream temporarily unavailable" },
        { status: 503, headers: { "cache-control": "no-store", "retry-after": "15" } }
      );
    }

    let upstreamPath = url.pathname;
    if (route.stripPrefix && route.prefix && route.prefix !== "/") {
      upstreamPath = upstreamPath.slice(route.prefix.length) || "/";
      if (!upstreamPath.startsWith("/")) upstreamPath = "/" + upstreamPath;
    }

    const targetUrl = new URL(upstreamPath + url.search, targetBase.origin);
    const headers = new Headers();
    request.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (!HOP_BY_HOP.has(lower) || (websocketUpgrade && (lower === "connection" || lower === "upgrade"))) {
        headers.append(key, value);
      }
    });
    if (websocketUpgrade) {
      headers.set("connection", "Upgrade");
      headers.set("upgrade", "websocket");
    }
    if (route.preserveHost) {
      headers.set("host", url.host);
    }

    const controller = new AbortController();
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
        if (init.body && typeof init.body.getReader === "function") {
          init.duplex = "half";
        }
      }

      const upstreamRes = await fetchImpl(targetUrl.toString(), init);
      breaker.recordSuccess();

      // A 101 response owns a live WebSocket endpoint. Reconstructing it as a
      // regular Response drops the socket (and is invalid in standard Fetch).
      if (upstreamRes.status === 101) return upstreamRes;

      // 构造轻量响应头并直接透传 ReadableStream，零内存缓冲
      const resHeaders = new Headers();
      upstreamRes.headers.forEach((value, key) => {
        if (!HOP_BY_HOP.has(key.toLowerCase())) {
          resHeaders.append(key, value);
        }
      });

      return new Response(upstreamRes.body, {
        status: upstreamRes.status,
        statusText: upstreamRes.statusText,
        headers: resHeaders
      });
    } catch (err) {
      breaker.recordFailure();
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
    }
  };
}
