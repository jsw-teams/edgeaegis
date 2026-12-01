/**
 * EdgeAegis 核心防护管道 (Web Standard Fetch API 兼容，跨所有云平台与 Node 共享)
 *
 * 请求执行顺序（低开销优先短路）：
 * 1. 并发背压信号量检查 (O(1) 整型计数，防雪崩)
 * 2. 边界检查 (URL 长度、Host 白名单、Content-Length 上限)
 * 3. 路由匹配 (O(1) 精确 Map -> 最长前缀) & 方法校验
 * 4. IP 令牌桶限流与临时封禁检查 (O(1) LRU)
 * 5. WAF 白名单 Fast-Path 短路 -> 轻量预编译 WAF 规则引擎
 * 6. 分发至同运行时业务函数或流式反向代理，并附加安全响应头
 */
import { RateLimiter } from "./lru.js";
import { createWafEngine } from "./waf.js";
import { createRouter } from "./router.js";
import { createProxyHandler } from "./proxy.js";
import { createErrorPageResponse, validateErrorPage } from "./error-pages.js";
import { compileIpGroups } from "./ip-groups.js";

const TEXT_BODY_RE = /^(?:application\/json|application\/x-www-form-urlencoded|text\/|application\/xml|application\/graphql)/i;

export function createShield(config = {}, runtime = {}) {
  const limits = {
    maxBodyBytes: config.limits?.maxBodyBytes ?? 1024 * 1024,
    maxBufferedBodyBytes: config.limits?.maxBufferedBodyBytes ?? 16 * 1024 * 1024,
    maxUrlLength: config.limits?.maxUrlLength ?? 2048,
    maxHeadersCount: config.limits?.maxHeadersCount ?? 64,
    maxConcurrentRequests: config.limits?.maxConcurrentRequests ?? 128,
    upstreamTimeoutMs: config.limits?.upstreamTimeoutMs ?? 10000
  };
  for (const [name, value, minimum, maximum] of [
    ["maxBodyBytes", limits.maxBodyBytes, 1, 1024 * 1024 * 1024],
    ["maxBufferedBodyBytes", limits.maxBufferedBodyBytes, 1024, 64 * 1024 * 1024],
    ["maxUrlLength", limits.maxUrlLength, 128, 65536],
    ["maxHeadersCount", limits.maxHeadersCount, 8, 256],
    ["maxConcurrentRequests", limits.maxConcurrentRequests, 1, 10000],
    ["upstreamTimeoutMs", limits.upstreamTimeoutMs, 1, 120000]
  ]) {
    if (!Number.isSafeInteger(value) || value < minimum || value > maximum)
      throw new RangeError(`limits.${name} must be an integer from ${minimum} to ${maximum}`);
  }

  const publicHosts = new Set((config.publicHosts || []).map((h) => h.toLowerCase()));
  const rateLimiter = new RateLimiter(config.rateLimit || {});
  const ipGroups = compileIpGroups(config.ipGroups || []);
  const waf = createWafEngine(config.waf || {});
  const wafInspector = config.waf?.engine === "crs" ? runtime.wafInspector : null;
  if (config.waf?.engine === "crs" && typeof wafInspector?.inspect !== "function")
    throw new Error("CRS mode was requested, but this adapter did not load a CRS inspector");
  const router = createRouter(config.routes || []);
  const proxy = createProxyHandler({
    timeoutMs: limits.upstreamTimeoutMs,
    fetchImpl: runtime.fetch || globalThis.fetch
  });
  const functions = runtime.functions || {};
  const securityHeaders = Object.entries(config.securityHeaders || {});
  const onEvent = typeof runtime.onEvent === "function" ? runtime.onEvent : null;
  const htmlErrors = { ...(config.errorPages || {}), ...(runtime.htmlErrors || {}) };
  for (const [name, page] of Object.entries(htmlErrors)) {
    if (!/^(?:4xx|5xx|403|404|[45]\d\d)$/.test(name))
      throw new Error(`Unsupported static error page key: ${name}`);
    validateErrorPage(page, name);
  }

  let activeRequests = 0;
  let bufferedBodyBytes = 0;
  const stats = {
    totalRequests: 0,
    blockedWaf: 0,
    blockedIpGroups: 0,
    blockedRateLimit: 0,
    rejectedOverload: 0,
    proxied: 0,
    functionCalls: 0
  };

  function applySecurityHeaders(response, extraHeaders) {
    if (!securityHeaders.length && !extraHeaders) return response;
    const headers = new Headers(response.headers);
    for (let i = 0; i < securityHeaders.length; i++) {
      const [k, v] = securityHeaders[i];
      if (!headers.has(k)) headers.set(k, v);
    }
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        headers.set(k, String(v));
      }
    }
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }

  function makeBlockedResponse(request, status, code, ruleId, retryAfter) {
    const extra = { "cache-control": "no-store", "x-edgeaegis-rule": ruleId };
    if (retryAfter) extra["retry-after"] = String(retryAfter);
    return applySecurityHeaders(createErrorPageResponse(request, status, code, ruleId, htmlErrors), extra);
  }

  function makeErrorResponse(request, status, code) {
    return applySecurityHeaders(createErrorPageResponse(request, status, code, undefined, htmlErrors));
  }

  function tryReserveBuffer(bytes) {
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bufferedBodyBytes + bytes > limits.maxBufferedBodyBytes)
      return false;
    bufferedBodyBytes += bytes;
    return true;
  }

  function releaseBuffer(bytes) {
    if (bytes > 0) bufferedBodyBytes -= bytes;
  }

  function cancelBody(body) {
    if (!body) return;
    try {
      void body.cancel().catch(() => {});
    } catch {
      // Cancellation is best effort; do not hold the request slot waiting on a stalled stream.
    }
  }

  async function readBoundedBody(request, maxBytes) {
    if (!request.body) return { bytes: new Uint8Array(0), release: () => {} };
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    let reservation = 0;
    let retained = false;
    const release = () => {
      if (reservation > 0) {
        releaseBuffer(reservation);
        reservation = 0;
      }
    };
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (total + value.byteLength > maxBytes) {
          cancelBody(reader);
          return { error: "payload_too_large" };
        }
        // Account for both the chunk list and the contiguous buffer built below.
        // Keep the returned buffer reserved until the proxy/function finishes.
        const extra = value.byteLength * 2;
        if (!tryReserveBuffer(extra)) {
          cancelBody(reader);
          return { error: "body_buffer_budget" };
        }
        reservation += extra;
        total += value.byteLength;
        chunks.push(value);
      }
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.byteLength;
      }
      releaseBuffer(total);
      reservation -= total;
      retained = true;
      return { bytes: merged, release };
    } finally {
      reader.releaseLock();
      if (!retained) release();
    }
  }

  async function finalizeResponse(request, response, { clientIp, path, skipWaf }) {
    if (!skipWaf && waf.enabled && wafInspector?.inspectResponse) {
      const hit = await wafInspector.inspectResponse({
        request,
        response,
        clientIp,
        path,
        tryReserveBuffer,
        releaseBuffer,
      });
      if (hit?.error === "response_buffer_capacity") {
        stats.rejectedOverload += 1;
        cancelBody(response.body);
        const overload = makeErrorResponse(request, 503, hit.error);
        overload.headers.set("retry-after", "1");
        return overload;
      }
      if (hit) {
        stats.blockedWaf += 1;
        if (onEvent) {
          onEvent({
            type: "waf_hit",
            mode: waf.mode,
            ip: clientIp,
            path,
            ruleId: hit.rule.id,
            target: hit.target,
          });
        }
        if (waf.mode === "block") {
          rateLimiter.recordAttack(clientIp);
          cancelBody(response.body);
          return makeBlockedResponse(request, hit.status || 403, "waf_blocked", hit.rule.id);
        }
      }
    }
    if (response.status >= 500 && response.status <= 599) {
      cancelBody(response.body);
      return makeErrorResponse(request, response.status, "upstream_error");
    }
    return applySecurityHeaders(response);
  }

  async function handle(request, ctx = {}) {
    stats.totalRequests += 1;

    // 1. 高并发背压保护
    if (activeRequests >= limits.maxConcurrentRequests) {
      stats.rejectedOverload += 1;
      const response = makeErrorResponse(request, 503, "server_overloaded");
      response.headers.set("retry-after", "1");
      return response;
    }

    activeRequests += 1;
    let releaseBodyReservation = () => {};
    try {
      // 2. URL 与 Host 边界检查
      if (request.url.length > limits.maxUrlLength) {
        return makeErrorResponse(request, 414, "uri_too_long");
      }
      const url = new URL(request.url);
      if (publicHosts.size > 0 && !publicHosts.has(url.host.toLowerCase()) && !publicHosts.has(url.hostname.toLowerCase())) {
        return makeErrorResponse(request, 421, "unknown_host");
      }

      let headerCount = 0;
      for (const _header of request.headers) {
        headerCount += 1;
        if (headerCount > limits.maxHeadersCount)
          return makeErrorResponse(request, 431, "too_many_headers");
      }

      const contentLengthHeader = request.headers.get("content-length");
      if (contentLengthHeader) {
        const len = Number(contentLengthHeader);
        if (!Number.isFinite(len) || len < 0 || len > limits.maxBodyBytes) {
          return makeErrorResponse(request, 413, "payload_too_large");
        }
      }

      // 3. 路由与 HTTP 方法匹配
      const route = router.match(url.hostname, url.pathname);
      if (!route) {
        return makeErrorResponse(request, 404, "route_not_found");
      }
      if (!route.methods.has(request.method.toUpperCase())) {
        return applySecurityHeaders(Response.json({ error: "method_not_allowed" }, { status: 405 }));
      }

      // 4. 客户端 IP 提取（优先信任云平台/Node 传入的 verifiedClientIp）
      const clientIp = ctx.clientIp || "";

      // Static IP groups short-circuit before per-instance rate tracking and
      // body inspection, independent of paid provider-side IP-group APIs.
      const ipGroupMatch = ipGroups.match(clientIp);
      if (ipGroupMatch?.action === "block") {
        stats.blockedIpGroups += 1;
        onEvent?.({ type: "ip_group_block", ip: clientIp, path: url.pathname, groupId: ipGroupMatch.id });
        return makeBlockedResponse(request, 403, "ip_group_blocked", `ip-group-${ipGroupMatch.id}`);
      }

      // 5. 限流与封禁检查
      const allowlisted = ipGroupMatch?.action === "allow" || waf.isAllowlisted(url.pathname, clientIp);
      if (!allowlisted) {
        const rate = rateLimiter.check(clientIp);
        if (!rate.allowed) {
          stats.blockedRateLimit += 1;
          if (onEvent) onEvent({ type: "rate_limit", ip: clientIp, path: url.pathname, reason: rate.reason });
          return makeBlockedResponse(request, 429, rate.reason, "rate-limit", rate.retryAfter);
        }
      }

      // 6. WAF 检测（仅在非白名单且启用时执行）
      let bodyBytes;
      if (!allowlisted && waf.enabled) {
        let bodyText = "";
        const hasBody = request.method !== "GET" && request.method !== "HEAD";
        const contentType = request.headers.get("content-type") || "";
        if (hasBody && waf.inspectBody && TEXT_BODY_RE.test(contentType)) {
          const buffered = await readBoundedBody(request, limits.maxBodyBytes);
          if (buffered.error === "payload_too_large") {
            return makeErrorResponse(request, 413, "payload_too_large");
          }
          if (buffered.error === "body_buffer_budget") {
            stats.rejectedOverload += 1;
            const response = makeErrorResponse(request, 503, "body_buffer_capacity");
            response.headers.set("retry-after", "1");
            return response;
          }
          bodyBytes = buffered.bytes;
          releaseBodyReservation = buffered.release;
          const sliceLen = Math.min(bodyBytes.byteLength, waf.maxInspectBodyBytes);
          bodyText = new TextDecoder().decode(bodyBytes.subarray(0, sliceLen));
        }

        const inspection = {
          pathname: url.pathname,
          search: url.search,
          userAgent: request.headers.get("user-agent") || "",
          bodyText,
          bodyBytes,
          request,
          clientIp,
          headers: Array.from(request.headers, ([name, value]) => name + ": " + value).join("\n")
        };
        const hit = wafInspector ? wafInspector.inspect(inspection) : waf.inspect(inspection);

        if (hit) {
          stats.blockedWaf += 1;
          if (onEvent) {
            onEvent({
              type: "waf_hit",
              mode: waf.mode,
              ip: clientIp,
              path: url.pathname,
              ruleId: hit.rule.id,
              target: hit.target
            });
          }
          if (waf.mode === "block") {
            rateLimiter.recordAttack(clientIp);
            return makeBlockedResponse(request, hit.status || 403, "waf_blocked", hit.rule.id);
          }
        }
      }

      // 7. 分发目标：本地业务函数 vs 上游反向代理
      if (route.target.startsWith("function:")) {
        stats.functionCalls += 1;
        const fnName = route.target.slice("function:".length);
        const fn = functions[fnName];
        if (!fn) {
          return makeErrorResponse(request, 500, "function_not_found");
        }
        const functionRequest = bodyBytes === undefined ? request : new Request(request, { body: bodyBytes });
        const res = await fn(functionRequest, { url, clientIp, stats, env: ctx.env || {} });
        return finalizeResponse(request, res, { clientIp, path: url.pathname, skipWaf: allowlisted });
      }

      stats.proxied += 1;
      const proxiedRes = await proxy(request, url, route, bodyBytes);
      return finalizeResponse(request, proxiedRes, { clientIp, path: url.pathname, skipWaf: allowlisted });
    } catch (error) {
      try {
        onEvent?.({
          type: "internal_error",
          path: new URL(request.url).pathname,
          errorName: error instanceof Error ? error.name : "UnknownError",
        });
      } catch {
        // Event subscribers are observational; preserve the sanitized 500 response if logging fails.
      }
      return makeErrorResponse(request, 500, "internal_error");
    } finally {
      releaseBodyReservation();
      activeRequests -= 1;
    }
  }

  return {
    handle,
    getStats: () => ({ ...stats, activeRequests, bufferedBodyBytes, trackedIps: rateLimiter.trackedCount })
  };
}
