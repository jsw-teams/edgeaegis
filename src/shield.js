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

const TEXT_BODY_RE = /^(?:application\/json|application\/x-www-form-urlencoded|text\/|application\/xml|application\/graphql)/i;

const DEFAULT_403_HTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>403 Access Denied · EdgeAegis</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f8fafc;color:#0f172a;font:15px/1.6 system-ui,-apple-system,sans-serif;padding:24px}
.card{max-width:440px;width:100%;background:#fff;border:1px solid rgba(226,232,240,.85);border-radius:12px;padding:28px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;background:#fee2e2;color:#991b1b;font-size:12px;font-weight:600;margin-bottom:12px}
h1{margin:0 0 8px;font-size:20px;line-height:1.3}
p{margin:0 0 16px;color:#475569;font-size:14px}
.meta{font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px;color:#64748b;background:#f1f5f9;padding:8px 12px;border-radius:6px}
</style>
</head>
<body><main class="card"><span class="badge">HTTP 403</span><h1>请求已被 EdgeAegis 防护拦截</h1><p>当前请求触发了边缘安全策略。如果您认为这是误报，请联系站点管理员并提供以下规则编号。</p><div class="meta">Rule: {{ruleId}}</div></main></body>
</html>`;

export function createShield(config = {}, runtime = {}) {
  const limits = {
    maxBodyBytes: config.limits?.maxBodyBytes ?? 1024 * 1024,
    maxUrlLength: config.limits?.maxUrlLength ?? 2048,
    maxConcurrentRequests: config.limits?.maxConcurrentRequests ?? 512,
    upstreamTimeoutMs: config.limits?.upstreamTimeoutMs ?? 10000
  };

  const publicHosts = new Set((config.publicHosts || []).map((h) => h.toLowerCase()));
  const rateLimiter = new RateLimiter(config.rateLimit || {});
  const waf = createWafEngine(config.waf || {});
  const router = createRouter(config.routes || []);
  const proxy = createProxyHandler({
    timeoutMs: limits.upstreamTimeoutMs,
    fetchImpl: runtime.fetch || globalThis.fetch
  });
  const functions = runtime.functions || {};
  const securityHeaders = Object.entries(config.securityHeaders || {});
  const onEvent = typeof runtime.onEvent === "function" ? runtime.onEvent : null;
  const html403 = runtime.html403 || DEFAULT_403_HTML;

  let activeRequests = 0;
  const stats = {
    totalRequests: 0,
    blockedWaf: 0,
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
    const accept = request.headers.get("accept") || "";
    const extra = { "cache-control": "no-store", "x-edgeaegis-rule": ruleId };
    if (retryAfter) extra["retry-after"] = String(retryAfter);

    if (accept.includes("text/html")) {
      return applySecurityHeaders(
        new Response(html403.replace("{{ruleId}}", ruleId), {
          status,
          headers: { "content-type": "text/html; charset=utf-8" }
        }),
        extra
      );
    }
    return applySecurityHeaders(
      Response.json({ error: code, rule: ruleId }, { status }),
      extra
    );
  }

  async function readBoundedBody(request, maxBytes) {
    if (!request.body) return new Uint8Array(0);
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return null; // 超出上限
      }
      chunks.push(value);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (let i = 0; i < chunks.length; i++) {
      merged.set(chunks[i], offset);
      offset += chunks[i].byteLength;
    }
    return merged;
  }

  async function handle(request, ctx = {}) {
    stats.totalRequests += 1;

    // 1. 高并发背压保护
    if (activeRequests >= limits.maxConcurrentRequests) {
      stats.rejectedOverload += 1;
      return Response.json(
        { error: "server_overloaded", message: "Too many concurrent requests" },
        { status: 503, headers: { "cache-control": "no-store", "retry-after": "1" } }
      );
    }

    activeRequests += 1;
    try {
      // 2. URL 与 Host 边界检查
      if (request.url.length > limits.maxUrlLength) {
        return Response.json({ error: "uri_too_long" }, { status: 414 });
      }
      const url = new URL(request.url);
      if (publicHosts.size > 0 && !publicHosts.has(url.host.toLowerCase()) && !publicHosts.has(url.hostname.toLowerCase())) {
        return Response.json({ error: "unknown_host" }, { status: 421 });
      }

      const contentLengthHeader = request.headers.get("content-length");
      if (contentLengthHeader) {
        const len = Number(contentLengthHeader);
        if (!Number.isFinite(len) || len < 0 || len > limits.maxBodyBytes) {
          return Response.json({ error: "payload_too_large" }, { status: 413 });
        }
      }

      // 3. 路由与 HTTP 方法匹配
      const route = router.match(url.hostname, url.pathname);
      if (!route) {
        return applySecurityHeaders(Response.json({ error: "route_not_found" }, { status: 404 }));
      }
      if (!route.methods.has(request.method.toUpperCase())) {
        return applySecurityHeaders(Response.json({ error: "method_not_allowed" }, { status: 405 }));
      }

      // 4. 客户端 IP 提取（优先信任云平台/Node 传入的 verifiedClientIp）
      const clientIp =
        ctx.clientIp ||
        request.headers.get("cf-connecting-ip") ||
        request.headers.get("x-real-ip") ||
        "127.0.0.1";

      // 5. 限流与封禁检查
      const allowlisted = waf.isAllowlisted(url.pathname, clientIp);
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
          bodyBytes = await readBoundedBody(request, limits.maxBodyBytes);
          if (bodyBytes === null) {
            return Response.json({ error: "payload_too_large" }, { status: 413 });
          }
          const sliceLen = Math.min(bodyBytes.byteLength, waf.maxInspectBodyBytes);
          bodyText = new TextDecoder().decode(bodyBytes.subarray(0, sliceLen));
        }

        const hit = waf.inspect({
          pathname: url.pathname,
          search: url.search,
          userAgent: request.headers.get("user-agent") || "",
          bodyText,
          headers: Array.from(request.headers, ([name, value]) => name + ": " + value).join("\n")
        });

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
            return makeBlockedResponse(request, 403, "waf_blocked", hit.rule.id);
          }
        }
      }

      // 7. 分发目标：本地业务函数 vs 上游反向代理
      if (route.target.startsWith("function:")) {
        stats.functionCalls += 1;
        const fnName = route.target.slice("function:".length);
        const fn = functions[fnName];
        if (!fn) {
          return applySecurityHeaders(Response.json({ error: "function_not_found", function: fnName }, { status: 500 }));
        }
        const res = await fn(request, { url, clientIp, stats, env: ctx.env || {} });
        return applySecurityHeaders(res);
      }

      stats.proxied += 1;
      const proxiedRes = await proxy(request, url, route, bodyBytes);
      return applySecurityHeaders(proxiedRes);
    } finally {
      activeRequests -= 1;
    }
  }

  return {
    handle,
    getStats: () => ({ ...stats, activeRequests, trackedIps: rateLimiter.trackedCount })
  };
}
