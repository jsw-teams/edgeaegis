/**
 * EdgeAegis 核心防护管道 (Web Standard Fetch API 兼容，跨所有云平台与 Node 共享)
 *
 * 请求执行顺序（低开销优先短路）：
 * 1. 并发背压信号量检查 (O(1) 整型计数，防雪崩)
 * 2. 边界检查 (URL 长度、Host 白名单、Content-Length 上限)
 * 3. 路由匹配 (O(1) 精确 Map -> 最长前缀) & 方法校验
 * 4. 静态 CIDR IP 组阻断 / 限流与封禁检查 (O(1) LRU)
 * 5. 跨请求行为关联与自适应风险决策（observe / rate_limit / challenge / block / temp_ban）
 * 6. 可选共享情报高置信阻断 & CVE 虚拟补丁（临时缓解层）
 * 7. 完整 OWASP CRS / SecLang 或显式选择的本地规则引擎（白名单与挑战通过均不跳过 CRS）
 * 8. 分发至同运行时业务函数或流式反向代理，响应检查与安全响应头
 */
import { sanitizeIntelSignal } from "./shared-intel.js";
import { createErrorPageResponse, validateErrorPage } from "./error-pages.js";
import { createFunctionContext } from "./function-registry.js";
import { createFirewallModules } from "./firewall/modules.js";
import { createRouter } from "./router.js";

const UTF8_DECODER = new TextDecoder();
const NOOP = () => {};
const NATIVE_RULE_ID = /^seclang-\d{1,12}$/;


function inferCategory(ruleId = "") {
  const id = String(ruleId).toLowerCase();
  if (id.includes("942") || id.includes("sqli")) return "sqli";
  if (id.includes("941") || id.includes("xss")) return "xss";
  if (id.includes("932") || id.includes("cmd") || id.includes("rce")) return "rce";
  if (id.includes("930") || id.includes("lfi") || id.includes("traversal")) return "lfi";
  if (id.includes("ssrf")) return "ssrf";
  if (id.includes("913") || id.includes("bot") || id.includes("scanner")) return "scanner";
  if (id.includes("vpatch") || id.includes("cve")) return "cve";
  if (id.includes("intel")) return "intel";
  if (id.includes("920") || id.includes("921")) return "protocol";
  return "custom";
}

export function createShield(config = {}, runtime = {}) {
  const limits = {
    maxBodyBytes: config.limits?.maxBodyBytes ?? 1024 * 1024,
    maxBufferedBodyBytes: config.limits?.maxBufferedBodyBytes ?? 16 * 1024 * 1024,
    maxUrlLength: config.limits?.maxUrlLength ?? 2048,
    maxHeadersCount: config.limits?.maxHeadersCount ?? 64,
    maxConcurrentRequests: config.limits?.maxConcurrentRequests ?? 128,
    maxQueuedRequests: config.limits?.maxQueuedRequests ?? 128,
    maxQueueWaitMs: config.limits?.maxQueueWaitMs ?? 25,
    upstreamTimeoutMs: config.limits?.upstreamTimeoutMs ?? 10000
  };
  for (const [name, value, minimum, maximum] of [
    ["maxBodyBytes", limits.maxBodyBytes, 1, 1024 * 1024 * 1024],
    ["maxBufferedBodyBytes", limits.maxBufferedBodyBytes, 1024, 64 * 1024 * 1024],
    ["maxUrlLength", limits.maxUrlLength, 128, 65536],
    ["maxHeadersCount", limits.maxHeadersCount, 8, 256],
    ["maxConcurrentRequests", limits.maxConcurrentRequests, 1, 10000],
    ["maxQueuedRequests", limits.maxQueuedRequests, 0, 10000],
    ["maxQueueWaitMs", limits.maxQueueWaitMs, 1, 250],
    ["upstreamTimeoutMs", limits.upstreamTimeoutMs, 1, 120000]
  ]) {
    if (!Number.isSafeInteger(value) || value < minimum || value > maximum)
      throw new RangeError(`limits.${name} must be an integer from ${minimum} to ${maximum}`);
  }

  const publicHosts = new Set((config.publicHosts || []).map((h) => h.toLowerCase()));
  const firewallRegistry = runtime.firewallModules || createFirewallModules(config, {
    ...runtime,
    // Validate static route configuration before module isolation. The unified
    // platform entry already isolates individual malformed route rows here.
    router: createRouter(config.routes || [], config.proxy || {}, {
      autoAdaptiveIds: runtime.autoAdaptiveIds === true,
    }),
  });
  const {
    l0: rateLimiter,
    risk: adaptiveRisk,
    challenge: challengeEngine,
    "virtual-patches": virtualPatchEngine,
    "shared-intel": sharedIntel,
    l1: ipGroups,
    waf,
    crs: wafInspector,
    routing: router,
    proxy,
    l2: adaptive,
    "reviewed-l0": reviewed,
  } = firewallRegistry.modules;
  const crsEnabled = config.waf?.engine === "crs";
  // Derive custom-rule inspection requirements once per shield, not per request.
  const crsCustomRules = crsEnabled && Array.isArray(config.waf?.customRules)
    ? config.waf.customRules
    : [];
  const hasCrsCustomRules = crsCustomRules.some((rule) =>
    rule && rule.id && rule.pattern instanceof RegExp &&
    ["path", "query", "body", "ua", "headers"].includes(rule.target || "path")
  );
  const hasCrsCustomBodyRules = crsCustomRules.some((rule) =>
    rule && rule.id && rule.pattern instanceof RegExp && rule.target === "body"
  );
  const hasCrsCustomHeaderRules = crsCustomRules.some((rule) =>
    rule && rule.id && rule.pattern instanceof RegExp && rule.target === "headers"
  );
  const onAdaptiveReport = typeof runtime.onAdaptiveReport === "function" ? runtime.onAdaptiveReport : null;
  const onIpBan = typeof runtime.onIpBan === "function" ? runtime.onIpBan : null;
  const reportedAdaptiveEvidence = new Set();
  const functions = runtime.functions || {};
  const securityHeaders = Object.entries(config.securityHeaders || {});
  const onEvent = typeof runtime.onEvent === "function" ? runtime.onEvent : null;
  const eventEnvBindings = new Set();
  for (const binding of runtime.eventEnvBindings || []) {
    if (typeof binding !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(binding)) {
      throw new TypeError("eventEnvBindings must contain uppercase environment binding names");
    }
    eventEnvBindings.add(binding);
  }
  const htmlErrors = { ...(config.errorPages || {}), ...(runtime.htmlErrors || {}) };
  for (const [name, page] of Object.entries(htmlErrors)) {
    if (!/^(?:4xx|5xx|403|404|[45]\d\d)$/.test(name))
      throw new Error(`Unsupported static error page key: ${name}`);
    validateErrorPage(page, name);
  }

  function emitEvent(event, requestContext) {
    if (!onEvent) return;
    try {
      onEvent(event, requestContext);
    } catch {
      // Event subscribers are observational; failures must not affect a request.
    }
  }

  function observeAdaptive(routeId, outcome, ruleId, clientIp, runtimeContext) {
    if (!adaptive || !routeId) return;
    try {
      // The observer receives only configured IDs and a classified outcome; never request data.
      adaptive.observe({ routeId, outcome, ruleId });
      if (outcome === "accepted" && typeof adaptive.observeClient === "function") {
        adaptive.observeClient({ routeId, clientIp });
      }
      if (onAdaptiveReport) {
        for (const report of adaptive.evaluate(routeId)) {
          if ((!report.reviewSuggested && !report.anomalyDetected) || !report.evidenceId ||
              reportedAdaptiveEvidence.has(report.evidenceId)) continue;
          if (reportedAdaptiveEvidence.size >= 512)
            reportedAdaptiveEvidence.delete(reportedAdaptiveEvidence.values().next().value);
          reportedAdaptiveEvidence.add(report.evidenceId);
          try {
            onAdaptiveReport(report, {
              env: runtimeContext?.env,
              executionContext: runtimeContext?.ctx,
            });
          } catch { /* Reporting is observational and cannot change the request. */ }
        }
      }
    } catch {
      // Optional observer failures never affect local inspection or the response.
    }
  }

  function safeEventEnv(env) {
    const selected = Object.create(null);
    if (!env || !eventEnvBindings.size) return selected;
    for (const name of eventEnvBindings) {
      if (Object.hasOwn(env, name)) selected[name] = env[name];
    }
    return selected;
  }

  let activeRequests = 0;
  const admissionQueue = [];
  let bufferedBodyBytes = 0;
  let largeBodyBufferActive = false;
  const bufferWaiters = [];
  const largeBodyWaiters = [];
  const stats = {
    totalRequests: 0,
    blockedWaf: 0,
    blockedIpGroups: 0,
    blockedRateLimit: 0,
    blockedReviewed: 0,
    blockedAdaptive: 0,
    blockedAdaptiveRisk: 0,
    challengedRequests: 0,
    blockedVirtualPatch: 0,
    blockedSharedIntel: 0,
    rejectedOverload: 0,
    queuedRequests: 0,
    queueTimeouts: 0,
    proxied: 0,
    functionCalls: 0,
    moduleUnavailable: 0,
  };
  // Bounded process-local execution evidence. Timing only wraps the registered
  // business handler, so CRS, upstream network time, and response streaming are
  // not confused with function runtime.
  const functionRuntime = { calls: 0, failures: 0, totalMs: 0, maxMs: 0, buckets: [0, 0, 0, 0, 0] };
  function recordFunctionRuntime(durationMs, failed) {
    const duration = Math.max(0, Number.isFinite(durationMs) ? durationMs : 0);
    functionRuntime.calls += 1;
    if (failed) functionRuntime.failures += 1;
    functionRuntime.totalMs += duration;
    functionRuntime.maxMs = Math.max(functionRuntime.maxMs, duration);
    const bucket = duration <= 0.1 ? 0 : duration <= 0.5 ? 1 : duration <= 1 ? 2 : duration <= 5 ? 3 : 4;
    functionRuntime.buckets[bucket] += 1;
  }
  function functionRuntimeSnapshot() {
    const rank = Math.max(1, Math.ceil(functionRuntime.calls * 0.95));
    let count = 0;
    let p95UpperBoundMs = null;
    let p95Bucket = null;
    const bounds = [0.1, 0.5, 1, 5, null];
    const labels = ["<=0.1ms", "<=0.5ms", "<=1ms", "<=5ms", ">5ms"];
    for (let index = 0; index < functionRuntime.buckets.length; index++) {
      count += functionRuntime.buckets[index];
      if (count >= rank) {
        p95UpperBoundMs = bounds[index];
        p95Bucket = labels[index];
        break;
      }
    }
    return {
      calls: functionRuntime.calls,
      failures: functionRuntime.failures,
      meanMs: functionRuntime.calls ? functionRuntime.totalMs / functionRuntime.calls : 0,
      maxMs: functionRuntime.maxMs,
      p95Bucket,
      p95UpperBoundMs,
      buckets: [...functionRuntime.buckets],
    };
  }

  function admitRequest(request) {
    if (activeRequests < limits.maxConcurrentRequests) {
      activeRequests += 1;
      return Promise.resolve(true);
    }
    if (limits.maxQueuedRequests === 0 || admissionQueue.length >= limits.maxQueuedRequests) {
      stats.rejectedOverload += 1;
      return Promise.resolve(false);
    }
    stats.queuedRequests += 1;
    return new Promise((resolve) => {
      const waiter = { request, resolve, timer: undefined, abort: undefined, settled: false };
      const finish = (admitted, timedOut = false) => {
        if (waiter.settled) return;
        waiter.settled = true;
        clearTimeout(waiter.timer);
        request.signal.removeEventListener("abort", waiter.abort);
        if (!admitted) {
          const index = admissionQueue.indexOf(waiter);
          if (index >= 0) admissionQueue.splice(index, 1);
          if (timedOut) {
            stats.queueTimeouts += 1;
            stats.rejectedOverload += 1;
          }
        }
        resolve(admitted);
      };
      waiter.finish = finish;
      waiter.abort = () => finish(false);
      waiter.timer = setTimeout(() => finish(false, true), limits.maxQueueWaitMs);
      if (request.signal.aborted) {
        finish(false);
        return;
      }
      request.signal.addEventListener("abort", waiter.abort, { once: true });
      admissionQueue.push(waiter);
    });
  }

  function releaseRequestSlot() {
    while (admissionQueue.length) {
      const waiter = admissionQueue.shift();
      if (waiter.settled) continue;
      if (waiter.abort && waiter.request?.signal?.aborted) {
        waiter.finish(false);
        continue;
      }
      waiter.finish(true);
      return; // Transfer the occupied slot directly to the next queued request.
    }
    activeRequests = Math.max(0, activeRequests - 1);
  }

  function applySecurityHeaders(response, extraHeaders) {
    // Do not wrap an upgraded connection. The platform-owned WebSocket must be
    // returned as-is so its bidirectional stream remains attached.
    if (response.status === 101) return response;
    if (!securityHeaders.length && !extraHeaders) return response;
    const apply = (headers) => {
      for (let i = 0; i < securityHeaders.length; i++) {
        const [k, v] = securityHeaders[i];
        if (!headers.has(k)) headers.set(k, v);
      }
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, String(v));
      }
    };
    try {
      apply(response.headers);
      return response;
    } catch {
      const headers = new Headers(response.headers);
      apply(headers);
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
    }
  }

  function makeBlockedResponse(request, status, code, ruleId, retryAfter, extraHeaders) {
    const extra = { "cache-control": "no-store", "x-edgeaegis-rule": ruleId, ...(extraHeaders || {}) };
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

  function reserveBuffer(bytes, signal) {
    if (signal?.aborted) return Promise.resolve(false);
    if (tryReserveBuffer(bytes)) return Promise.resolve(true);
    if (bytes > limits.maxBufferedBodyBytes) return Promise.resolve(false);
    return new Promise((resolve) => {
      const waiter = { bytes, signal, resolve, abort: undefined };
      waiter.abort = () => {
        const index = bufferWaiters.indexOf(waiter);
        if (index >= 0) bufferWaiters.splice(index, 1);
        signal?.removeEventListener("abort", waiter.abort);
        resolve(false);
      };
      signal?.addEventListener("abort", waiter.abort, { once: true });
      bufferWaiters.push(waiter);
      drainBufferWaiters();
    });
  }

  function drainBufferWaiters() {
    for (let index = 0; index < bufferWaiters.length;) {
      const waiter = bufferWaiters[index];
      if (waiter.signal?.aborted) {
        bufferWaiters.splice(index, 1);
        waiter.signal?.removeEventListener("abort", waiter.abort);
        waiter.resolve(false);
        continue;
      }
      if (bufferedBodyBytes + waiter.bytes <= limits.maxBufferedBodyBytes) {
        bufferWaiters.splice(index, 1);
        waiter.signal?.removeEventListener("abort", waiter.abort);
        bufferedBodyBytes += waiter.bytes;
        waiter.resolve(true);
        continue;
      }
      index++;
    }
  }

  function releaseBuffer(bytes) {
    if (bytes > 0) {
      bufferedBodyBytes -= bytes;
      drainBufferWaiters();
    }
  }

  function acquireLargeBodyBuffer(signal) {
    if (signal?.aborted) return Promise.resolve(undefined);
    return new Promise((resolve) => {
      const waiter = { signal, resolve, abort: undefined };
      waiter.abort = () => {
        const index = largeBodyWaiters.indexOf(waiter);
        if (index >= 0) largeBodyWaiters.splice(index, 1);
        signal?.removeEventListener("abort", waiter.abort);
        resolve(undefined);
      };
      signal?.addEventListener("abort", waiter.abort, { once: true });
      largeBodyWaiters.push(waiter);
      drainLargeBodyWaiters();
    });
  }

  function drainLargeBodyWaiters() {
    if (largeBodyBufferActive) return;
    while (largeBodyWaiters.length) {
      const waiter = largeBodyWaiters.shift();
      waiter.signal?.removeEventListener("abort", waiter.abort);
      if (waiter.signal?.aborted) {
        waiter.resolve(undefined);
        continue;
      }
      largeBodyBufferActive = true;
      let released = false;
      waiter.resolve(() => {
        if (released) return;
        released = true;
        largeBodyBufferActive = false;
        drainLargeBodyWaiters();
      });
      return;
    }
  }

  function cancelBody(body) {
    if (!body) return;
    try {
      void body.cancel().catch(() => {});
    } catch {
      // Cancellation is best effort; do not hold the request slot waiting on a stalled stream.
    }
  }

  async function readBoundedBody(request, maxBytes, contentLengthHeader) {
    if (!request.body) return { bytes: new Uint8Array(0), release: () => {} };
    const declaredLength = contentLengthHeader !== null && contentLengthHeader !== undefined && contentLengthHeader !== ""
      ? Number(contentLengthHeader)
      : undefined;
    if (declaredLength !== undefined && Number.isSafeInteger(declaredLength) && declaredLength > maxBytes) {
      cancelBody(request.body);
      return { error: "payload_too_large" };
    }

    const reader = request.body.getReader();
    let direct = undefined;
    let capacity = 0;
    let total = 0;
    let reservation = 0;
    let releaseLarge = undefined;
    let retained = false;
    const release = () => {
      if (reservation > 0) {
        releaseBuffer(reservation);
        reservation = 0;
      }
      releaseLarge?.();
      releaseLarge = undefined;
    };
    try {
      if (declaredLength !== undefined && Number.isSafeInteger(declaredLength)) {
        if (declaredLength > limits.maxBufferedBodyBytes) {
          releaseLarge = await acquireLargeBodyBuffer(request.signal);
          if (!releaseLarge) return { error: "request_aborted" };
          direct = new Uint8Array(declaredLength);
          capacity = declaredLength;
        } else {
          if (declaredLength && !await reserveBuffer(declaredLength, request.signal))
            return { error: "request_aborted" };
          reservation = declaredLength;
          direct = new Uint8Array(declaredLength);
          capacity = declaredLength;
        }
      }

      async function ensureCapacity(required) {
        if (direct && direct.byteLength >= required) return true;
        const nextCapacity = Math.min(maxBytes, Math.max(required, capacity ? capacity * 2 : Math.min(4096, maxBytes)));
        if (nextCapacity < required) return false;
        if (!releaseLarge &&
            (nextCapacity > limits.maxBufferedBodyBytes || reservation + nextCapacity > limits.maxBufferedBodyBytes)) {
          releaseLarge = await acquireLargeBodyBuffer(request.signal);
          if (!releaseLarge) return null;
          if (reservation) {
            releaseBuffer(reservation);
            reservation = 0;
          }
        } else if (!releaseLarge && nextCapacity) {
          if (!await reserveBuffer(nextCapacity, request.signal)) return null;
          reservation += nextCapacity;
        }
        const grown = new Uint8Array(nextCapacity);
        if (direct && total) grown.set(direct.subarray(0, total));
        if (!releaseLarge && direct && capacity) {
          releaseBuffer(capacity);
          reservation -= capacity;
        }
        direct = grown;
        capacity = nextCapacity;
        return true;
      }

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (total + value.byteLength > maxBytes) {
          cancelBody(reader);
          return { error: "payload_too_large" };
        }

        const capacityResult = await ensureCapacity(total + value.byteLength);
        if (capacityResult === null) return { error: "request_aborted" };
        if (!capacityResult) {
          cancelBody(reader);
          return { error: "payload_too_large" };
        }
        direct.set(value, total);
        total += value.byteLength;
      }

      const bytes = direct ? direct.subarray(0, total) : new Uint8Array(0);
      retained = true;
      return { bytes, release };
    } finally {
      reader.releaseLock();
      if (!retained) release();
    }
  }

  async function finalizeResponse(request, response, { clientIp, path, skipWaf, requestContext, riskMeta, adaptiveRouteId, runtimeContext }) {
    if (response.status === 101) return response;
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
        adaptiveRouteId = undefined;
        stats.blockedWaf += 1;
        emitEvent({
          type: "waf_hit",
          mode: waf.mode,
          ip: clientIp,
          path,
          ruleId: hit.rule.id,
          target: hit.target,
        }, requestContext);
        if (waf.mode === "block") {
          const nonAttackResponseFailure = response.status >= 500 || hit.status >= 500 ||
            hit.rule.id === "seclang-response-size-limit" ||
            hit.rule.id === "seclang-response-inspection-failed";
          if (!nonAttackResponseFailure) {
            rateLimiter.recordAttack(clientIp);
            adaptiveRisk.attack(clientIp, Date.now(), {
              ...riskMeta,
              ruleId: hit.rule.id,
              category: inferCategory(hit.rule.id),
              severity: "high",
              path,
            });
          }
          cancelBody(response.body);
          return makeBlockedResponse(request, hit.status || 403, "waf_blocked", hit.rule.id);
        }
      }
    }
    if (response.status >= 500 && response.status <= 599) {
      emitEvent({ type: "upstream_error", ip: clientIp, path, status: response.status }, requestContext);
      cancelBody(response.body);
      const safeStatus = response.status === 503 || response.status === 504 ? response.status : 502;
      return makeErrorResponse(request, safeStatus, "upstream_error");
    }
    if (adaptiveRouteId && ((response.status >= 200 && response.status < 300) || response.status === 304)) {
      observeAdaptive(adaptiveRouteId, "accepted", undefined, clientIp, runtimeContext);
    }
    return applySecurityHeaders(response);
  }

  async function handle(request, ctx = {}) {
    stats.totalRequests += 1;
    const requestContext = onEvent ? {
      // Runtime secrets are not observable by event subscribers. Platforms
      // may explicitly allowlist non-secret bindings such as a service binding.
      env: safeEventEnv(ctx.env),
      ctx: ctx.ctx,
      rayId: ctx.rayId,
      requestId: ctx.requestId,
      method: request.method,
      clientIp: ctx.clientIp || "",
    } : undefined;

    // 1. Smooth short bursts with a small, bounded queue before returning overload.
    if (!await admitRequest(request)) {
      const response = makeErrorResponse(request, 503, "server_overloaded");
      response.headers.set("retry-after", "1");
      return response;
    }

    let releaseBodyReservation = NOOP;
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

      // 3. 路由与 HTTP 方法匹配
      const route = router.match(url.hostname, url.pathname);
      if (!route) {
        return makeErrorResponse(request, 404, "route_not_found");
      }
      if (!route.methods.has(request.method.toUpperCase())) {
        return applySecurityHeaders(Response.json({ error: "method_not_allowed" }, { status: 405 }));
      }

      // Module initialization failures are isolated. A failed required control
      // blocks registered routes, while the outer route gate can still return
      // the static 404 for paths that have no configured destination.
      const failedCriticalModule = firewallRegistry.getCriticalFailure?.();
      if (failedCriticalModule) {
        stats.moduleUnavailable += 1;
        const response = makeErrorResponse(request, 503, "firewall_temporarily_unavailable");
        response.headers.set("retry-after", "1");
        return response;
      }

      const routeMaxBodyBytes = route.maxBodyBytes ?? limits.maxBodyBytes;
      const contentLengthHeader = request.headers.get("content-length");
      if (contentLengthHeader) {
        const len = Number(contentLengthHeader);
        if (!Number.isSafeInteger(len) || len < 0 || len > routeMaxBodyBytes) {
          return makeErrorResponse(request, 413, "payload_too_large");
        }
      }

      // 4. 客户端 IP 提取（优先信任云平台/Node 传入的 verifiedClientIp）
      const clientIp = ctx.clientIp || "";
      const riskMeta = {
        method: request.method,
        userAgent: request.headers.get("user-agent") || "",
        sessionId: ctx.sessionId || "",
      };

      // Static IP groups short-circuit before per-instance rate tracking and
      // body inspection, independent of paid provider-side IP-group APIs.
      const ipGroupMatch = ipGroups.match(clientIp);
      if (ipGroupMatch?.action === "block") {
        stats.blockedIpGroups += 1;
        emitEvent({ type: "ip_group_block", ip: clientIp, path: url.pathname, groupId: ipGroupMatch.id }, requestContext);
        return makeBlockedResponse(request, 403, "ip_group_blocked", `ip-group-${ipGroupMatch.id}`);
      }

      // 5. 限流、封禁与自适应风险决策
      const rateLimitExempt = ipGroupMatch?.action === "allow" || waf.isAllowlisted(url.pathname, clientIp);
      const skipWaf = !wafInspector && rateLimitExempt;

      if (!rateLimitExempt) {
        const risk = adaptiveRisk.observe(clientIp, url.pathname, Date.now(), riskMeta);
        if (risk.blocked) {
          stats.blockedAdaptiveRisk += 1;
          emitEvent({
            type: "adaptive_risk",
            action: risk.action,
            ip: clientIp,
            path: url.pathname,
            score: risk.score,
            reason: risk.reason,
            factors: risk.factors,
            policyVersion: risk.policyVersion,
          }, requestContext);
          return makeBlockedResponse(request, risk.action === "temp_ban" ? 403 : 429, "adaptive_risk", "adaptive-risk");
        }
        if (risk.challenged && challengeEngine.enabled) {
          const presented = request.headers.get("x-edgeaegis-challenge");
          let verified = false;
          if (presented) {
            const check = await challengeEngine.verifyChallengeToken(presented, {
              sessionBind: riskMeta.sessionId || clientIp,
              purpose: "browser",
              scope: url.pathname,
              proof: request.headers.get("x-edgeaegis-proof") || "",
            });
            verified = check.valid;
          }
          if (!verified) {
            const issued = await challengeEngine.issueChallenge({
              identity: clientIp,
              sessionBind: riskMeta.sessionId || clientIp,
              purpose: "browser",
              scope: url.pathname,
            });
            if (!issued.issued) return makeBlockedResponse(request, 429, "challenge_unavailable", "edgeaegis-challenge");
            if (issued.issued) {
              stats.challengedRequests += 1;
              emitEvent({
                type: "challenge_issued",
                ip: clientIp,
                path: url.pathname,
                score: risk.score,
                policyVersion: risk.policyVersion,
              }, requestContext);
              return makeBlockedResponse(request, 403, "challenge_required", "edgeaegis-challenge", undefined, {
                "x-edgeaegis-challenge-token": issued.token,
                "x-edgeaegis-challenge-expires": String(issued.expiresAt),
                "x-edgeaegis-challenge-bits": String(issued.workBits),
              });
            }
          } else {
            // 挑战通过仅适度缓解风险分与更新 TTL，绝不跳过下方完整 CRS 检测
            adaptiveRisk.recordChallengePass(clientIp, Date.now(), riskMeta);
          }
        }
        if (risk.rateLimited) {
          stats.blockedRateLimit += 1;
          emitEvent({
            type: "adaptive_risk",
            action: "rate_limit",
            ip: clientIp,
            path: url.pathname,
            score: risk.score,
            reason: risk.reason,
            factors: risk.factors,
            policyVersion: risk.policyVersion,
          }, requestContext);
          return makeBlockedResponse(request, 429, "adaptive_rate_limit", "adaptive-risk", 5);
        }

        const rate = rateLimiter.check(clientIp);
        if (!rate.allowed) {
          stats.blockedRateLimit += 1;
          emitEvent({ type: "rate_limit", ip: clientIp, path: url.pathname, reason: rate.reason }, requestContext);
          return makeBlockedResponse(request, 429, rate.reason, "rate-limit", rate.retryAfter);
        }
      }

      // 6. WAF 检测。完整 CRS 不受限流白名单或挑战通过影响。
      let bodyBytes;
      const keepBodyForResponseInspection = !skipWaf && waf.enabled &&
        wafInspector?.stats?.responseRequiresRequestBody === true;
      // Neither review nor observation applies to uninspected routes, exemptions or preflight.
      const adaptiveEligible = (adaptive || reviewed) && route.adaptiveId && wafInspector && !skipWaf && waf.mode === "block" &&
        (!request.body || waf.inspectBody) &&
        request.method !== "OPTIONS" && !rateLimitExempt;
      let adaptiveRouteId = adaptiveEligible ? route.adaptiveId : undefined;
      if (!skipWaf && waf.enabled) {
        let bodyText = "";
        const hasBody = request.method !== "GET" && request.method !== "HEAD";
        const inspectRequestBody = hasBody && waf.inspectBody;
        // Run CRS request-header/URI rules before consuming an upload stream.
        // A confirmed phase-1 block can terminate a malicious large upload
        // without allocating its body; phase 2 still runs on the complete body
        // for every request that passes this gate.
        let hit = wafInspector?.inspectHeaders?.({
          request,
          clientIp,
          inspectBody: waf.inspectBody,
        }) ?? null;
        if (!hit && inspectRequestBody) {
          const lightInspectionLimit = wafInspector ? routeMaxBodyBytes : Math.min(routeMaxBodyBytes, waf.maxInspectBodyBytes);
          const declaredLength = Number(request.headers.get("content-length"));
          if (!wafInspector && Number.isFinite(declaredLength) && declaredLength > lightInspectionLimit) {
            cancelBody(request.body);
            return makeErrorResponse(request, 413, "body_inspection_limit");
          }
          const buffered = await readBoundedBody(request, lightInspectionLimit, contentLengthHeader);
          if (buffered.error === "request_aborted") return makeErrorResponse(request, 400, "request_body_interrupted");
          if (buffered.error === "payload_too_large") {
            const reason = !wafInspector && lightInspectionLimit < limits.maxBodyBytes
              ? "body_inspection_limit"
              : "payload_too_large";
            return makeErrorResponse(request, 413, reason);
          }
          bodyBytes = buffered.bytes;
          releaseBodyReservation = buffered.release;
          // CRS consumes the original bounded bytes so its JSON, XML, form, and
          // multipart processors see the complete accepted body without an
          // additional UTF-8 decode or the legacy 64 KiB light-engine cap.
          if (!wafInspector) {
            bodyText = UTF8_DECODER.decode(bodyBytes);
          }
        }

        // 6a. 可选 CVE 虚拟补丁（临时缓解层，仅已验证且启用的规则才会拦截）
        if (virtualPatchEngine.enabled) {
          const vHit = virtualPatchEngine.inspect({
            method: request.method,
            pathname: url.pathname,
            search: url.search,
            bodyText: bodyBytes && virtualPatchEngine.requiresBody ? UTF8_DECODER.decode(bodyBytes) : bodyText,
            userAgent: riskMeta.userAgent,
            headers: virtualPatchEngine.requiresHeaders ? Array.from(request.headers, ([name,value]) => `${name}: ${value}`).join("\n") : "",
            clientIp,
          });
          if (vHit) {
            emitEvent({
              type: "virtual_patch_hit",
              mode: vHit.mode,
              ip: clientIp,
              path: url.pathname,
              ruleId: vHit.rule.id,
              cveId: vHit.cveId,
              temporaryMitigation: true,
            }, requestContext);
            if (vHit.enforced) {
              stats.blockedVirtualPatch += 1;
              if (!rateLimitExempt) {
                adaptiveRisk.attack(clientIp, Date.now(), {
                  ...riskMeta,
                  ruleId: vHit.rule.id,
                  category: "cve",
                  severity: vHit.severity,
                  path: url.pathname,
                });
              }
              return makeBlockedResponse(request, 403, "virtual_patch_blocked", vHit.rule.id);
            }
          }
        }

        const inspection = wafInspector
          ? { request, bodyBytes, clientIp, inspectBody: true }
          : {
              pathname: url.pathname,
              search: url.search,
              userAgent: riskMeta.userAgent,
              bodyText,
              bodyBytes,
              request,
              clientIp,
              headers: waf.inspectHeaders
                ? Array.from(request.headers, ([name, value]) => name + ": " + value).join("\n")
                : undefined
            };
        if (!hit) hit = wafInspector ? wafInspector.inspect(inspection) : waf.inspect(inspection);
        const confirmedInbound = Boolean(wafInspector && hit && !rateLimitExempt && waf.mode === "block" &&
          (hit.status ?? 403) === 403 && NATIVE_RULE_ID.test(hit.rule.id));
        if (!hit && wafInspector && hasCrsCustomRules) {
          const customBodyText = hasCrsCustomBodyRules && bodyBytes
            ? UTF8_DECODER.decode(bodyBytes)
            : "";
          hit = waf.inspect({
            pathname: url.pathname,
            search: url.search,
            userAgent: riskMeta.userAgent,
            bodyText: customBodyText,
            headers: hasCrsCustomHeaderRules
              ? Array.from(request.headers, ([name, value]) => name + ": " + value).join("\n")
              : "",
          });
        }

        if (hit) {
          if (confirmedInbound) observeAdaptive(adaptiveRouteId, "confirmed", hit.rule.id, clientIp, ctx);
          adaptiveRouteId = undefined;
          stats.blockedWaf += 1;
          const category = inferCategory(hit.rule.id);
          emitEvent({
            type: "waf_hit",
            mode: waf.mode,
            ip: clientIp,
            path: url.pathname,
            ruleId: hit.rule.id,
            confirmedInbound,
            target: hit.target,
            category,
          }, requestContext);
          // Only apply a shared-intel block when a local rule has independently
          // matched and the deployment explicitly enabled high-confidence action.
          // This preserves full CRS execution and avoids unauthenticated IP-only bans.
          const fingerprint = (sharedIntel.uploadEnabled ||
            sharedIntel.autoApplyMode === "high_confidence_block")
            ? sanitizeIntelSignal({
                category, ruleId: hit.rule.id, pathTemplate: url.pathname,
              }).sigHash
            : "";
          if (sharedIntel.uploadEnabled) {
            sharedIntel.queueSignal({
              category,
              ruleId: hit.rule.id,
              pathTemplate: url.pathname,
              confidence: 0.9,
              actionHint: waf.mode === "block" ? "block" : "observe",
            });
          }
          if (!rateLimitExempt && sharedIntel.autoApplyMode === "high_confidence_block") {
            const intelHit = sharedIntel.lookup(fingerprint);
            if (intelHit?.action === "block") {
              stats.blockedSharedIntel += 1;
              emitEvent({
                type: "shared_intel_block",
                ip: clientIp, path: url.pathname, ruleId: hit.rule.id,
                confidence: intelHit.confidence, sourcesCount: intelHit.sourcesCount,
              }, requestContext);
              return makeBlockedResponse(request, hit.status || 403, "shared_intel_blocked", "shared-intel");
            }
          }
          if (waf.mode === "block") {
            if (!rateLimitExempt) {
              const tempBanned = rateLimiter.recordAttack(clientIp);
              adaptiveRisk.attack(clientIp, Date.now(), {
                ...riskMeta,
                ruleId: hit.rule.id,
                category,
                severity: "high",
                path: url.pathname,
              });
              if (tempBanned && onIpBan) {
                try {
                  onIpBan(clientIp, { env: ctx.env, executionContext: ctx.ctx });
                } catch { /* Remote L1 synchronization cannot change the local block. */ }
              }
            }
            return makeBlockedResponse(request, hit.status || 403, "waf_blocked", hit.rule.id);
          }
        }
      }

      // 7. 分发目标：本地业务函数 vs 上游反向代理
      let reviewedPolicyApplied = false;
      if (reviewed && adaptiveEligible) {
        let decision;
        try { decision = reviewed.check({ routeId: route.adaptiveId, clientIp, env: ctx.env }); }
        catch { /* An optional control-plane effect cannot weaken the existing policy or force an outage. */ }
        reviewedPolicyApplied = decision?.policyApplied === true;
        if (decision?.allowed === false && Number.isSafeInteger(decision.retryAfter) &&
            decision.retryAfter >= 1 && decision.retryAfter <= 3600) {
          stats.blockedReviewed += 1;
          emitEvent({ type: "adaptive_limit", routeId: route.adaptiveId, status: 429 }, requestContext);
          return makeBlockedResponse(request, 429, "adaptive_rate_exceeded", "adaptive-reviewed", decision.retryAfter);
        }
      }
      if (!reviewedPolicyApplied && adaptive && typeof adaptive.check === "function" && adaptiveRouteId) {
        let decision;
        try { decision = adaptive.check({ routeId: adaptiveRouteId, clientIp }); }
        catch { /* The bounded learned limiter cannot weaken the full CRS path. */ }
        if (decision?.allowed === false && Number.isSafeInteger(decision.retryAfter) &&
            decision.retryAfter >= 1 && decision.retryAfter <= 3600) {
          stats.blockedAdaptive += 1;
          emitEvent({
            type: "adaptive_limit",
            routeId: adaptiveRouteId,
            ...(decision.evidenceId ? { evidenceId: decision.evidenceId } : {}),
            status: 429,
          }, requestContext);
          return makeBlockedResponse(request, 429, "adaptive_rate_exceeded", "adaptive-l2", decision.retryAfter);
        }
      }

      if (route.target.startsWith("function:")) {
        stats.functionCalls += 1;
        const fnName = route.target.slice("function:".length);
        const fn = Object.hasOwn(functions, fnName) ? functions[fnName] : undefined;
        if (typeof fn !== "function") return makeErrorResponse(request, 500, "function_not_found");
        let functionRequest = bodyBytes === undefined ? request : new Request(request, { body: bodyBytes });
        const functionContext = createFunctionContext(route, {
          env: ctx.env,
          executionContext: ctx.ctx,
          url,
          clientIp,
          rayId: ctx.rayId,
          requestId: ctx.requestId,
          method: request.method,
          signal: request.signal,
        });
        const startedAt = globalThis.performance?.now?.() ?? Date.now();
        let functionFailed = false;
        let res;
        try {
          res = await fn(functionRequest, Object.freeze({
            ...functionContext,
            stats: Object.freeze({ ...stats }),
          }));
        } catch (error) {
          functionFailed = true;
          throw error;
        } finally {
          const finishedAt = globalThis.performance?.now?.() ?? Date.now();
          recordFunctionRuntime(finishedAt - startedAt, functionFailed);
        }
        functionRequest = undefined;
        if (!keepBodyForResponseInspection) {
          bodyBytes = undefined;
          releaseBodyReservation();
          releaseBodyReservation = NOOP;
        }
        return finalizeResponse(request, res, { clientIp, path: url.pathname, skipWaf, requestContext, riskMeta, adaptiveRouteId, runtimeContext: ctx });
      }

      stats.proxied += 1;
      const proxiedRes = await proxy(request, url, route, bodyBytes);
      if (!keepBodyForResponseInspection) {
        bodyBytes = undefined;
        releaseBodyReservation();
        releaseBodyReservation = NOOP;
      }
      return finalizeResponse(request, proxiedRes, { clientIp, path: url.pathname, skipWaf, requestContext, riskMeta, adaptiveRouteId, runtimeContext: ctx });
    } catch (error) {
      let path = "/";
      try { path = new URL(request.url).pathname; } catch { /* Keep the safe fallback path. */ }
      emitEvent({
        type: "internal_error",
        path,
        errorName: error instanceof Error ? error.name : "UnknownError",
      }, requestContext);
      return makeErrorResponse(request, 500, "internal_error");
    } finally {
      releaseBodyReservation();
      releaseRequestSlot();
    }
  }

  return {
    handle,
    engines: {
      adaptiveRisk,
      challengeEngine,
      virtualPatchEngine,
      sharedIntel,
    },
    getStats: () => ({
      ...stats,
      functionRuntime: functionRuntimeSnapshot(),
      activeRequests,
      admissionQueueLength: admissionQueue.length,
      bufferedBodyBytes,
      largeBodyBufferActive,
      largeBodyBufferWaiters: largeBodyWaiters.length,
      trackedIps: rateLimiter.trackedCount,
      bannedIps: rateLimiter.bannedCount,
      adaptiveRisk: adaptiveRisk.getStats(),
      challenge: challengeEngine.getStats(),
      virtualPatches: virtualPatchEngine.getStats(),
      sharedIntel: sharedIntel.getStats(),
      proxy: proxy.getStats?.() || {},
      firewallModules: firewallRegistry.getStatus?.() || {},
    }),
    getAdaptiveReport: () => adaptive?.evaluate?.() ?? [],
  };
}
