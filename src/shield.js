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
 * 7. 共享 CRS 特征选取 + 有界流式请求检查（白名单与挑战通过均不跳过检查）
 * 8. 分发至同运行时业务函数或流式反向代理，响应检查与安全响应头
 */
import { sanitizeIntelSignal } from "./shared-intel.js";
import { createErrorPageResponse, validateErrorPage } from "./error-pages.js";
import { createFunctionContext } from "./function-registry.js";
import { createFirewallModules } from "./firewall/modules.js";
import { createRouter } from "./router.js";
import { createRequestFeatureScannerForRequest, requestFeatureFamilies } from "./request-features.js";

const UTF8_DECODER = new TextDecoder();
const NOOP = () => {};
const NATIVE_RULE_ID = /^seclang-\d{1,12}$/;
const PARTIAL_CRS_SIGNAL_ID = /^edge-partial-(?:sqli-union-select|protocol-nul|lfi-path|restricted-file|sensitive-file|rce-command|ssrf-metadata|ssrf-loopback|php-wrapper|java-jndi|node-exec)$/;
const STREAM_INSPECTION_THRESHOLD_BYTES = 256 * 1024;
const UNKNOWN_BODY_STREAM_OPT_IN_BYTES = 1024 * 1024;

function createStreamInspectedRequest(request, maxBytes, scanner, enforce) {
  if (!request.body) throw new TypeError("stream inspection requires a request body");
  const reader = request.body.getReader();
  let bytesRead = 0;
  let completed = false;
  let cancelled = false;
  let hit;
  let failure;
  let cpuMs = 0;
  let prefaceBytes = 0;
  let prefaceReady = false;
  let pendingChunk;
  const prefaceChunks = [];
  const PREFACE_BYTES = 64 * 1024;
  const cancelReader = (reason) => {
    void reader.cancel(reason).finally(() => {
      try { reader.releaseLock(); } catch { /* already released */ }
    }).catch(() => {});
  };
  const scanChunk = (value) => {
    const startedAt = globalThis.performance?.now?.() ?? Date.now();
    const result = scanner.write(value);
    cpuMs += (globalThis.performance?.now?.() ?? Date.now()) - startedAt;
    hit = result.hits[0];
    return result;
  };
  const finishScan = () => {
    const startedAt = globalThis.performance?.now?.() ?? Date.now();
    const result = scanner.finish();
    cpuMs += (globalThis.performance?.now?.() ?? Date.now()) - startedAt;
    completed = true;
    hit = result.hits[0];
    return result;
  };
  const inspectRequestBody = new ReadableStream({
    async pull(controller) {
      if (cancelled) return;
      try {
        if (!prefaceReady) {
          while (prefaceBytes < PREFACE_BYTES) {
            const item = await reader.read();
            if (item.done) {
              const result = finishScan();
              try { reader.releaseLock(); } catch { /* already released */ }
              if (enforce && hit) {
                const error = new Error("waf_stream_block");
                error.name = "WafStreamBlockError";
                controller.error(error);
                return;
              }
              prefaceReady = true;
              for (const chunk of prefaceChunks) controller.enqueue(chunk);
              controller.close();
              return;
            }
            bytesRead += item.value.byteLength;
            if (bytesRead > maxBytes) {
              failure = { name: "PayloadTooLargeError", code: "payload_too_large" };
              cancelReader(failure);
              const error = new Error(failure.code);
              error.name = failure.name;
              controller.error(error);
              return;
            }
            scanChunk(item.value);
            if (enforce && hit) {
              cancelReader(hit);
              const error = new Error(hit.id);
              error.name = "WafStreamBlockError";
              controller.error(error);
              return;
            }
            const remaining = PREFACE_BYTES - prefaceBytes;
            const prefixPart = item.value.subarray(0, remaining);
            prefaceChunks.push(prefixPart);
            prefaceBytes += prefixPart.byteLength;
            if (item.value.byteLength > prefixPart.byteLength)
              pendingChunk = item.value.subarray(prefixPart.byteLength);
          }
          prefaceReady = true;
          for (const chunk of prefaceChunks) controller.enqueue(chunk);
          return;
        }

        if (pendingChunk) {
          const chunk = pendingChunk;
          pendingChunk = undefined;
          controller.enqueue(chunk);
          return;
        }
        const item = await reader.read();
        if (item.done) {
          const result = finishScan();
          try { reader.releaseLock(); } catch { /* already released */ }
          if (enforce && hit) {
            const error = new Error("waf_stream_block");
            error.name = "WafStreamBlockError";
            controller.error(error);
            return;
          }
          controller.close();
          return;
        }
        bytesRead += item.value.byteLength;
        if (bytesRead > maxBytes) {
          failure = { name: "PayloadTooLargeError", code: "payload_too_large" };
          cancelReader(failure);
          const error = new Error(failure.code);
          error.name = failure.name;
          controller.error(error);
          return;
        }
        scanChunk(item.value);
        if (enforce && hit) {
          cancelReader(hit);
          const error = new Error(hit.id);
          error.name = "WafStreamBlockError";
          controller.error(error);
          return;
        }
        controller.enqueue(item.value);
      } catch (error) {
        failure ||= { name: error?.name || "StreamError", code: "request_body_interrupted" };
        controller.error(error);
      }
    },
    async cancel(reason) {
      cancelled = true;
      try { await reader.cancel(reason); } catch { /* reader may already be cancelled */ }
      try { reader.releaseLock(); } catch { /* already released */ }
    },
  }, { highWaterMark: 0 });
  const init = { body: inspectRequestBody, duplex: "half" };
  const inspectedRequest = new Request(request, init);
  return Object.freeze({
    request: inspectedRequest,
    scanner,
    get hit() { return hit; },
    get failure() { return failure; },
    get bytesRead() { return bytesRead; },
    get cpuMs() { return cpuMs; },
    get completed() { return completed; },
    get cancelled() { return cancelled; },
    snapshot() { return scanner.snapshot(); },
    async cancel(reason) {
      cancelled = true;
      await reader.cancel(reason).catch(() => {});
      try { reader.releaseLock(); } catch { /* already released */ }
    },
  });
}


function inferCategory(ruleId = "") {
  const id = String(ruleId).toLowerCase();
  if (id.includes("942") || id.includes("sqli")) return "sqli";
  if (id.includes("941") || id.includes("xss")) return "xss";
  if (id.includes("932") || id.includes("cmd") || id.includes("rce")) return "rce";
  if (id.includes("930") || id.includes("lfi") || id.includes("traversal")) return "lfi";
  if (id.includes("ssrf")) return "ssrf";
  if (id.includes("php")) return "php";
  if (id.includes("java")) return "java";
  if (id.includes("node")) return "node";
  if (id.includes("913") || id.includes("bot") || id.includes("scanner")) return "scanner";
  if (id.includes("vpatch") || id.includes("cve")) return "cve";
  if (id.includes("intel")) return "intel";
  if (id.includes("920") || id.includes("921")) return "protocol";
  return "custom";
}

function learningRuleId(rule = {}) {
  const crsRuleId = String(rule.crsRuleId || "");
  return /^\d{1,12}$/.test(crsRuleId) ? `seclang-${crsRuleId}` : rule.id;
}

export function createShield(config = {}, runtime = {}) {
  const limits = {
    maxBodyBytes: config.limits?.maxBodyBytes ?? 1024 * 1024,
    maxBufferedBodyBytes: config.limits?.maxBufferedBodyBytes ?? 16 * 1024 * 1024,
    maxUrlLength: config.limits?.maxUrlLength ?? 2048,
    maxHeadersCount: config.limits?.maxHeadersCount ?? 64,
    maxConcurrentRequests: config.limits?.maxConcurrentRequests ?? 128,
    maxQueuedRequests: config.limits?.maxQueuedRequests ?? 128,
    maxQueuedPerClient: config.limits?.maxQueuedPerClient ?? 16,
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
    ["maxQueuedPerClient", limits.maxQueuedPerClient, 1, 10000],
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
  let requestSequence = 0;
  // Weighted, class-aware admission avoids letting one large upload sit in
  // front of short control requests. Each lane is FIFO; the lane scheduler is
  // weighted round robin (short:normal:large = 4:2:1). A source also has a
  // bounded number of queued slots, so one noisy neighbor cannot fill the
  // shared queue. All admitted requests still pass through the same CRS path.
  const admissionQueues = [[], [], []];
  const admissionSchedule = [0, 0, 0, 0, 1, 1, 2];
  const queuedByClient = new Map();
  let queuedRequestCount = 0;
  let admissionScheduleCursor = 0;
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
    crsPartialRequests: 0,
    crsCompleteRequests: 0,
    streamBodyPartialRequests: 0,
    featureProfileRequests: 0,
    streamingInspectionRequests: 0,
    streamingInspectionBytes: 0,
    streamingInspectionCpuMs: 0,
    streamingInspectionIncomplete: 0,
    streamingDeepScanCapped: 0,
    streamingLexicalScanCapped: 0,
    streamingDetectorFailures: 0,
    featureDetectorFailures: 0,
    streamingFeatureBlocks: 0,
    streamingFeatureObservations: 0,
    featureProfileHits: 0,
    featureFamilySelections: {
      sqli: 0, xss: 0, lfi: 0, rfi: 0, rce: 0, php: 0, node: 0,
      java: 0, ssrf: 0, session: 0, scanner: 0, "binary-content": 0, "encoded-content": 0,
      protocol: 0, generic: 0,
    },
    wafSyncCpu: { calls: 0, totalMs: 0, maxMs: 0, over5Ms: 0, buckets: [0, 0, 0, 0, 0] },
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

  function measureWafSync(operation) {
    const startedAt = globalThis.performance?.now?.() ?? Date.now();
    try {
      return operation();
    } finally {
      const duration = Math.max(0, (globalThis.performance?.now?.() ?? Date.now()) - startedAt);
      const runtime = stats.wafSyncCpu;
      runtime.calls += 1;
      runtime.totalMs += duration;
      runtime.maxMs = Math.max(runtime.maxMs, duration);
      if (duration > 5) runtime.over5Ms += 1;
      const bucket = duration <= 0.1 ? 0 : duration <= 0.5 ? 1 : duration <= 1 ? 2 : duration <= 5 ? 3 : 4;
      runtime.buckets[bucket] += 1;
    }
  }

  function classifyAdmissionRequest(request) {
    const method = request.method.toUpperCase();
    const contentLength = Number(request.headers.get("content-length"));
    if ((request.headers.get("content-type") || "").toLowerCase().startsWith("multipart/")) return 2;
    if ((method === "GET" || method === "HEAD" || method === "OPTIONS") &&
        (!Number.isFinite(contentLength) || contentLength === 0) && !request.body) return 0;
    if (Number.isFinite(contentLength) && contentLength > STREAM_INSPECTION_THRESHOLD_BYTES) return 2;
    return 1;
  }

  function removeQueuedWaiter(waiter) {
    if (!waiter.queued) return;
    const lane = admissionQueues[waiter.lane];
    const index = lane.indexOf(waiter);
    if (index >= 0) lane.splice(index, 1);
    waiter.queued = false;
    queuedRequestCount -= 1;
  }

  function releaseClientQueueSlot(waiter) {
    if (!waiter.clientCounted) return;
    waiter.clientCounted = false;
    const pending = (queuedByClient.get(waiter.clientKey) || 1) - 1;
    if (pending > 0) queuedByClient.set(waiter.clientKey, pending);
    else queuedByClient.delete(waiter.clientKey);
  }

  function admitRequest(request, clientIp) {
    if (activeRequests < limits.maxConcurrentRequests) {
      activeRequests += 1;
      return Promise.resolve(true);
    }
    const clientKey = typeof clientIp === "string" && clientIp.length <= 128 && clientIp.length > 0
      ? clientIp
      : undefined;
    if (limits.maxQueuedRequests === 0 || queuedRequestCount >= limits.maxQueuedRequests ||
        (clientKey && (queuedByClient.get(clientKey) || 0) >= limits.maxQueuedPerClient)) {
      stats.rejectedOverload += 1;
      return Promise.resolve(false);
    }
    stats.queuedRequests += 1;
    return new Promise((resolve) => {
      const waiter = {
        request,
        resolve,
        lane: classifyAdmissionRequest(request),
        clientKey,
        clientCounted: false,
        queued: false,
        timer: undefined,
        abort: undefined,
        settled: false,
      };
      const finish = (admitted, timedOut = false) => {
        if (waiter.settled) return;
        waiter.settled = true;
        clearTimeout(waiter.timer);
        request.signal.removeEventListener("abort", waiter.abort);
        if (!admitted) {
          removeQueuedWaiter(waiter);
          if (timedOut) {
            stats.queueTimeouts += 1;
            stats.rejectedOverload += 1;
          }
        }
        releaseClientQueueSlot(waiter);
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
      admissionQueues[waiter.lane].push(waiter);
      waiter.queued = true;
      queuedRequestCount += 1;
      if (clientKey) {
        queuedByClient.set(clientKey, (queuedByClient.get(clientKey) || 0) + 1);
        waiter.clientCounted = true;
      }
    });
  }

  function takeNextQueuedWaiter() {
    for (let attempt = 0; attempt < admissionSchedule.length; attempt += 1) {
      const laneIndex = admissionSchedule[admissionScheduleCursor];
      admissionScheduleCursor = (admissionScheduleCursor + 1) % admissionSchedule.length;
      const lane = admissionQueues[laneIndex];
      while (lane.length) {
        const waiter = lane.shift();
        if (waiter.settled) continue;
        waiter.queued = false;
        queuedRequestCount -= 1;
        return waiter;
      }
    }
    return undefined;
  }

  function releaseRequestSlot() {
    while (queuedRequestCount > 0) {
      const waiter = takeNextQueuedWaiter();
      if (!waiter) break;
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
          ...(hit.rule.crsRuleId ? { crsRuleId: hit.rule.crsRuleId } : {}),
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
              ruleId: learningRuleId(hit.rule),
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
      const safe = makeErrorResponse(request, safeStatus, "upstream_error");
      if (safeStatus === 503) {
        const retryAfter = response.headers.get("retry-after");
        const upstreamStatus = response.headers.get("x-edgeaegis-upstream-status");
        if (retryAfter && /^\d{1,6}$/.test(retryAfter)) safe.headers.set("retry-after", retryAfter);
        if (upstreamStatus === "598" || upstreamStatus === "599")
          safe.headers.set("x-edgeaegis-upstream-status", upstreamStatus);
      }
      return safe;
    }
    if (adaptiveRouteId && ((response.status >= 200 && response.status < 300) || response.status === 304)) {
      observeAdaptive(adaptiveRouteId, "accepted", undefined, clientIp, runtimeContext);
    }
    return applySecurityHeaders(response);
  }

  async function handle(request, ctx = {}) {
    stats.totalRequests += 1;
    let streamInspection;
    let finishStreamInspection = NOOP;
    let dispatchRequest = request;
    const requestId = typeof ctx.requestId === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(ctx.requestId)
      ? ctx.requestId
      : `ea-${Date.now().toString(36)}-${(requestSequence = (requestSequence + 1) >>> 0).toString(36)}`;
    const requestContext = onEvent ? {
      // Runtime secrets are not observable by event subscribers. Platforms
      // may explicitly allowlist non-secret bindings such as a service binding.
      env: safeEventEnv(ctx.env),
      ctx: ctx.ctx,
      rayId: ctx.rayId,
      requestId,
      method: request.method,
      clientIp: ctx.clientIp || "",
    } : undefined;

    // 1. Smooth short bursts with a small, bounded queue before returning overload.
    if (!await admitRequest(request, ctx.clientIp)) {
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

      let streamInspectionReported = false;
      finishStreamInspection = () => {
        if (!streamInspection || streamInspectionReported) return null;
        streamInspectionReported = true;
        const result = streamInspection.snapshot();
        stats.streamingInspectionBytes += streamInspection.bytesRead;
        stats.streamingInspectionCpuMs += streamInspection.cpuMs;
        stats.streamingDetectorFailures += result.detectorFailures;
        if (!streamInspection.completed && !streamInspection.hit && !streamInspection.failure) {
          stats.streamingInspectionIncomplete += 1;
          void streamInspection.cancel(new Error("request body was not fully consumed"));
        }
        if (result.finished && !result.completeDeepScan) stats.streamingDeepScanCapped += 1;
        if (result.finished && !result.lexicalScanComplete) stats.streamingLexicalScanCapped += 1;
        if (streamInspection.failure?.name === "PayloadTooLargeError")
          return makeErrorResponse(request, 413, "payload_too_large");
        const hit = streamInspection.hit || result.hits[0];
        const signalFamilies = result.families.filter((family) =>
          !["protocol", "generic"].includes(family));
        for (const family of result.families) {
          if (Object.hasOwn(stats.featureFamilySelections, family)) stats.featureFamilySelections[family] += 1;
        }
        if (!hit) {
          if (signalFamilies.length) {
            stats.streamingFeatureObservations += 1;
            emitEvent({
              type: "waf_stream_features",
              ip: clientIp,
              path: url.pathname,
              families: signalFamilies,
              inspectionTier: "stream-feature",
              scannedBytes: streamInspection.bytesRead,
              deepScanChars: result.deepScanChars,
              lexicalScanBytes: result.lexicalScanBytes,
              lexicalScanComplete: result.lexicalScanComplete,
              detectorFailures: result.detectorFailures,
            }, requestContext);
          }
          return null;
        }
        const category = inferCategory(hit.id);
        emitEvent({
          type: waf.mode === "block" ? "waf_hit" : "waf_stream_signal",
          mode: waf.mode,
          ip: clientIp,
          path: url.pathname,
          ruleId: hit.id,
          ...(hit.crsRuleId ? { crsRuleId: hit.crsRuleId } : {}),
          category,
          inspectionTier: "stream-feature",
          scannedBytes: streamInspection.bytesRead,
          deepScanChars: result.deepScanChars,
          lexicalScanBytes: result.lexicalScanBytes,
          lexicalScanComplete: result.lexicalScanComplete,
          detectorFailures: result.detectorFailures,
        }, requestContext);
        if (waf.mode !== "block") {
          stats.streamingFeatureObservations += 1;
          return null;
        }
        if (!rateLimitExempt && route.adaptiveId)
          observeAdaptive(route.adaptiveId, "confirmed", learningRuleId(hit), clientIp, ctx);
        stats.blockedWaf += 1;
        stats.featureProfileHits += 1;
        stats.streamingFeatureBlocks += 1;
        if (!rateLimitExempt) {
          rateLimiter.recordAttack(clientIp);
          adaptiveRisk.attack(clientIp, Date.now(), {
            ...riskMeta,
            ruleId: learningRuleId(hit),
            category,
            severity: "high",
            path: url.pathname,
          });
        }
        return makeBlockedResponse(request, 403, "waf_blocked", hit.id);
      };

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
            // Challenge success only lowers adaptive risk; WAF feature selection still runs below.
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

      // 6. WAF detection. Allowlists and challenge success do not bypass selected rule families.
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
        let featureProfile;
        let featureScanner;
        const hasBody = request.method !== "GET" && request.method !== "HEAD";
        const inspectRequestBody = hasBody && waf.inspectBody;
        // Check URI and headers before consuming an upload stream. A confirmed
        // high-confidence signal can terminate a malicious upload without
        // allocating its body; remaining content uses the bounded feature path.
        let hit = inspectRequestBody
          ? measureWafSync(() => wafInspector?.inspectHeaders?.({
            request,
            clientIp,
            inspectBody: waf.inspectBody,
          }) ?? null)
          : null;
        if (!hit && inspectRequestBody) {
          const lightInspectionLimit = wafInspector ? routeMaxBodyBytes : Math.min(routeMaxBodyBytes, waf.maxInspectBodyBytes);
          const declaredLength = Number(request.headers.get("content-length"));
          if (!wafInspector && Number.isFinite(declaredLength) && declaredLength > lightInspectionLimit) {
            cancelBody(request.body);
            return makeErrorResponse(request, 413, "body_inspection_limit");
          }
          const contentType = (request.headers.get("content-type") || "").toLowerCase();
          const declaredKnown = contentLengthHeader !== null && Number.isSafeInteger(declaredLength) && declaredLength >= 0;
          // Unknown-length bodies under the default 1 MiB route budget are
          // buffered once so small API forms/JSON receive complete CRS body
          // rules. Opted-in multi-megabyte uploads and multipart streams stay
          // incremental and never build a request-sized Worker buffer.
          const streamBody = Boolean(wafInspector && request.body && !keepBodyForResponseInspection &&
            !hasCrsCustomBodyRules && !virtualPatchEngine.requiresBody &&
            ((declaredKnown && declaredLength > STREAM_INSPECTION_THRESHOLD_BYTES) ||
              (!declaredKnown && (routeMaxBodyBytes > UNKNOWN_BODY_STREAM_OPT_IN_BYTES || contentType.startsWith("multipart/")))));
          if (streamBody) {
            featureScanner = createRequestFeatureScannerForRequest(request, {
              inspectInjectionText: (text) => wafInspector.inspectInjectionText?.(text),
              stopOnHit: waf.mode === "block",
            });
            streamInspection = createStreamInspectedRequest(request, lightInspectionLimit, featureScanner, waf.mode === "block");
            dispatchRequest = streamInspection.request;
            stats.streamingInspectionRequests += 1;
          } else {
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
            if (!wafInspector) bodyText = UTF8_DECODER.decode(bodyBytes);
          }
        }

        if (wafInspector && streamInspection) {
          featureProfile = featureScanner.snapshot();
          stats.featureProfileRequests += 1;
          stats.crsPartialRequests += 1;
          stats.streamBodyPartialRequests += 1;
          stats.featureDetectorFailures += featureProfile.detectorFailures;
          if (!hit && featureProfile.hits.length) {
            const streamHit = featureProfile.hits[0];
            hit = { rule: { id: streamHit.id }, target: "request", status: 403 };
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
              if (streamInspection) void streamInspection.cancel(vHit.rule.id);
              else cancelBody(request.body);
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
          ? {
              request,
              bodyBytes,
              clientIp,
              inspectBody: !streamInspection,
              ...(featureProfile ? { featureProfile } : {}),
            }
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
        if (!hit) {
          if (wafInspector?.stats?.inspectionTier === "complete-crs" &&
              (!hasBody || (inspectRequestBody && !streamInspection)))
            stats.crsCompleteRequests += 1;
          hit = wafInspector
            ? measureWafSync(() => wafInspector.inspect(inspection))
            : waf.inspect(inspection);
        }
        const confirmedInbound = Boolean(wafInspector && hit && !rateLimitExempt && waf.mode === "block" &&
          (hit.status ?? 403) === 403 &&
          (NATIVE_RULE_ID.test(hit.rule.id) || /^stream-libinjection-(?:sqli|xss)$/.test(hit.rule.id) ||
            PARTIAL_CRS_SIGNAL_ID.test(hit.rule.id)));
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
          if (confirmedInbound) observeAdaptive(adaptiveRouteId, "confirmed", learningRuleId(hit.rule), clientIp, ctx);
          adaptiveRouteId = undefined;
          stats.blockedWaf += 1;
          if (String(hit.rule.id).startsWith("stream-libinjection-") || PARTIAL_CRS_SIGNAL_ID.test(hit.rule.id))
            stats.featureProfileHits += 1;
          const category = inferCategory(hit.rule.id);
          emitEvent({
            type: "waf_hit",
            mode: waf.mode,
            ip: clientIp,
            path: url.pathname,
            ruleId: hit.rule.id,
            ...(hit.rule.crsRuleId ? { crsRuleId: hit.rule.crsRuleId } : {}),
            confirmedInbound,
            target: hit.target,
            category,
            inspectionTier: wafInspector?.stats?.inspectionTier ?? (featureProfile ? "stream-feature" : "crs"),
            ...(streamInspection ? { bodyInspectionTier: "bounded-stream-feature" } : {}),
            ...(featureProfile ? {
              families: featureProfile.families,
              deepScanComplete: featureProfile.completeDeepScan,
              lexicalScanComplete: featureProfile.lexicalScanComplete,
              detectorFailures: featureProfile.detectorFailures,
            } : {}),
          }, requestContext);
          // Only apply a shared-intel block when a local rule has independently
          // matched and the deployment explicitly enabled high-confidence action.
          // This preserves local WAF enforcement and avoids unauthenticated IP-only bans.
          const intelRuleId = learningRuleId(hit.rule);
          const fingerprint = (sharedIntel.uploadEnabled ||
            sharedIntel.autoApplyMode === "high_confidence_block")
            ? sanitizeIntelSignal({
                category, ruleId: intelRuleId, pathTemplate: url.pathname,
              }).sigHash
            : "";
          if (sharedIntel.uploadEnabled) {
            sharedIntel.queueSignal({
              category,
              ruleId: intelRuleId,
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
            if (streamInspection) void streamInspection.cancel(hit.rule.id);
            else cancelBody(request.body);
            if (!rateLimitExempt) {
              const tempBanned = rateLimiter.recordAttack(clientIp);
              adaptiveRisk.attack(clientIp, Date.now(), {
                ...riskMeta,
                ruleId: learningRuleId(hit.rule),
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
        catch { /* The bounded learned limiter cannot weaken selected WAF checks. */ }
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
        let functionRequest = bodyBytes === undefined ? dispatchRequest : new Request(dispatchRequest, { body: bodyBytes });
        const functionContext = createFunctionContext(route, {
          env: ctx.env,
          executionContext: ctx.ctx,
          url,
          clientIp,
          rayId: ctx.rayId,
          requestId,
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
        const streamResponse = finishStreamInspection();
        if (streamResponse) {
          cancelBody(res?.body);
          return streamResponse;
        }
        if (!keepBodyForResponseInspection) {
          bodyBytes = undefined;
          releaseBodyReservation();
          releaseBodyReservation = NOOP;
        }
        return finalizeResponse(request, res, { clientIp, path: url.pathname, skipWaf, requestContext, riskMeta, adaptiveRouteId, runtimeContext: ctx });
      }

      stats.proxied += 1;
      const proxiedRes = await proxy(dispatchRequest, url, route, bodyBytes, { clientIp, requestId });
      const streamResponse = finishStreamInspection();
      if (streamResponse) {
        cancelBody(proxiedRes.body);
        return streamResponse;
      }
      if (!keepBodyForResponseInspection) {
        bodyBytes = undefined;
        releaseBodyReservation();
        releaseBodyReservation = NOOP;
      }
      return finalizeResponse(request, proxiedRes, { clientIp, path: url.pathname, skipWaf, requestContext, riskMeta, adaptiveRouteId, runtimeContext: ctx });
    } catch (error) {
      const streamResponse = finishStreamInspection();
      if (streamResponse) return streamResponse;
      let path = "/";
      try { path = new URL(request.url).pathname; } catch { /* Keep the safe fallback path. */ }
      emitEvent({
        type: "internal_error",
        path,
        errorName: error instanceof Error ? error.name : "UnknownError",
      }, requestContext);
      return makeErrorResponse(request, 500, "internal_error");
    } finally {
      if (streamInspection) finishStreamInspection();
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
      admissionQueueLength: queuedRequestCount,
      queuedRequestsByClass: admissionQueues.map((queue) => queue.length),
      featureFamilySelections: { ...stats.featureFamilySelections },
      wafSyncCpu: { ...stats.wafSyncCpu, buckets: [...stats.wafSyncCpu.buckets] },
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
