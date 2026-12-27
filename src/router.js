const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const HOP_BY_HOP = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade", "host",
]);

function proxyHeaders(value, name) {
  if (value === undefined) return Object.freeze({});
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new TypeError(`${name} must be an object of header names and string values`);
  const result = Object.create(null);
  for (const [header, rawValue] of Object.entries(value)) {
    const lower = header.toLowerCase();
    if (!HEADER_NAME.test(header) || HOP_BY_HOP.has(lower) || lower === "content-length")
      throw new TypeError(`${name} contains a forbidden header: ${header}`);
    if (typeof rawValue !== "string" || rawValue.length > 8192 || /[\r\n]/.test(rawValue))
      throw new TypeError(`${name}.${header} must be a safe string no longer than 8192 characters`);
    result[lower] = rawValue;
  }
  return Object.freeze(result);
}

function headerNames(value, name) {
  if (value === undefined) return Object.freeze([]);
  if (!Array.isArray(value) || value.length > 64 || value.some((item) => typeof item !== "string" || !HEADER_NAME.test(item)))
    throw new TypeError(`${name} must be an array of at most 64 valid header names`);
  return Object.freeze([...new Set(value.map((item) => item.toLowerCase()))]);
}

function upstreamUrl(value, field) {
  if (typeof value !== "string" || value.length > 2048) throw new TypeError(`${field} must be an absolute HTTP(S) URL`);
  let parsed;
  try { parsed = new URL(value); } catch { throw new TypeError(`${field} must be an absolute HTTP(S) URL`); }
  if (!/^https?:$/.test(parsed.protocol) || parsed.username || parsed.password || parsed.search || parsed.hash)
    throw new TypeError(`${field} must be an HTTP(S) URL without credentials, query, or fragment`);
  return value;
}

function functionNames(value, field) {
  if (value === undefined) return Object.freeze([]);
  if (!Array.isArray(value) || value.length > 64 ||
      value.some((item) => typeof item !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(item)))
    throw new TypeError(`${field} must contain at most 64 environment binding names`);
  return Object.freeze([...new Set(value)]);
}

function functionCapabilities(value, field) {
  if (value === undefined) return Object.freeze([]);
  if (!Array.isArray(value) || value.length > 4 ||
      value.some((item) => item !== "waitUntil"))
    throw new TypeError(`${field} may contain only the waitUntil capability`);
  return Object.freeze([...new Set(value)]);
}

function generatedAdaptiveId(pattern, target, methods) {
  const source = `${pattern}\0${target}\0${[...methods].sort().join(",")}`;
  let first = 0x811c9dc5;
  let second = 0x9e3779b1;
  for (let index = 0; index < source.length; index++) {
    const code = source.charCodeAt(index);
    first = Math.imul(first ^ code, 0x01000193) >>> 0;
    second = Math.imul(second ^ code, 0x85ebca6b) >>> 0;
  }
  return `route-${first.toString(36)}-${second.toString(36)}`;
}

function normalizeProxy(raw = {}, inherited = {}) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new TypeError("route.proxy must be an object");
  if (!inherited || typeof inherited !== "object" || Array.isArray(inherited)) throw new TypeError("proxy must be an object");
  const input = { ...inherited, ...raw };
  if (input.nextUpstream !== undefined && (!input.nextUpstream || typeof input.nextUpstream !== "object" || Array.isArray(input.nextUpstream)))
    throw new TypeError("proxy.nextUpstream must be an object");
  const retry = { ...(inherited.nextUpstream || {}), ...(raw.nextUpstream || {}) };
  const retryStatuses = retry.statuses ?? [];
  if (!Array.isArray(retryStatuses) || retryStatuses.length > 10 ||
      retryStatuses.some((status) => !Number.isSafeInteger(status) || status < 500 || status > 599))
    throw new TypeError("proxy.nextUpstream.statuses must contain HTTP 5xx status codes");
  const maxTries = retry.tries ?? input.maxTries ?? 3;
  if (!Number.isSafeInteger(maxTries) || maxTries < 1 || maxTries > 8)
    throw new RangeError("proxy.nextUpstream.tries must be an integer from 1 to 8");
  for (const name of ["connectTimeoutMs", "sendTimeoutMs", "readTimeoutMs"]) {
    const value = input[name] ?? 10000;
    if (!Number.isSafeInteger(value) || value < 1 || value > 120000)
      throw new RangeError(`proxy.${name} must be an integer from 1 to 120000`);
  }
  const maxConcurrentPerOrigin = input.maxConcurrentPerOrigin ?? 16;
  const maxQueuedPerOrigin = input.maxQueuedPerOrigin ?? 32;
  const upstreamQueueWaitMs = input.upstreamQueueWaitMs ?? 25;
  if (!Number.isSafeInteger(maxConcurrentPerOrigin) || maxConcurrentPerOrigin < 1 || maxConcurrentPerOrigin > 2048)
    throw new RangeError("proxy.maxConcurrentPerOrigin must be an integer from 1 to 2048");
  if (!Number.isSafeInteger(maxQueuedPerOrigin) || maxQueuedPerOrigin < 0 || maxQueuedPerOrigin > 8192)
    throw new RangeError("proxy.maxQueuedPerOrigin must be an integer from 0 to 8192");
  if (!Number.isSafeInteger(upstreamQueueWaitMs) || upstreamQueueWaitMs < 0 || upstreamQueueWaitMs > 5000)
    throw new RangeError("proxy.upstreamQueueWaitMs must be an integer from 0 to 5000");
  if (input.requestBuffering !== undefined && !["on", "off"].includes(input.requestBuffering))
    throw new TypeError('proxy.requestBuffering must be "on" or "off"');
  if (input.responseBuffering !== undefined && !["on", "off"].includes(input.responseBuffering))
    throw new TypeError('proxy.responseBuffering must be "on" or "off"');
  const maxResponseBufferBytes = input.maxResponseBufferBytes ?? 1024 * 1024;
  if (!Number.isSafeInteger(maxResponseBufferBytes) || maxResponseBufferBytes < 1024 || maxResponseBufferBytes > 16 * 1024 * 1024)
    throw new RangeError("proxy.maxResponseBufferBytes must be between 1 KiB and 16 MiB");
  const redirect = input.redirect ?? "off";
  if (redirect !== "off" && (!redirect || typeof redirect !== "object" || Array.isArray(redirect) ||
      typeof redirect.from !== "string" || typeof redirect.to !== "string" ||
      !redirect.from || redirect.from.length > 2048 || redirect.to.length > 2048 ||
      /[\r\n]/.test(redirect.from + redirect.to))) {
    throw new TypeError('proxy.redirect must be "off" or an object with safe from and to prefixes');
  }
  return Object.freeze({
    connectTimeoutMs: input.connectTimeoutMs ?? 10000,
    sendTimeoutMs: input.sendTimeoutMs ?? 10000,
    readTimeoutMs: input.readTimeoutMs ?? 10000,
    requestBuffering: input.requestBuffering ?? "off",
    responseBuffering: input.responseBuffering ?? "off",
    maxConcurrentPerOrigin,
    maxQueuedPerOrigin,
    upstreamQueueWaitMs,
    maxResponseBufferBytes,
    forwardHeaders: input.forwardHeaders !== false,
    preserveHost: input.preserveHost === true,
    requestHeaders: proxyHeaders(input.requestHeaders, "proxy.requestHeaders"),
    removeRequestHeaders: headerNames(input.removeRequestHeaders, "proxy.removeRequestHeaders"),
    responseHeaders: proxyHeaders(input.responseHeaders, "proxy.responseHeaders"),
    hideResponseHeaders: headerNames(input.hideResponseHeaders, "proxy.hideResponseHeaders"),
    redirect: redirect === "off" ? "off" : Object.freeze({ from: redirect.from, to: redirect.to }),
    nextUpstream: Object.freeze({
      tries: maxTries,
      statuses: Object.freeze([...new Set(retryStatuses)]),
      retryNonIdempotent: retry.retryNonIdempotent === true,
    }),
  });
}

/**
 * High speed exact route plus longest-prefix router. Route targets accept an
 * HTTP(S) base URL with an optional path, and optional failover upstreams.
 */
export function createRouter(routes = [], proxyDefaults = {}, { autoAdaptiveIds = false } = {}) {
  const exactMap = new Map();
  const prefixList = [];

  for (const raw of routes) {
    if (!raw || !raw.pattern || !raw.target) {
      throw new Error(`Invalid route definition: ${JSON.stringify(raw)}`);
    }
    const isFunctionTarget = typeof raw.target === "string" && raw.target.startsWith("function:");
    const functionName = isFunctionTarget ? raw.target.slice("function:".length) : "";
    if (isFunctionTarget && !/^[a-z][A-Za-z0-9._-]{0,63}$/.test(functionName))
      throw new TypeError("route.target has an invalid function name");
    const target = isFunctionTarget ? raw.target : upstreamUrl(raw.target, "route.target");
    const routeFunctionBindings = functionNames(raw.functionBindings, "route.functionBindings");
    const routeFunctionCapabilities = functionCapabilities(raw.functionCapabilities, "route.functionCapabilities");
    if (!isFunctionTarget && (routeFunctionBindings.length || routeFunctionCapabilities.length))
      throw new TypeError("route.functionBindings and route.functionCapabilities require a function target");
    const upstreams = raw.upstreams === undefined ? [] : raw.upstreams;
    if (!Array.isArray(upstreams) || upstreams.length > 7 || upstreams.some((value) => typeof value !== "string"))
      throw new TypeError("route.upstreams must contain at most seven HTTP(S) URLs");
    if (target.startsWith("function:") && upstreams.length)
      throw new TypeError("function routes cannot define upstreams");
    const uniqueUpstreams = [...new Set(upstreams.map((value) => upstreamUrl(value, "route.upstreams")))];
    if (raw.maxBodyBytes !== undefined &&
        (!Number.isSafeInteger(raw.maxBodyBytes) || raw.maxBodyBytes < 1 || raw.maxBodyBytes > 1024 * 1024 * 1024)) {
      throw new RangeError("route.maxBodyBytes must be an integer from 1 to 1073741824");
    }

    if (raw.adaptiveId !== undefined && raw.adaptiveId !== false && (typeof raw.adaptiveId !== "string" ||
        !/^[a-z][a-z0-9._-]{0,63}$/.test(raw.adaptiveId))) {
      throw new TypeError("route.adaptiveId must be false or a configured lowercase identifier");
    }

    if (raw.timeoutMs !== undefined && (!Number.isSafeInteger(raw.timeoutMs) || raw.timeoutMs < 1 || raw.timeoutMs > 120000))
      throw new RangeError("route.timeoutMs must be an integer from 1 to 120000");

    let host = "";
    let pathPattern = raw.pattern.trim();
    if (!pathPattern.startsWith("/")) {
      const slashIdx = pathPattern.indexOf("/");
      if (slashIdx === -1) {
        host = pathPattern.toLowerCase();
        pathPattern = "/*";
      } else {
        host = pathPattern.slice(0, slashIdx).toLowerCase();
        pathPattern = pathPattern.slice(slashIdx);
      }
    }

    const methods = new Set((raw.methods || ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]).map((m) => m.toUpperCase()));
    const adaptiveId = raw.adaptiveId === false ? undefined : raw.adaptiveId ??
      (autoAdaptiveIds && target !== "function:health"
        ? generatedAdaptiveId(raw.pattern.trim(), target, methods)
        : undefined);
    const isPrefix = pathPattern.endsWith("*");
    const prefix = isPrefix ? pathPattern.slice(0, -1) : pathPattern;

    const routeProxyDefaults = { ...proxyDefaults };
    if (raw.timeoutMs !== undefined) {
      for (const key of ["connectTimeoutMs", "sendTimeoutMs", "readTimeoutMs"])
        if (raw.proxy?.[key] === undefined) routeProxyDefaults[key] = raw.timeoutMs;
    }

    const compiled = {
      host,
      prefix,
      isPrefix,
      target,
      upstreams: Object.freeze(uniqueUpstreams),
      adaptiveId,
      methods,
      functionBindings: routeFunctionBindings,
      functionCapabilities: routeFunctionCapabilities,
      preserveHost: Boolean(raw.preserveHost),
      stripPrefix: Boolean(raw.stripPrefix),
      maxBodyBytes: raw.maxBodyBytes,
      timeoutMs: raw.timeoutMs,
      proxy: normalizeProxy(raw.proxy, routeProxyDefaults)
    };

    if (isPrefix) {
      prefixList.push(compiled);
    } else {
      exactMap.set(`${host}\0${prefix}`, compiled);
    }
  }

  // 最长前缀优先，指定 Host 优先于通配 Host
  prefixList.sort((a, b) => {
    if (b.prefix.length !== a.prefix.length) return b.prefix.length - a.prefix.length;
    return (b.host ? 1 : 0) - (a.host ? 1 : 0);
  });

  return {
    match(hostname, pathname) {
      const lowerHost = (hostname || "").toLowerCase();

      // 1. O(1) 精确匹配（先查带 Host，再查通配 Host）
      const exactHost = exactMap.get(`${lowerHost}\0${pathname}`);
      if (exactHost) return exactHost;
      const exactAny = exactMap.get(`\0${pathname}`);
      if (exactAny) return exactAny;

      // 2. 最长前缀匹配
      for (let i = 0; i < prefixList.length; i++) {
        const route = prefixList[i];
        if (route.host && route.host !== lowerHost) continue;
        if (pathname.startsWith(route.prefix)) return route;
      }

      return null;
    }
  };
}
