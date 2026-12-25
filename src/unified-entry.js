import config from "../aegis.config.js";
import { createRouter } from "./router.js";
import { createErrorPageResponse } from "./error-pages.js";
import { createSharedRuntime } from "./adapters/shared-runtime.js";

function compileRouteTable(routes, proxyDefaults) {
  const validRoutes = [];
  const matchers = [];
  for (const route of Array.isArray(routes) ? routes : []) {
    try {
      const matcher = createRouter([route], proxyDefaults);
      validRoutes.push(route);
      matchers.push({ matcher, index: validRoutes.length - 1 });
    } catch {
      // A malformed route is excluded by itself. Other registered routes stay usable.
    }
  }
  return Object.freeze({
    routes: Object.freeze(validRoutes),
    match(hostname, pathname) {
      let selected;
      for (const candidate of matchers) {
        const route = candidate.matcher.match(hostname, pathname);
        if (!route) continue;
        const rank = [
          route.isPrefix ? 0 : 1,
          route.isPrefix ? route.prefix.length : 0,
          route.host ? 1 : 0,
          candidate.index,
        ];
        if (!selected || rank.some((value, index) => value > selected.rank[index] &&
            rank.slice(0, index).every((part, prior) => part === selected.rank[prior]))) {
          selected = { route, rank };
        }
      }
      return selected?.route || null;
    },
  });
}

function genericUnavailable(request, headers) {
  const response = new Response(request.method === "HEAD" ? null : "Service temporarily unavailable", {
    status: 503,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "retry-after": "1" },
  });
  for (const [name, value] of headers) if (!response.headers.has(name)) response.headers.set(name, value);
  return response;
}

/**
 * Single request entry for every provider. It compiles only route metadata at
 * isolate startup and loads the shared selected-signal CRS inspector after an actual route match.
 */
export function createUnifiedEntry({
  loadCrsInspector,
  config: runtimeConfig = config,
  fetchImpl,
  upstreamWafTokenProvider,
  onModuleFailure,
} = {}) {
  if (typeof loadCrsInspector !== "function") throw new TypeError("loadCrsInspector must be a function");
  const routeTable = compileRouteTable(runtimeConfig.routes, runtimeConfig.proxy || {});
  const securityHeaders = Object.entries(runtimeConfig.securityHeaders || {});
  const htmlErrors = runtimeConfig.errorPages || {};
  const shieldConfig = { ...runtimeConfig, routes: routeTable.routes };
  let runtimePromise;
  let runtimeValue;
  let retryAt = 0;

  function applySecurityHeaders(response) {
    if (!securityHeaders.length) return response;
    const headers = new Headers(response.headers);
    for (const [name, value] of securityHeaders) if (!headers.has(name)) headers.set(name, value);
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  }

  function getRuntime() {
    if (!runtimePromise) {
      if (Date.now() < retryAt) throw new Error("runtime_startup_backoff");
      let attempt;
      attempt = Promise.resolve().then(loadCrsInspector).then((wafInspector) => createSharedRuntime(wafInspector, {
        config: shieldConfig,
        fetchImpl,
        upstreamWafTokenProvider,
        onModuleFailure,
      })).then((runtime) => {
        runtimeValue = runtime;
        retryAt = 0;
        return runtime;
      }).catch((error) => {
        if (runtimePromise === attempt) runtimePromise = undefined;
        retryAt = Date.now() + 5000;
        throw error;
      });
      runtimePromise = attempt;
    }
    return runtimePromise;
  }

  async function fetch(request, context = {}) {
    let url;
    try { url = new URL(request.url); }
    catch { return applySecurityHeaders(createErrorPageResponse(request, 400, "bad_request", undefined, htmlErrors)); }

    const route = routeTable.match(url.hostname, url.pathname);
    if (!route) return applySecurityHeaders(createErrorPageResponse(request, 404, "route_not_found", undefined, htmlErrors));
    if (!route.methods.has(request.method.toUpperCase())) {
      return applySecurityHeaders(Response.json({ error: "method_not_allowed" }, { status: 405 }));
    }

    try {
      const runtime = await getRuntime();
      return await runtime.fetch(request, context);
    } catch {
      return genericUnavailable(request, securityHeaders);
    }
  }

  return Object.freeze({
    fetch,
    handle: fetch,
    getAdaptiveReport() { return runtimeValue?.getAdaptiveReport() ?? []; },
    getStats() { return runtimeValue?.getStats() ?? { initialized: false }; },
  });
}

export { compileRouteTable };
