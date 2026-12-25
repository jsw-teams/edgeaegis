import { createAdaptiveRisk } from "../adaptive-risk.js";
import { createAdaptiveProtection } from "../adaptive-protection.js";
import { createChallengeEngine } from "../challenge.js";
import { createVirtualPatchEngine } from "../virtual-patch.js";
import { createSharedIntelClient } from "../shared-intel.js";
import { createReviewedProtection } from "../reviewed-protection.js";
import { createUpstreamWafApi } from "../upstream-waf-api.js";
import { compileIpGroups } from "../ip-groups.js";
import { RateLimiter } from "../lru.js";
import { createWafEngine } from "../waf.js";
import { createRouter } from "../router.js";
import { createProxyHandler } from "../proxy.js";
import { createModuleRegistry } from "./module-registry.js";

function unavailableRateLimiter() {
  return Object.freeze({
    // A missing optional limiter must not take an otherwise healthy route down.
    // The shared request feature inspector remains mandatory and still runs.
    check() { return { allowed: true, reason: "rate_limit_module_unavailable" }; },
    recordAttack() {},
    get trackedCount() { return 0; },
    get bannedCount() { return 0; },
  });
}

function unavailableIpGroups() {
  // An absent L1 list means there are no additional IP decisions to apply.
  return Object.freeze({ match() { return undefined; } });
}

function unavailableAdaptiveRisk() {
  return Object.freeze({
    observe() { return { blocked: false, challenged: false, score: 0, factors: [] }; },
    attack() {},
    recordChallengePass() {},
    getStats() { return { available: false }; },
  });
}

function unavailableChallenge(enabled) {
  return Object.freeze({
    enabled,
    async verifyChallengeToken() { return { valid: false, reason: "challenge_module_unavailable" }; },
    async issueChallenge() { return { issued: false, reason: "challenge_module_unavailable" }; },
    getStats() { return { available: false }; },
  });
}

function unavailableVirtualPatches() {
  return Object.freeze({ enabled: false, requiresBody: false, requiresHeaders: false, inspect() {}, getStats() { return { available: false }; } });
}

function unavailableSharedIntel() {
  return Object.freeze({
    uploadEnabled: false,
    autoApplyMode: "off",
    queueSignal() {},
    lookup() { return undefined; },
    getStats() { return { available: false }; },
  });
}

function unavailableWaf(config, hasCrsInspector) {
  return Object.freeze({
    enabled: true,
    mode: config.waf?.mode === "observe" ? "observe" : "block",
    inspectBody: config.waf?.inspectBody !== false,
    inspectHeaders: config.waf?.inspectHeaders !== false,
    maxInspectBodyBytes: config.waf?.maxInspectBodyBytes ?? 1024 * 1024,
    isAllowlisted() { return false; },
    inspect() {
      return hasCrsInspector ? undefined : {
        rule: { id: "waf-module-unavailable", category: "internal", severity: "high" },
        status: 503,
        target: "request",
      };
    },
  });
}

function unavailableRouter() {
  return Object.freeze({ match() { return undefined; } });
}

function unavailableProxy() {
  return async () => Response.json({ error: "proxy_temporarily_unavailable" }, {
    status: 503,
    headers: { "cache-control": "no-store", "retry-after": "1" },
  });
}

function unavailableAdaptiveProtection() {
  return Object.freeze({ observe() {}, observeClient() {}, evaluate() { return []; }, check() { return undefined; } });
}

function unavailableReviewedProtection() {
  return Object.freeze({ check() { return undefined; }, installPolicy() { return false; } });
}

function unavailableUpstreamWafApi() {
  return Object.freeze({ publish() { return Promise.resolve(false); }, publishBlock() { return Promise.resolve(false); } });
}

/** Firewall feature modules initialize independently and publish readiness without exposing errors. */
export function createFirewallModules(config = {}, options = {}) {
  const hasCrsInspector = config.waf?.engine === "crs" && typeof options.wafInspector?.inspect === "function";
  const definitions = {
    l0: {
      critical: false,
      load: () => options.rateLimiter || new RateLimiter(config.rateLimit || {}),
      fallback: unavailableRateLimiter,
    },
    l1: {
      critical: false,
      load: () => options.ipGroups || compileIpGroups(config.ipGroups || []),
      fallback: unavailableIpGroups,
    },
    crs: {
      critical: config.waf?.engine === "crs",
      load: () => {
        if (config.waf?.engine === "crs" && config.waf.enabled === false)
          throw new TypeError("CRS feature inspection cannot be disabled");
        if (config.waf?.engine === "crs" && (!options.wafInspector || typeof options.wafInspector.inspect !== "function"))
          throw new TypeError("CRS feature inspector unavailable");
        return options.wafInspector || null;
      },
      fallback: null,
    },
    waf: {
      critical: !hasCrsInspector && config.waf?.enabled !== false,
      load: () => options.wafEngine || createWafEngine(config.waf?.engine === "crs"
        ? { ...(config.waf || {}), includeBuiltinRules: false }
        : config.waf || {}),
      fallback: () => unavailableWaf(config, hasCrsInspector),
    },
    routing: {
      critical: true,
      load: () => options.router || createRouter(config.routes || [], config.proxy || {}, {
        autoAdaptiveIds: options.autoAdaptiveIds === true,
      }),
      fallback: unavailableRouter,
    },
    proxy: {
      critical: false,
      load: () => options.proxy || createProxyHandler({
        timeoutMs: config.limits?.upstreamTimeoutMs ?? 10000,
        ...(config.circuitBreaker || {}),
        fetchImpl: options.fetchImpl || globalThis.fetch,
      }),
      fallback: unavailableProxy,
    },
    risk: {
      critical: false,
      load: () => options.adaptiveRisk || createAdaptiveRisk(config.adaptiveRisk),
      fallback: unavailableAdaptiveRisk,
    },
    challenge: {
      critical: false,
      load: () => options.challengeEngine || createChallengeEngine(config.challenge),
      fallback: () => unavailableChallenge(config.challenge?.enabled === true),
    },
    "virtual-patches": {
      critical: false,
      load: () => options.virtualPatchEngine || createVirtualPatchEngine(config.virtualPatches),
      fallback: unavailableVirtualPatches,
    },
    "shared-intel": {
      critical: false,
      load: () => options.sharedIntel || createSharedIntelClient(config.sharedIntel),
      fallback: unavailableSharedIntel,
    },
    l2: {
      critical: false,
      load: () => options.adaptiveProtection || createAdaptiveProtection(config.adaptiveProtection || {}),
      fallback: unavailableAdaptiveProtection,
    },
    "reviewed-l0": {
      critical: false,
      load: () => options.reviewedProtection || createReviewedProtection(),
      fallback: unavailableReviewedProtection,
    },
    "upstream-waf-api": {
      critical: false,
      load: () => options.upstreamWafApi || createUpstreamWafApi(config.upstreamWafApi || {}, {
        fetchImpl: options.fetchImpl,
        tokenProvider: options.upstreamWafTokenProvider,
      }),
      fallback: unavailableUpstreamWafApi,
    },
  };
  return createModuleRegistry(definitions, options.onModuleFailure);
}
