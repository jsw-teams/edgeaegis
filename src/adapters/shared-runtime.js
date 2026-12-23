import config from "../../aegis.config.js";
import * as defaultFunctionModules from "../../functions/index.js";
import { createShield } from "../shield.js";
import { createAdaptiveProtection } from "../adaptive-protection.js";
import { createReviewedProtection } from "../reviewed-protection.js";
import { createFunctionRegistry } from "../function-registry.js";
import { createUpstreamWafApi } from "../upstream-waf-api.js";

/** One firewall, learning model, and adaptive enforcement path for every platform and API. */
export function createSharedRuntime(wafInspector, options = {}) {
  const runtimeConfig = options.config || config;
  const htmlErrors = options.htmlErrors || runtimeConfig.errorPages || {};
  const fetchImpl = options.fetchImpl;
  const functionModules = options.functions || defaultFunctionModules;
  const adaptiveProtection = createAdaptiveProtection(runtimeConfig.adaptiveProtection || {});
  const reviewedProtection = createReviewedProtection();
  const upstreamWafApi = createUpstreamWafApi(runtimeConfig.upstreamWafApi || {}, {
    fetchImpl,
    tokenProvider: options.upstreamWafTokenProvider,
  });
  const functions = createFunctionRegistry(functionModules);
  const shieldConfig = {
    ...runtimeConfig,
    waf: { ...runtimeConfig.waf, ...(wafInspector ? { engine: "crs" } : {}) },
  };
  const shield = createShield(shieldConfig, {
    functions,
    wafInspector,
    autoAdaptiveIds: true,
    adaptiveProtection,
    adaptiveProtectionEnabled: (env) => env?.EDGEAEGIS_L2_MODE !== "off",
    adaptiveEnforcementEnabled: (env) => env?.EDGEAEGIS_L2_MODE === undefined || env?.EDGEAEGIS_L2_MODE === "enforce",
    onAdaptiveReport: (report, context) => {
      console.info("edgeaegis_l2_review", JSON.stringify(report));
      upstreamWafApi.publish(report, {
        env: context?.env,
        executionContext: context?.executionContext || context?.ctx,
        onPolicy: (policy) => reviewedProtection.installPolicy(policy),
      });
    },
    reviewedProtection,
    htmlErrors,
    ...(typeof options.onEvent === "function" ? { onEvent: options.onEvent } : {}),
  });

  const handle = (request, context = {}) => shield.handle(request, context);
  return Object.freeze({
    handle,
    fetch: handle,
    getAdaptiveReport() {
      return shield.getAdaptiveReport();
    },
    getStats() {
      return shield.getStats();
    },
    get engines() {
      return shield.engines;
    },
  });
}
