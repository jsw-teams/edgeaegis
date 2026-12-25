import config from "../../aegis.config.js";
import { createShield } from "../shield.js";
import { createFunctionRegistry, createLazyFunctionModules } from "../function-registry.js";
import { createFirewallModules } from "../firewall/modules.js";

/** One firewall, learning model, and adaptive enforcement path for every platform and API. */
export function createSharedRuntime(wafInspector, options = {}) {
  const runtimeConfig = options.config || config;
  const htmlErrors = options.htmlErrors || runtimeConfig.errorPages || {};
  const fetchImpl = options.fetchImpl;
  const functionNames = [...new Set((runtimeConfig.routes || [])
    .map((route) => typeof route?.target === "string" && route.target.startsWith("function:")
      ? route.target.slice("function:".length)
      : undefined)
    .filter(Boolean))];
  const functionModules = options.functions || (functionNames.length
    ? createLazyFunctionModules(() => import("../../functions/index.js"), functionNames)
    : {});
  const firewallModules = options.firewallModules || createFirewallModules(runtimeConfig, {
    wafInspector,
    fetchImpl,
    upstreamWafTokenProvider: options.upstreamWafTokenProvider,
    autoAdaptiveIds: true,
    onModuleFailure: options.onModuleFailure,
  });
  const { modules } = firewallModules;
  const functions = createFunctionRegistry(functionModules);
  const shieldConfig = {
    ...runtimeConfig,
    waf: { ...runtimeConfig.waf, ...(wafInspector ? { engine: "crs" } : {}) },
  };
  const shield = createShield(shieldConfig, {
    functions,
    firewallModules,
    onAdaptiveReport: (report, context) => {
      console.info("edgeaegis_l2_review", JSON.stringify(report));
      modules["upstream-waf-api"].publish(report, {
        env: context?.env,
        executionContext: context?.executionContext || context?.ctx,
        onPolicy: (policy) => modules["reviewed-l0"].installPolicy(policy),
      });
    },
    onIpBan: (clientIp, context) => {
      modules["upstream-waf-api"].publishBlock(clientIp, {
        env: context?.env,
        executionContext: context?.executionContext || context?.ctx,
      });
    },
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
