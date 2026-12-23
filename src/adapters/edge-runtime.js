import config from "../../aegis.config.js";
import { getTrustedClientIp } from "../client-ip.js";
import { createUnifiedEntry } from "../unified-entry.js";

/** Minimal provider context normalizer around the single shared request entry. */
export function createEdgeRuntimeAdapter(clientIpPlatform) {
  const platform = ["cloudflare", "esa", "edgeone", "netlify"].includes(clientIpPlatform)
    ? clientIpPlatform : undefined;
  const entry = createUnifiedEntry({
    loadCrsInspector: async () => {
      const { createEdgeCrsInspector } = await import("../crs-edge.js");
      return createEdgeCrsInspector(config);
    },
    onModuleFailure: (name, error) => {
      console.error("edgeaegis_module_unavailable", name, error instanceof Error ? error.name : "UnknownError");
    },
  });
  return Object.freeze({
    fetch(request, env, ctx) {
      return entry.fetch(request, {
        env,
        ctx,
        clientIp: (platform === "netlify" ? ctx?.ip : undefined) ||
          (platform ? getTrustedClientIp(request, platform) : undefined),
      });
    },
    getAdaptiveReport() {
      return entry.getAdaptiveReport();
    },
    getStats() {
      return entry.getStats();
    },
  });
}
