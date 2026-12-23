import { waitUntil } from "@vercel/functions";
import { getTrustedClientIp } from "../client-ip.js";
import { createUnifiedEntry } from "../unified-entry.js";
import config from "../../aegis.config.js";

const entry = createUnifiedEntry({
  loadCrsInspector: async () => {
    const { createCrsWafFromFiles } = await import("../crs-node.js");
    return createCrsWafFromFiles(config.waf?.crs || {});
  },
  onModuleFailure: (name, error) => {
    console.error("edgeaegis_module_unavailable", name, error instanceof Error ? error.name : "UnknownError");
  },
});

export const runtime = "nodejs";

export default function handler(request) {
  return entry.fetch(request, {
    clientIp: getTrustedClientIp(request, "vercel"),
    env: process.env,
    ctx: { waitUntil },
  });
}

export const getAdaptiveReport = () => entry.getAdaptiveReport();
