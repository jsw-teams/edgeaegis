import config from "../../aegis.config.js";
import { waitUntil } from "@vercel/functions";
import { createCrsWafFromFiles } from "../crs-node.js";
import { getTrustedClientIp } from "../client-ip.js";
import { createSharedRuntime } from "./shared-runtime.js";

const adapter = createSharedRuntime(await createCrsWafFromFiles(config.waf?.crs || {}));

export const runtime = "nodejs";

export default function handler(request) {
  return adapter.fetch(request, {
    clientIp: getTrustedClientIp(request, "vercel"),
    env: process.env,
    ctx: { waitUntil },
  });
}

export const getAdaptiveReport = () => adapter.getAdaptiveReport();
