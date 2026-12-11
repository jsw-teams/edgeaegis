import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import { createCrsWafFromFiles } from "../crs-node.js";
import { createShield } from "../shield.js";
import { getTrustedClientIp } from "../client-ip.js";

const wafInspector = await createCrsWafFromFiles(config.waf?.crs || {});
const shield = createShield({ ...config, waf: { ...config.waf, engine: "crs" } }, {
  functions: { health },
  wafInspector,
  htmlErrors: config.errorPages || {},
});

export const runtime = "nodejs";

export default async function handler(request) {
  return shield.handle(request, {
    clientIp: getTrustedClientIp(request, "vercel")
  });
}
