import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import html403 from "../../respond/403.html";
import html404 from "../../respond/404.html";
import html5xx from "../../respond/5xx.html";
import { createEdgeCrsInspector } from "../crs-edge.js";
import { createShield } from "../shield.js";
import { getTrustedClientIp } from "../client-ip.js";

const wafInspector = await createEdgeCrsInspector(config);
const fullConfig = {
  ...config,
  waf: { ...config.waf, engine: "crs" },
};
const shield = createShield(fullConfig, {
  functions: { health },
  wafInspector,
  htmlErrors: {
    "403": config.errorPages?.["403"] ?? html403,
    "404": config.errorPages?.["404"] ?? html404,
    "5xx": config.errorPages?.["5xx"] ?? html5xx,
  },
});

export default {
  async fetch(request, env, ctx) {
    return shield.handle(request, {
      env,
      ctx,
      clientIp: getTrustedClientIp(request, "cloudflare"),
    });
  },
};
