import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import html403 from "../../respond/403.html";
import html404 from "../../respond/404.html";
import html5xx from "../../respond/5xx.html";
import { createShield } from "../shield.js";
import { getTrustedClientIp } from "../client-ip.js";
import { createEdgeCrsInspector } from "../crs-edge.js";

const wafInspector = await createEdgeCrsInspector(config);
const shield = createShield({ ...config, waf: { ...config.waf, engine: "crs" } }, {
  functions: { health },
  wafInspector,
  htmlErrors: {
    "403": config.errorPages?.["403"] ?? html403,
    "404": config.errorPages?.["404"] ?? html404,
    "5xx": config.errorPages?.["5xx"] ?? html5xx,
  },
});

/**
 * 通用 Web Standard Fetch 适配器：适用于腾讯云 EdgeOne、阿里云 ESA、Deno Deploy、Bun
 */
export default {
  async fetch(request, env, ctx) {
    return shield.handle(request, {
      env,
      ctx,
      clientIp: getTrustedClientIp(request, "edgeone") || getTrustedClientIp(request, "esa")
    });
  }
};
