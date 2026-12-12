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

export function createEdgeRuntimeAdapter(clientIpPlatform) {
  const platform = clientIpPlatform === "esa" || clientIpPlatform === "edgeone"
    ? clientIpPlatform
    : undefined;
  return {
    async fetch(request, env, ctx) {
      return shield.handle(request, {
        env,
        ctx,
        clientIp: platform ? getTrustedClientIp(request, platform) : undefined,
      });
    },
  };
}
