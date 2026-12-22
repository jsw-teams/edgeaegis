import config from "../../aegis.config.js";
import html403 from "../../respond/403.html";
import html404 from "../../respond/404.html";
import html5xx from "../../respond/5xx.html";
import { createEdgeCrsInspector } from "../crs-edge.js";
import { getTrustedClientIp } from "../client-ip.js";
import { createSharedRuntime } from "./shared-runtime.js";

const adapter = createSharedRuntime(await createEdgeCrsInspector(config), {
  htmlErrors: {
    "403": config.errorPages?.["403"] ?? html403,
    "404": config.errorPages?.["404"] ?? html404,
    "5xx": config.errorPages?.["5xx"] ?? html5xx,
  },
});

export default {
  fetch(request, env, ctx) {
    return adapter.fetch(request, {
      env,
      ctx,
      clientIp: getTrustedClientIp(request, "cloudflare"),
    });
  },
};

export const getAdaptiveReport = () => adapter.getAdaptiveReport();
