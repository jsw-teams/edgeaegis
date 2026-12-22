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

function netlifyEnvironment() {
  try {
    return globalThis.Netlify?.env?.toObject?.() || {};
  } catch {
    return {};
  }
}

export default function handler(request, context) {
  return adapter.fetch(request, {
    clientIp: context?.ip || getTrustedClientIp(request, "netlify"),
    env: netlifyEnvironment(),
    ctx: context,
  });
}

export const getAdaptiveReport = () => adapter.getAdaptiveReport();
