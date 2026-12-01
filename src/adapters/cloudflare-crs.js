import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import bundle from "../../rules/seclang-bundle.json";
import html403 from "../../respond/403.html";
import html404 from "../../respond/404.html";
import html5xx from "../../respond/5xx.html";
import PCRE2 from "../../scr/seclang/vendor/pcre2.wasm";
import INJECTION from "../../scr/seclang/vendor/libinjection.wasm";
import { createCrsWaf } from "../crs-engine.js";
import { createShield } from "../shield.js";
import { getTrustedClientIp } from "../client-ip.js";

const wafInspector = await createCrsWaf(bundle, {
  pcre2Module: PCRE2,
  injectionModule: INJECTION,
  maxResponseBytes: config.waf?.crs?.maxResponseBytes,
});
const shield = createShield(config, {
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
