import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import { createShield } from "../shield.js";
import { getTrustedClientIp } from "../client-ip.js";

const shield = createShield(config, { functions: { health }, htmlErrors: config.errorPages || {} });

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
