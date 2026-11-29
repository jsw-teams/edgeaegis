import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import { createShield } from "../shield.js";

const shield = createShield(config, { functions: { health }, htmlErrors: config.errorPages || {} });

/**
 * 通用 Web Standard Fetch 适配器：适用于腾讯云 EdgeOne、阿里云 ESA、Deno Deploy、Bun
 */
export default {
  async fetch(request, env, ctx) {
    return shield.handle(request, {
      env,
      ctx,
      clientIp:
        request.headers.get("eo-connecting-ip") ||
        request.headers.get("ali-real-client-ip") ||
        request.headers.get("x-real-ip") ||
        undefined
    });
  }
};
