import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import html403 from "../../respond/403.html";
import html404 from "../../respond/404.html";
import html5xx from "../../respond/5xx.html";
import { createShield } from "../shield.js";
import { getTrustedClientIp } from "../client-ip.js";

// 模块级单例：仅在 Worker 冷启动时初始化一次，热请求零初始化开销
const shield = createShield(config, {
  functions: { health },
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
      clientIp: getTrustedClientIp(request, "cloudflare")
    });
  }
};
