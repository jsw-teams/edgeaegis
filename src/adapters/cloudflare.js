import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import { createShield } from "../shield.js";

// 模块级单例：仅在 Worker 冷启动时初始化一次，热请求零初始化开销
const shield = createShield(config, { functions: { health } });

export default {
  async fetch(request, env, ctx) {
    return shield.handle(request, {
      env,
      ctx,
      clientIp: request.headers.get("cf-connecting-ip") || undefined
    });
  }
};
