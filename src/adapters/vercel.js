import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import { createShield } from "../shield.js";

const shield = createShield(config, { functions: { health }, htmlErrors: config.errorPages || {} });

export const runtime = "edge";

export default async function handler(request) {
  return shield.handle(request, {
    clientIp: request.headers.get("x-vercel-forwarded-for")?.split(",")[0]?.trim() || undefined
  });
}
