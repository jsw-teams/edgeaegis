import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import { createShield } from "../shield.js";
import { getTrustedClientIp } from "../client-ip.js";

const shield = createShield(config, { functions: { health }, htmlErrors: config.errorPages || {} });

export default async function handler(request, context) {
  return shield.handle(request, {
    clientIp: context?.ip || getTrustedClientIp(request, "netlify")
  });
}
