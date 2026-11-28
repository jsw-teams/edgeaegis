import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import { createShield } from "../shield.js";

const shield = createShield(config, { functions: { health } });

export default async function handler(request, context) {
  return shield.handle(request, {
    clientIp: context?.ip || request.headers.get("x-nf-client-connection-ip") || undefined
  });
}
