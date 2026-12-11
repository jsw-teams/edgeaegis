import { parseIp } from "./ip-address.js";

const CLIENT_IP_HEADERS = Object.freeze({
  cloudflare: "cf-connecting-ip",
  esa: "ali-real-client-ip",
  edgeone: "eo-connecting-ip",
  vercel: "x-vercel-forwarded-for",
  netlify: "x-nf-client-connection-ip"
});

/** Return a canonical IP only from the selected platform's trusted header. */
export function getTrustedClientIp(request, platform) {
  const header = CLIENT_IP_HEADERS[platform];
  if (!header || !request?.headers) return undefined;
  const raw = request.headers.get(header);
  if (!raw) return undefined;

  // Vercel's forwarding header may contain a chain. The platform inserts the
  // visitor address first; no generic x-forwarded-for/x-real-ip fallback is used.
  const candidate = platform === "vercel" ? raw.split(",", 1)[0].trim() : raw.trim();
  try {
    const address = parseIp(candidate);
    return address.kind() === "ipv6" && address.isIPv4MappedAddress()
      ? address.toIPv4Address().toString()
      : address.toString();
  } catch {
    return undefined;
  }
}

export const supportedClientIpPlatforms = Object.freeze(Object.keys(CLIENT_IP_HEADERS));
