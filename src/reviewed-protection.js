import { BoundedLRU } from "./lru.js";
import { parseIp } from "./ip-address.js";

const ROUTE = /^[a-z][a-z0-9._-]{0,63}$/;
const EVIDENCE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const MAX_TTL_MS = 15 * 60_000;
const PASS = Object.freeze({ allowed: true });
const isInt = Number.isSafeInteger;

function readPolicy(raw, now) {
  if (typeof raw !== "string" || raw.length < 2 || raw.length > 16_384) return null;
  let data;
  try { data = JSON.parse(raw); } catch { return null; }
  if (!data || typeof data !== "object" || Array.isArray(data) ||
      !isInt(data.version) || data.version < 1 || !isInt(data.issuedAt) || !isInt(data.expiresAt) ||
      data.issuedAt > now || data.expiresAt <= now || data.expiresAt - data.issuedAt > MAX_TTL_MS ||
      !Array.isArray(data.policies) || data.policies.length > 16) return null;
  const policies = new Map();
  for (const p of data.policies) {
    if (!p || !ROUTE.test(p.routeId ?? "") || typeof p.routeId !== "string" || policies.has(p.routeId) ||
        !isInt(p.burst) || p.burst < 4 || p.burst > 500 ||
        typeof p.refillPerSec !== "number" || !Number.isFinite(p.refillPerSec) ||
        p.refillPerSec < 0.01 || p.refillPerSec > 500 ||
        typeof p.evidenceId !== "string" || !EVIDENCE.test(p.evidenceId)) return null;
    policies.set(p.routeId,{burst:p.burst, refillPerSec:p.refillPerSec, clients:new BoundedLRU(512)});
  }
  return { version:data.version, expiresAt:data.expiresAt, policies };
}

function identity(clientIp) {
  try {
    const ip=parseIp(clientIp);
    return ip.isIPv4MappedAddress() ? ip.toIPv4Address().toString() : ip.toString();
  } catch { return ""; }
}

/**
 * Enforcement of explicitly operator-reviewed route limits; there is no
 * learned automatic ban, public control endpoint, or remote request lookup.
 * A rollback is a strictly newer policy version with an empty policies list.
 */
export function createReviewedProtection({now=Date.now}={}) {
  if (typeof now !== "function") throw new TypeError("now must be a function");
  let lastRaw, active, version=0, rejected=false;
  function install(raw,t=now()) {
    if (typeof raw !== "string" || !isInt(t) || t < 0) return false;
    if (raw===lastRaw) return !rejected;
    lastRaw=raw.length<=16_384 ? raw : undefined;
    const policy=readPolicy(raw,t);
    rejected=!policy || policy.version<=version;
    if (!rejected) { active=policy; version=policy.version; }
    return !rejected;
  }
  return {
    check({routeId,clientIp,env}={}) {
      if ((env?.EDGEAEGIS_L2_MODE !== undefined && env.EDGEAEGIS_L2_MODE !== "enforce") || !routeId) return PASS;
      const raw=env.EDGEAEGIS_L2_POLICY;
      const t=now();
      if (!isInt(t) || t < 0) return PASS;
      if (typeof raw === "string" && raw.length > 0) install(raw,t);
      if (!active || active.expiresAt<=t) return PASS;
      const rule=active.policies.get(routeId);
      if (!rule) return PASS;
      const key=identity(clientIp);
      if (!key) return PASS;
      let client=rule.clients.get(key);
      if (!client) {
        client={tokens:rule.burst,last:t};
        rule.clients.set(key,client);
      }
      if (t>client.last) {
        client.tokens=Math.min(rule.burst,client.tokens+(t-client.last)*rule.refillPerSec/1000);
        client.last=t;
      }
      if (client.tokens>=1) { client.tokens--; return {allowed:true,policyApplied:true}; }
      return {allowed:false,retryAfter:Math.max(1,Math.ceil((1-client.tokens)/rule.refillPerSec))};
    },
    installPolicy(raw) { return install(raw); },
    status() {
      return {version, expiresAt:active?.expiresAt??null, routes:active?.policies.size??0,rejected};
    },
  };
}

