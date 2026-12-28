import { parseIp } from "./ip-address.js";

const BINDING_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;
const ROUTE_ID = /^[a-z][a-z0-9._-]{0,63}$/;
const EVIDENCE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const MAX_REPLY_BYTES = 16 * 1024;
const MAX_REQUEST_BYTES = 4096;
const encoder = new TextEncoder();
const hmacKeys = new Map();
const MAX_HMAC_KEYS = 64;

function hex(bytes) {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

async function sign(secret, timestamp, body) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error("webcrypto_unavailable");
  let key = hmacKeys.get(secret);
  if (key) {
    hmacKeys.delete(secret);
    hmacKeys.set(secret, key);
  } else {
    const pending = subtle.importKey("raw", encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    hmacKeys.set(secret, pending);
    while (hmacKeys.size > MAX_HMAC_KEYS) hmacKeys.delete(hmacKeys.keys().next().value);
    try {
      key = await pending;
      if (hmacKeys.get(secret) === pending) hmacKeys.set(secret, key);
    } catch (error) {
      if (hmacKeys.get(secret) === pending) hmacKeys.delete(secret);
      throw error;
    }
  }
  key = await key;
  const signature = await subtle.sign("HMAC", key, encoder.encode(`${timestamp}.${body}`));
  return `sha256=${hex(new Uint8Array(signature))}`;
}

function normalizeConfig(raw = {}) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    throw new TypeError("upstreamWafApi must be an object");
  const endpoint = raw.endpoint ?? "";
  if (typeof endpoint !== "string" || endpoint.length > 2048)
    throw new TypeError("upstreamWafApi.endpoint must be an HTTPS URL");
  let url;
  if (endpoint) {
    try { url = new URL(endpoint); } catch { throw new TypeError("upstreamWafApi.endpoint must be an HTTPS URL"); }
    if (url.protocol !== "https:" || url.username || url.password || url.hash)
      throw new TypeError("upstreamWafApi.endpoint must be HTTPS without credentials or a fragment");
  }
  const tokenBinding = raw.tokenBinding ?? "EDGEAEGIS_UPSTREAM_WAF_TOKEN";
  if (typeof tokenBinding !== "string" || !BINDING_NAME.test(tokenBinding))
    throw new TypeError("upstreamWafApi.tokenBinding must be an environment binding name");
  const service = raw.service ?? "edgeaegis";
  if (typeof service !== "string" || !/^[a-z0-9][a-z0-9._-]{0,63}$/i.test(service))
    throw new TypeError("upstreamWafApi.service must be a short identifier");
  const timeoutMs = raw.timeoutMs ?? 1500;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 10000)
    throw new RangeError("upstreamWafApi.timeoutMs must be from 1 to 10000");
  const ipBlockTtlSeconds = raw.ipBlockTtlSeconds ?? 300;
  if (!Number.isSafeInteger(ipBlockTtlSeconds) || ipBlockTtlSeconds < 1 || ipBlockTtlSeconds > 86400)
    throw new RangeError("upstreamWafApi.ipBlockTtlSeconds must be from 1 to 86400");
  return Object.freeze({ endpoint: url?.toString() || "", tokenBinding, service, timeoutMs,
    ipBlockTtlSeconds, acceptPolicies: raw.acceptPolicies !== false });
}

async function readSmallJson(response) {
  const length = Number(response.headers.get("content-length"));
  if (Number.isFinite(length) && length > MAX_REPLY_BYTES) return null;
  if (!response.body) return null;
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_REPLY_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    try { reader.releaseLock(); } catch { /* already released */ }
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  try { return JSON.parse(new TextDecoder().decode(bytes)); } catch { return null; }
}

function eventPayload(service, report) {
  if (!report || typeof report !== "object" || !ROUTE_ID.test(report.routeId || "") ||
      !EVIDENCE_ID.test(report.evidenceId || "")) return null;
  const integer = (value) => Number.isSafeInteger(value) && value >= 0 ? value : 0;
  const finite = (value) => typeof value === "number" && Number.isFinite(value) ? value : 0;
  const payload = {
    action: "l2_report",
    schema: "edgeaegis.l2.v1",
    service,
    routeId: report.routeId,
    evidenceId: report.evidenceId,
    model: report.model === "route-client-p95-mad-v1" ? report.model : "unknown",
    training: {
      complete: report.training?.complete === true,
      observedMinutes: integer(report.training?.observedMinutes),
      requiredMinutes: integer(report.training?.requiredMinutes),
      acceptedRequests: integer(report.training?.acceptedRequests),
      distinctClients: integer(report.training?.distinctClients),
    },
    baseline: {
      medianRpm: finite(report.baseline?.medianRpm),
      madRpm: finite(report.baseline?.madRpm),
      thresholdRpm: finite(report.baseline?.thresholdRpm),
      currentRpm: finite(report.baseline?.currentRpm),
      sampleMinutes: integer(report.baseline?.sampleMinutes),
    },
    anomalyDetected: report.anomalyDetected === true,
    confirmedRuleIds: Array.isArray(report.confirmedRuleIds)
      ? report.confirmedRuleIds.map((id) => String(id).replace(/^seclang-/, ""))
        .filter((id) => /^\d{1,12}$/.test(id) || /^stream-libinjection-(?:sqli|xss)$/.test(id) ||
          /^edge-partial-(?:protocol-nul|lfi-path|restricted-file|sensitive-file|rce-command|ssrf-metadata|ssrf-loopback|php-wrapper|java-jndi|node-exec)$/.test(id)).slice(0, 8)
      : [],
    ...(report.suggestedPolicy && report.suggestedPolicy.routeId === report.routeId &&
      EVIDENCE_ID.test(report.suggestedPolicy.evidenceId || "") ? {
        suggestedPolicy: {
          routeId: report.routeId,
          burst: report.suggestedPolicy.burst,
          refillPerSec: report.suggestedPolicy.refillPerSec,
          windowSeconds: report.suggestedPolicy.windowSeconds,
          evidenceId: report.suggestedPolicy.evidenceId,
          expiresAt: report.suggestedPolicy.expiresAt,
        },
      } : {}),
  };
  const body = JSON.stringify(payload);
  return encoder.encode(body).byteLength <= MAX_REQUEST_BYTES ? body : null;
}

function conservativePolicy(policy) {
  if (!policy || !Number.isSafeInteger(policy.version) || !Number.isSafeInteger(policy.issuedAt) ||
      !Number.isSafeInteger(policy.expiresAt) || !Array.isArray(policy.policies) || policy.policies.length > 16)
    return false;
  return policy.policies.every((entry) => entry && ROUTE_ID.test(entry.routeId || "") &&
    Number.isSafeInteger(entry.burst) && entry.burst >= 60 && entry.burst <= 500 &&
    typeof entry.refillPerSec === "number" && Number.isFinite(entry.refillPerSec) &&
    entry.refillPerSec >= 1 && entry.refillPerSec <= 500 &&
    typeof entry.evidenceId === "string" && EVIDENCE_ID.test(entry.evidenceId));
}

/**
 * Optional asynchronous bridge to an operator-owned WAF API or API gateway.
 * It sends only aggregated L2 evidence, never request bodies or client IPs.
 * The endpoint may return { policy: <versioned L0 policy> } for local install.
 */
export function createUpstreamWafApi(raw = {}, { fetchImpl = globalThis.fetch, tokenProvider } = {}) {
  const config = normalizeConfig(raw);
  if (typeof fetchImpl !== "function") throw new TypeError("fetch must be a function");
  if (tokenProvider !== undefined && typeof tokenProvider !== "function")
    throw new TypeError("tokenProvider must be a function");

  // One short queue per isolate prevents a freshly scaled edge fleet from
  // opening one control-plane connection per learned route at the same instant.
  // Reports are de-identified and safe to coalesce by route; request decisions
  // never wait for this queue.
  const pendingReports = new Map();
  const pendingBlocks = new Map();
  let nextPublishAt = Date.now() + Math.floor(Math.random() * 3000);
  let pumpPromise;

  async function sendReport(job) {
    const controller = new AbortController();
    let timer;
    try {
      timer = setTimeout(() => controller.abort(new Error("upstream_waf_timeout")), config.timeoutMs);
      const timestamp = String(Math.floor(Date.now() / 1000));
      const signature = await sign(job.token, timestamp, job.body);
      const response = await fetchImpl(config.endpoint, {
        method: "POST",
        redirect: "error",
        signal: controller.signal,
        headers: {
          "content-type": "application/json",
          "x-edgeaegis-service": config.service,
          "x-edgeaegis-timestamp": timestamp,
          "x-edgeaegis-signature": signature,
        },
        body: job.body,
      });
      if (!response.ok || !config.acceptPolicies || typeof job.onPolicy !== "function") {
        await response.body?.cancel().catch(() => {});
        return;
      }
      const result = await readSmallJson(response);
      if (result?.policy && typeof result.policy === "object" && !Array.isArray(result.policy) &&
          conservativePolicy(result.policy)) {
        const rawPolicy = JSON.stringify(result.policy);
        if (rawPolicy.length <= MAX_REPLY_BYTES) job.onPolicy(rawPolicy);
      }
    } catch {
      // Control-plane outages cannot change the request decision or response.
    } finally {
      clearTimeout(timer);
    }
  }

  async function drainReports() {
    while (pendingBlocks.size || pendingReports.size) {
      const source = pendingBlocks.size ? pendingBlocks : pendingReports;
      const [key, job] = source.entries().next().value;
      source.delete(key);
      const delay = nextPublishAt - Date.now();
      if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));
      await sendReport(job);
      // Keep connection creation spread out during a burst of new isolates.
      nextPublishAt = Date.now() + 40 + Math.floor(Math.random() * 80);
    }
  }

  function pumpReports() {
    if (pumpPromise) return pumpPromise;
    let attempt;
    attempt = Promise.resolve().then(drainReports).finally(() => {
      if (pumpPromise === attempt) pumpPromise = undefined;
    });
    pumpPromise = attempt;
    return attempt;
  }

  function publish(report, { env = {}, executionContext, onPolicy } = {}) {
    if (!config.endpoint || !env || typeof env !== "object") return;
    let token;
    try { token = tokenProvider ? tokenProvider(env) : env[config.tokenBinding]; }
    catch { return; }
    const body = eventPayload(config.service, report);
    if (typeof token !== "string" || token.length < 32 || token.length > 8192 || !body) return;
    if (!pendingReports.has(report.routeId) && pendingReports.size >= 32)
      pendingReports.delete(pendingReports.keys().next().value);
    pendingReports.delete(report.routeId);
    pendingReports.set(report.routeId, { body, token, onPolicy });
    const task = pumpReports();
    if (typeof executionContext?.waitUntil === "function") {
      try { executionContext.waitUntil(task); } catch { void task; }
    } else {
      void task;
    }
    return task;
  }

  function publishBlock(ip, { env = {}, executionContext } = {}) {
    if (!config.endpoint || !env || typeof env !== "object") return;
    let token;
    let canonical;
    try {
      token = tokenProvider ? tokenProvider(env) : env[config.tokenBinding];
      canonical = parseIp(ip).toString();
    } catch { return; }
    if (typeof token !== "string" || token.length < 32 || token.length > 8192) return;
    const body = JSON.stringify({ action: "apply", ip: canonical, ttlSeconds: config.ipBlockTtlSeconds });
    if (encoder.encode(body).byteLength > MAX_REQUEST_BYTES) return;
    if (!pendingBlocks.has(canonical) && pendingBlocks.size >= 20)
      pendingBlocks.delete(pendingBlocks.keys().next().value);
    pendingBlocks.delete(canonical);
    pendingBlocks.set(canonical, { body, token });
    const task = pumpReports();
    if (typeof executionContext?.waitUntil === "function") {
      try { executionContext.waitUntil(task); } catch { void task; }
    } else {
      void task;
    }
    return task;
  }

  return Object.freeze({ publish, publishBlock, config });
}
