const encoder = new TextEncoder();
const MAX_BODY_BYTES = 4096;
const MAX_CLOCK_SKEW_SECONDS = 300;
const ROUTE_ID = /^[a-z][a-z0-9._-]{0,63}$/;
const EVIDENCE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const SERVICE_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const hmacKeys = new Map();
const MAX_HMAC_KEYS = 64;

function json(body, status) {
  return Response.json(body, {
    status,
    headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
  });
}

function hex(bytes) {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(left, right) {
  if (left.length !== right.length) return false;
  let mismatch = 0;
  for (let index = 0; index < left.length; index++) mismatch |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return mismatch === 0;
}

async function signed(secret, timestamp, body) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error("webcrypto_unavailable");
  let key = hmacKeys.get(secret);
  if (key) {
    hmacKeys.delete(secret);
    hmacKeys.set(secret, key);
  } else {
    const pending = subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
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
  return hex(new Uint8Array(signature));
}

async function readBounded(request) {
  const declaredLength = Number(request.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_BYTES) return null;
  const reader = request.body?.getReader();
  if (!reader) return "";
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function validL2Report(payload, currentMs) {
  const allowed = ["action", "schema", "service", "routeId", "evidenceId", "model", "training", "baseline", "anomalyDetected", "confirmedRuleIds", "suggestedPolicy"];
  if (Object.keys(payload).some((key) => !allowed.includes(key)) ||
      payload.schema !== "edgeaegis.l2.v1" || typeof payload.service !== "string" || !SERVICE_ID.test(payload.service) ||
      typeof payload.routeId !== "string" || !ROUTE_ID.test(payload.routeId) ||
      typeof payload.evidenceId !== "string" || !EVIDENCE_ID.test(payload.evidenceId) ||
      payload.model !== "route-client-p95-mad-v1" || typeof payload.anomalyDetected !== "boolean" ||
      !Array.isArray(payload.confirmedRuleIds) || payload.confirmedRuleIds.length > 8 ||
      payload.confirmedRuleIds.some((id) => typeof id !== "string" ||
        (!/^\d{1,12}$/.test(id) && !/^stream-libinjection-(?:sqli|xss)$/.test(id) &&
          !/^edge-partial-(?:protocol-nul|lfi-path|restricted-file|sensitive-file|rce-command|ssrf-metadata|ssrf-loopback|php-wrapper|java-jndi|node-exec)$/.test(id)))) {
    return { error: "invalid_l2_report" };
  }

  const training = payload.training;
  const baseline = payload.baseline;
  const metricKeys = ["medianRpm", "madRpm", "thresholdRpm", "currentRpm", "sampleMinutes"];
  if (!training || typeof training !== "object" || Array.isArray(training) ||
      Object.keys(training).some((key) => !["complete", "observedMinutes", "requiredMinutes", "acceptedRequests", "distinctClients"].includes(key)) ||
      typeof training.complete !== "boolean" ||
      !Number.isSafeInteger(training.observedMinutes) || training.observedMinutes < 0 || training.observedMinutes > 1440 ||
      !Number.isSafeInteger(training.requiredMinutes) || training.requiredMinutes < 1 || training.requiredMinutes > 1440 ||
      !Number.isSafeInteger(training.acceptedRequests) || training.acceptedRequests < 0 || training.acceptedRequests > 1_000_000_000 ||
      !Number.isSafeInteger(training.distinctClients) || training.distinctClients < 0 || training.distinctClients > 100_000 ||
      !baseline || typeof baseline !== "object" || Array.isArray(baseline) ||
      Object.keys(baseline).some((key) => !metricKeys.includes(key)) ||
      metricKeys.some((key) => typeof baseline[key] !== "number" || !Number.isFinite(baseline[key]) || baseline[key] < 0)) {
    return { error: "invalid_l2_report" };
  }

  if (payload.suggestedPolicy === undefined) return { accepted: true };
  const suggestion = payload.suggestedPolicy;
  const suggestionKeys = ["routeId", "burst", "refillPerSec", "windowSeconds", "evidenceId", "expiresAt"];
  if (!suggestion || typeof suggestion !== "object" || Array.isArray(suggestion) ||
      Object.keys(suggestion).some((key) => !suggestionKeys.includes(key)) ||
      suggestion.routeId !== payload.routeId || !Number.isSafeInteger(suggestion.burst) ||
      suggestion.burst < 60 || suggestion.burst > 500 || typeof suggestion.refillPerSec !== "number" ||
      !Number.isFinite(suggestion.refillPerSec) || suggestion.refillPerSec < 1 || suggestion.refillPerSec > 500 ||
      suggestion.windowSeconds !== 60 || suggestion.evidenceId !== payload.evidenceId ||
      !Number.isSafeInteger(suggestion.expiresAt) || suggestion.expiresAt <= currentMs ||
      suggestion.expiresAt > currentMs + 10 * 60_000 || payload.anomalyDetected ||
      !training.complete || training.observedMinutes < training.requiredMinutes ||
      training.acceptedRequests < 100 || training.distinctClients < 10) {
    return { error: "invalid_l2_policy" };
  }
  return { accepted: true, suggestion };
}

/** Shared signed /WAF protocol. Platform code supplies only runtime credentials and L1 firewall access. */
export function createWafApiHandler({ secret, secretProvider, getFirewall, now = Date.now } = {}) {
  if (secret !== undefined && typeof secret !== "string") throw new TypeError("secret must be a string");
  if (secretProvider !== undefined && typeof secretProvider !== "function")
    throw new TypeError("secretProvider must be a function");
  if (secret === undefined && typeof secretProvider !== "function")
    throw new TypeError("secret or secretProvider is required");
  let policyVersion = 0;
  return async function handle(request, context = {}) {
    if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405);
    let activeSecret;
    try { activeSecret = secretProvider ? secretProvider(context) : secret; }
    catch { return json({ error: "webhook_unavailable" }, 503); }
    if (typeof activeSecret !== "string" || activeSecret.length < 32 || activeSecret.length > 8192)
      return json({ error: "webhook_unavailable" }, 503);
    if (!(request.headers.get("content-type") || "").toLowerCase().startsWith("application/json")) {
      return json({ error: "unsupported_media_type" }, 415);
    }

    const timestamp = request.headers.get("x-edgeaegis-timestamp") || "";
    const signatureHeader = request.headers.get("x-edgeaegis-signature") || "";
    if (!/^\d{10}$/.test(timestamp) || !/^sha256=[a-f0-9]{64}$/i.test(signatureHeader)) {
      return json({ error: "unauthorized" }, 401);
    }
    const issuedAt = Number(timestamp);
    const current = Math.floor(now() / 1000);
    if (issuedAt > current + 30 || current - issuedAt > MAX_CLOCK_SKEW_SECONDS) return json({ error: "expired_signature" }, 401);

    let raw;
    try { raw = await readBounded(request); }
    catch { return json({ error: "invalid_body" }, 400); }
    if (raw === null) return json({ error: "payload_too_large" }, 413);

    let expected;
    try { expected = await signed(activeSecret, timestamp, raw); }
    catch { return json({ error: "webhook_unavailable" }, 503); }
    if (!constantTimeEqual(expected, signatureHeader.slice(7).toLowerCase())) return json({ error: "unauthorized" }, 401);

    let payload;
    try { payload = JSON.parse(raw); }
    catch { return json({ error: "invalid_json" }, 400); }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return json({ error: "invalid_payload" }, 400);

    if (payload.action === "l2_report") {
      const issuedAtMs = now();
      const result = validL2Report(payload, issuedAtMs);
      if (result.error) return json({ error: result.error }, 400);
      if (!result.suggestion) return json({ accepted: true, action: "l2_report" }, 202);
      policyVersion = Math.max(issuedAtMs, policyVersion + 1);
      return json({ accepted: true, action: "l2_report", policy: {
        version: policyVersion,
        issuedAt: issuedAtMs,
        expiresAt: result.suggestion.expiresAt,
        policies: [{
          routeId: result.suggestion.routeId,
          burst: result.suggestion.burst,
          refillPerSec: result.suggestion.refillPerSec,
          evidenceId: result.suggestion.evidenceId,
        }],
      } }, 202);
    }

    if (Object.keys(payload).some((key) => !["action", "ip", "ttlSeconds"].includes(key))) {
      return json({ error: "invalid_payload" }, 400);
    }

    try {
      if (typeof getFirewall !== "function") return json({ error: "firewall_unavailable" }, 503);
      const firewall = getFirewall(context);
      if (payload.action === "apply" && typeof payload.ip === "string") {
        const ttlSeconds = payload.ttlSeconds ?? firewall.ttlSeconds;
        if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > firewall.ttlSeconds) return json({ error: "invalid_ttl" }, 400);
        if (issuedAt + ttlSeconds <= current) return json({ error: "expired_event" }, 409);
        await firewall.apply(payload.ip, { ttlSeconds, issuedAt });
        return json({ accepted: true, action: "apply" }, 202);
      }
      if (payload.action === "remove" && typeof payload.ip === "string") {
        await firewall.remove(payload.ip);
        return json({ accepted: true, action: "remove" }, 202);
      }
      if (payload.action === "sweep" && payload.ip === undefined) {
        const entries = await firewall.sweep();
        return json({ accepted: true, action: "sweep", activeEntries: entries.length }, 202);
      }
      return json({ error: "invalid_payload" }, 400);
    } catch (error) {
      const message = error instanceof Error ? error.message : "";
      if (message === "Invalid firewall IP" || message === "Invalid firewall expiry") return json({ error: "invalid_payload" }, 400);
      return json({ error: "firewall_unavailable" }, 503);
    }
  };
}

export const wafApiHandlerLimits = Object.freeze({ maxBodyBytes: MAX_BODY_BYTES, maxClockSkewSeconds: MAX_CLOCK_SKEW_SECONDS });
