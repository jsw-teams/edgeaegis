const BINDING_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;
const ROUTE_ID = /^[a-z][a-z0-9._-]{0,63}$/;
const EVIDENCE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const MAX_REPLY_BYTES = 16 * 1024;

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
  return Object.freeze({ endpoint: url?.toString() || "", tokenBinding, service, timeoutMs,
    acceptPolicies: raw.acceptPolicies !== false });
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
  const payload = {
    schema: "edgeaegis.l2.v1",
    service,
    routeId: report.routeId,
    evidenceId: report.evidenceId,
    model: report.model,
    training: report.training,
    baseline: report.baseline,
    anomalyDetected: report.anomalyDetected === true,
    confirmedRuleIds: Array.isArray(report.confirmedRuleIds)
      ? report.confirmedRuleIds.filter((id) => /^\d{1,12}$/.test(String(id))).slice(0, 8)
      : [],
    ...(report.suggestedPolicy ? { suggestedPolicy: report.suggestedPolicy } : {}),
  };
  const body = JSON.stringify(payload);
  return body.length <= MAX_REPLY_BYTES ? body : null;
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

  function publish(report, { env = {}, executionContext, onPolicy } = {}) {
    if (!config.endpoint || !env || typeof env !== "object") return;
    let token;
    try { token = tokenProvider ? tokenProvider(env) : env[config.tokenBinding]; }
    catch { return; }
    const body = eventPayload(config.service, report);
    if (typeof token !== "string" || token.length < 1 || token.length > 8192 || !body) return;

    const controller = new AbortController();
    let timer;
    const task = (async () => {
      try {
        timer = setTimeout(() => controller.abort(new Error("upstream_waf_timeout")), config.timeoutMs);
        const response = await fetchImpl(config.endpoint, {
          method: "POST",
          redirect: "error",
          signal: controller.signal,
          headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json",
            "x-edgeaegis-service": config.service,
          },
          body,
        });
        if (!response.ok || !config.acceptPolicies || typeof onPolicy !== "function") {
          await response.body?.cancel().catch(() => {});
          return;
        }
        const result = await readSmallJson(response);
        if (result?.policy && typeof result.policy === "object" && !Array.isArray(result.policy) &&
            conservativePolicy(result.policy)) {
          const rawPolicy = JSON.stringify(result.policy);
          if (rawPolicy.length <= MAX_REPLY_BYTES) onPolicy(rawPolicy);
        }
      } catch {
        // Control-plane outages cannot change the request decision or response.
      } finally {
        clearTimeout(timer);
      }
    })();
    if (typeof executionContext?.waitUntil === "function") {
      try { executionContext.waitUntil(task); } catch { void task; }
    } else {
      void task;
    }
    return task;
  }

  return Object.freeze({ publish, config });
}
