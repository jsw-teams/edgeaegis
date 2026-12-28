/**
 * EdgeAegis 主动安全挑战与请求真实性验证模块
 *
 * 使用 Web Crypto API (HMAC-SHA256)，零第三方依赖，跨 Cloudflare / ESA / EdgeOne / Vercel / Node 兼容。
 * 核心原则：
 * - 短时签名挑战 token、nonce 防重放、密钥轮换（kid）
 * - token 绑定会话、用途（purpose）与作用范围（scope）
 * - 区分浏览器挑战流与 API 客户端签名流（timestamp + nonce + signature）
 * - 无 JS / 无障碍 / 合法机器客户端可配置策略
 * - 挑战通过仅更新风险状态与 TTL，绝不跳过 CRS 特征检测
 */

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function randomNonce(byteLength = 16) {
  const buf = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(buf);
  return toBase64Url(buf);
}

export function createChallengeEngine(config = {}) {
  const enabled = config.enabled === true;
  const ttlMs = config.ttlMs ?? 120_000;
  const apiSkewMs = config.apiSkewMs ?? 60_000;
  const maxNonces = config.maxNonces ?? 8192;
  if (!Number.isSafeInteger(maxNonces) || maxNonces < 1 || maxNonces > 1_000_000)
    throw new RangeError("maxNonces must be an integer from 1 to 1000000");
  const rateLimitMax = config.rateLimitMax ?? 10;
  const rateLimitWindowMs = config.rateLimitWindowMs ?? 60_000;
  const nonJsPolicy = ["allow_observe", "fallback_rate_limit", "block"].includes(config.nonJsPolicy)
    ? config.nonJsPolicy
    : "allow_observe";
  const allowMachineClients = config.allowMachineClients !== false;
  const activeKeyId = config.activeKeyId || "k1";
  const rawKeys = config.keys && typeof config.keys === "object" ? config.keys : {};
  const replayStore = config.replayStore || null; // 可选跨节点原子防重放存储
  const browserWorkBits = config.browserWorkBits ?? 12;
  if (enabled && (!Number.isSafeInteger(browserWorkBits) || browserWorkBits < 12 || browserWorkBits > 24))
    throw new RangeError("browserWorkBits must be 12..24 when challenges are enabled");
  if (enabled && replayStore && typeof replayStore.consumeIfAbsent !== "function")
    throw new TypeError("replayStore must implement atomic consumeIfAbsent(nonce, expiresAt)");

  const cryptoKeyCache = new Map();
  const browserNonces = new Map(); // browser nonce -> expiresAt
  const apiNonces = new Map(); // API nonce -> expiresAt
  const issuanceRates = new Map(); // identity -> { count, windowStart }

  async function getCryptoKey(kid) {
    if (cryptoKeyCache.has(kid)) return cryptoKeyCache.get(kid);
    const secret = rawKeys[kid];
    if (typeof secret !== "string" || secret.length < 16) {
      throw new Error(`Missing or weak challenge signing key for kid="${kid}" (min 16 chars)`);
    }
    const pending = globalThis.crypto.subtle.importKey(
      "raw", ENCODER.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"],
    );
    cryptoKeyCache.set(kid, pending);
    try {
      const key = await pending;
      cryptoKeyCache.set(kid, key);
      return key;
    } catch (error) {
      if (cryptoKeyCache.get(kid) === pending) cryptoKeyCache.delete(kid);
      throw error;
    }
  }

  function pruneNonces(store, now) {
    for (const [nonce, expiresAt] of store)
      if (expiresAt <= now) store.delete(nonce);
  }

  async function consumeNonce(store, kind, nonce, expiresAt, now) {
    if (replayStore) {
      // An atomic insert-if-absent is required: has()+add() can race across workers.
      return (await replayStore.consumeIfAbsent(`${kind}:${nonce}`, expiresAt)) === true;
    }
    const existing = store.get(nonce);
    if (existing && existing > now) return false;
    if (store.size >= maxNonces) pruneNonces(store, now);
    if (store.size >= maxNonces) return false;
    store.set(nonce, expiresAt);
    return true;
  }

  function checkIssuanceRate(identity, now) {
    if (!identity) return true;
    let rec = issuanceRates.get(identity);
    if (!rec || now - rec.windowStart >= rateLimitWindowMs) {
      if (issuanceRates.size >= 4096) issuanceRates.delete(issuanceRates.keys().next().value);
      rec = { count: 0, windowStart: now };
      issuanceRates.set(identity, rec);
    }
    rec.count += 1;
    return rec.count <= rateLimitMax;
  }

  async function issueChallenge({ identity = "", sessionBind = "", purpose = "browser", scope = "/" } = {}, now = Date.now()) {
    if (!enabled) return { issued: false, reason: "disabled" };
    if (!checkIssuanceRate(identity, now)) {
      return { issued: false, reason: "challenge_rate_limited" };
    }
    const kid = activeKeyId;
    const key = await getCryptoKey(kid);
    const payload = {
      kid,
      nonce: randomNonce(16),
      iat: now,
      exp: now + ttlMs,
      purpose,
      scope: String(scope).slice(0, 128),
      bind: String(sessionBind).slice(0, 128),
      workBits: browserWorkBits,
    };
    const payloadBytes = ENCODER.encode(JSON.stringify(payload));
    const sig = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, payloadBytes));
    const token = `${toBase64Url(payloadBytes)}.${toBase64Url(sig)}`;
    return { issued: true, token, expiresAt: payload.exp, purpose, nonJsPolicy, workBits: browserWorkBits };
  }

  async function verifyChallengeToken(token, { sessionBind = "", purpose = "browser", scope = "/", proof = "" } = {}, now = Date.now()) {
    if (!enabled) return { valid: false, reason: "disabled" };
    if (typeof token !== "string") return { valid: false, reason: "missing_token" };
    const dot = token.indexOf(".");
    if (dot <= 0 || dot === token.length - 1) return { valid: false, reason: "malformed_token" };

    let payloadBytes, sigBytes, payload;
    try {
      payloadBytes = fromBase64Url(token.slice(0, dot));
      sigBytes = fromBase64Url(token.slice(dot + 1));
      payload = JSON.parse(DECODER.decode(payloadBytes));
    } catch {
      return { valid: false, reason: "decode_failed" };
    }

    if (!payload || !payload.kid || typeof payload.nonce !== "string" || payload.nonce.length > 128 ||
        !/^[A-Za-z0-9_-]{8,128}$/.test(payload.nonce) || !Number.isFinite(payload.exp)) {
      return { valid: false, reason: "invalid_payload" };
    }
    if (now > payload.exp) return { valid: false, reason: "expired" };
    if (payload.purpose !== purpose) return { valid: false, reason: "purpose_mismatch" };
    if (payload.scope !== String(scope).slice(0, 128) && payload.scope !== "*") {
      return { valid: false, reason: "scope_mismatch" };
    }
    if (payload.bind && payload.bind !== String(sessionBind).slice(0, 128)) {
      return { valid: false, reason: "session_bind_mismatch" };
    }

    let key;
    try {
      key = await getCryptoKey(payload.kid);
    } catch {
      return { valid: false, reason: "unknown_key" };
    }
    const expectedSig = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, payloadBytes));
    if (!timingSafeEqual(expectedSig, sigBytes)) {
      return { valid: false, reason: "bad_signature" };
    }
    // A token echoed back without independent work must never pass.
    // Proof of work increases attacker cost but is not proof of human identity.
    if (purpose === "browser") {
      if (!Number.isSafeInteger(payload.workBits) || payload.workBits !== browserWorkBits ||
          typeof proof !== "string" || !/^[0-9a-z]{1,16}$/.test(proof))
        return { valid: false, reason: "missing_or_invalid_proof" };
      const digest = new Uint8Array(await globalThis.crypto.subtle.digest(
        "SHA-256", ENCODER.encode(`${token}:${proof}`)));
      let bits = payload.workBits;
      for (const byte of digest) {
        if (bits <= 0) break;
        const take = Math.min(bits, 8);
        if ((byte >>> (8 - take)) !== 0)
          return { valid: false, reason: "insufficient_work" };
        bits -= take;
      }
    }
    const fresh = await consumeNonce(browserNonces, "browser", payload.nonce, payload.exp, now);
    if (!fresh) return { valid: false, reason: "replayed_nonce" };

    return { valid: true, kid: payload.kid, purpose: payload.purpose, expiresAt: payload.exp };
  }

  async function verifyApiSignature(request, bodyBytes, now = Date.now()) {
    if (!enabled) return { valid: false, reason: "disabled" };
    if (!allowMachineClients) return { valid: false, reason: "machine_clients_disabled" };
    const tsHeader = request.headers.get("x-edgeaegis-ts");
    const nonce = request.headers.get("x-edgeaegis-nonce");
    const sigHeader = request.headers.get("x-edgeaegis-sig");
    const kid = request.headers.get("x-edgeaegis-kid") || activeKeyId;
    if (!tsHeader || !nonce || !sigHeader) return { valid: false, reason: "missing_api_auth_headers" };
    if (!/^[A-Za-z0-9._-]{8,128}$/.test(nonce))
      return { valid: false, reason: "invalid_nonce" };
    if (!/^\d{1,16}$/.test(tsHeader)) return { valid: false, reason: "invalid_timestamp" };
    const ts = Number(tsHeader);
    if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > apiSkewMs) {
      return { valid: false, reason: "timestamp_out_of_window" };
    }
    let key;
    try {
      key = await getCryptoKey(kid);
    } catch {
      return { valid: false, reason: "unknown_key" };
    }
    const url = new URL(request.url);
    const bodyDigest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bodyBytes || new Uint8Array(0)));
    const canonical = `${request.method.toUpperCase()}\n${url.pathname}${url.search}\n${tsHeader}\n${nonce}\n${toBase64Url(bodyDigest)}`;
    const expected = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, ENCODER.encode(canonical)));
    let provided;
    try {
      provided = fromBase64Url(sigHeader);
    } catch {
      return { valid: false, reason: "malformed_signature" };
    }
    if (!timingSafeEqual(expected, provided)) return { valid: false, reason: "bad_signature" };
    const fresh = await consumeNonce(apiNonces, "api", `${kid}:${nonce}`, ts + apiSkewMs + 1, now);
    if (!fresh) return { valid: false, reason: "replayed_nonce" };
    return { valid: true, kid, clientType: "api" };
  }

  return {
    enabled,
    nonJsPolicy,
    allowMachineClients,
    issueChallenge,
    verifyChallengeToken,
    verifyApiSignature,
    getStats: () => ({
      enabled,
      activeKeyId,
      cachedNonces: browserNonces.size + apiNonces.size,
      trackedIssuanceKeys: issuanceRates.size,
      nonJsPolicy,
    }),
  };
}
