/**
 * EdgeAegis 分布式共享安全情报客户端
 *
 * 设计约束：
 * - 上传、订阅、自动应用三者独立显式控制（默认全部关闭 / opt-in）
 * - 严禁默认上传完整请求体、Cookie、Authorization、API Key、PII 或业务原始数据
 * - 仅交换脱敏后的签名摘要、攻击类别、规则/CVE ID、行为序列特征、时间与置信度
 * - 多源交叉验证、节点声誉、防投毒、过期与吊销、本地有界缓存与离线降级
 */

const ENCODER = new TextEncoder();

const SENSITIVE_KEY_RE = /(?:cookie|auth|token|secret|password|apikey|api_key|email|phone|ssn|id_card|body|raw|payload)/i;

function fnv1aHex(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

function toHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

/** 严格脱敏构造可共享的安全情报条目（不保留任何原始请求体/凭证/PII） */
export function sanitizeIntelSignal(raw = {}, nodeId = "local", now = Date.now()) {
  const category = String(raw.category || "unknown").slice(0, 48).toLowerCase();
  const ruleId = raw.ruleId ? String(raw.ruleId).slice(0, 96) : undefined;
  const cveId = raw.cveId && /^CVE-\d{4}-\d{4,7}$/i.test(raw.cveId) ? raw.cveId.toUpperCase() : undefined;
  const sigInput = `${category}|${ruleId || ""}|${cveId || ""}|${raw.patternHash || raw.pathTemplate || ""}`;
  const sigHash = raw.sigHash && /^[a-f0-9]{8,64}$/i.test(raw.sigHash)
    ? raw.sigHash.toLowerCase()
    : fnv1aHex(sigInput);

  const behaviorSeq = Array.isArray(raw.behaviorSeq)
    ? raw.behaviorSeq.slice(0, 12).map((s) => fnv1aHex(String(s).slice(0, 128)))
    : [];

  // 显式丢弃敏感键
  const cleanMeta = {};
  if (raw.meta && typeof raw.meta === "object") {
    for (const [k, v] of Object.entries(raw.meta)) {
      if (SENSITIVE_KEY_RE.test(k)) continue;
      if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
        cleanMeta[k.slice(0, 32)] = typeof v === "string" ? v.slice(0, 64) : v;
      }
    }
  }

  return {
    sigHash,
    category,
    ruleId,
    cveId,
    behaviorSeq,
    firstSeen: Number.isFinite(raw.firstSeen) ? raw.firstSeen : now,
    lastSeen: Number.isFinite(raw.lastSeen) ? raw.lastSeen : now,
    confidence: Math.max(0, Math.min(1, Number.isFinite(raw.confidence) ? raw.confidence : 0.6)),
    sourceId: String(raw.sourceId || nodeId).slice(0, 64),
    ttlMs: Math.max(60_000, Math.min(7 * 24 * 3600_000, Number.isFinite(raw.ttlMs) ? raw.ttlMs : 3_600_000)),
    actionHint: raw.actionHint === "block" ? "block" : "observe",
    meta: cleanMeta,
  };
}

export function createSharedIntelClient(config = {}) {
  const uploadEnabled = config.uploadEnabled === true;
  const subscribeEnabled = config.subscribeEnabled === true;
  const autoApplyMode = ["off", "observe", "high_confidence_block"].includes(config.autoApplyMode)
    ? config.autoApplyMode
    : "off";
  const nodeId = config.nodeId || "edgeaegis-node";
  const endpoint = typeof config.endpoint === "string" ? config.endpoint : "";
  const signingSecret = typeof config.signingSecret === "string" ? config.signingSecret : "";
  const feedSigningSecret = typeof config.feedSigningSecret === "string" ? config.feedSigningSecret : "";
  if (subscribeEnabled && autoApplyMode === "high_confidence_block" && feedSigningSecret.length < 32)
    throw new Error("high_confidence_block requires a feedSigningSecret of at least 32 characters");
  const maxCache = config.maxCache ?? 4096;
  const minSourcesForBlock = Math.max(1, config.minSourcesForBlock ?? 2);
  const blockConfidenceThreshold = Math.max(0.5, Math.min(1, config.blockConfidenceThreshold ?? 0.9));
  const fetchImpl = config.fetch || globalThis.fetch;

  const cache = new Map(); // sigHash -> { entry, sources: Set<string>, expiresAt, revoked }
  const revokedHashes = new Set();
  const sourceReputation = new Map(); // sourceId -> 0..1
  const outbox = [];
  let cryptoKey = null;

  async function getKey() {
    if (cryptoKey) return cryptoKey;
    if (!signingSecret || signingSecret.length < 16) return null;
    cryptoKey = await globalThis.crypto.subtle.importKey(
      "raw",
      ENCODER.encode(signingSecret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"],
    );
    return cryptoKey;
  }

  async function signPayload(payload) {
    const key = await getKey();
    if (!key) return null;
    const sig = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, ENCODER.encode(payload)));
    return toHex(sig);
  }

  function ingest(rawEntry, now = Date.now()) {
    const entry = sanitizeIntelSignal(rawEntry, rawEntry?.sourceId || "external", now);
    if (revokedHashes.has(entry.sigHash)) return { accepted: false, reason: "revoked" };
    if (entry.lastSeen + entry.ttlMs < now) return { accepted: false, reason: "expired" };

    const rep = sourceReputation.get(entry.sourceId) ?? 0.7;
    if (rep < 0.2) return { accepted: false, reason: "low_reputation_source" };

    let record = cache.get(entry.sigHash);
    if (!record) {
      if (cache.size >= maxCache) cache.delete(cache.keys().next().value);
      record = {
        entry,
        sources: new Set([entry.sourceId]),
        expiresAt: entry.lastSeen + entry.ttlMs,
        weightedConfidence: entry.confidence * rep,
      };
      cache.set(entry.sigHash, record);
    } else {
      record.sources.add(entry.sourceId);
      record.expiresAt = Math.max(record.expiresAt, entry.lastSeen + entry.ttlMs);
      record.entry.lastSeen = Math.max(record.entry.lastSeen, entry.lastSeen);
      // 多源交叉验证提升置信度（不超过 1.0）
      record.weightedConfidence = Math.min(1.0, Math.max(record.weightedConfidence, entry.confidence * rep) + 0.05 * (record.sources.size - 1));
    }
    return {
      accepted: true,
      sigHash: entry.sigHash,
      sourcesCount: record.sources.size,
      confidence: Number(record.weightedConfidence.toFixed(3)),
    };
  }

  function revoke(sigHash) {
    revokedHashes.add(String(sigHash).toLowerCase());
    cache.delete(String(sigHash).toLowerCase());
  }

  function adjustReputation(sourceId, delta) {
    const current = sourceReputation.get(sourceId) ?? 0.7;
    sourceReputation.set(sourceId, Math.max(0, Math.min(1, current + delta)));
  }

  function lookup(sigHash, now = Date.now()) {
    if (autoApplyMode === "off" || !sigHash) return null;
    const key = String(sigHash).toLowerCase();
    if (revokedHashes.has(key)) return null;
    const record = cache.get(key);
    if (!record) return null;
    if (record.expiresAt < now) {
      cache.delete(key);
      return null;
    }
    const canBlock =
      autoApplyMode === "high_confidence_block" &&
      record.entry.actionHint === "block" &&
      record.sources.size >= minSourcesForBlock &&
      record.weightedConfidence >= blockConfidenceThreshold;
    return {
      matched: true,
      action: canBlock ? "block" : "observe",
      sigHash: key,
      category: record.entry.category,
      cveId: record.entry.cveId,
      confidence: record.weightedConfidence,
      sourcesCount: record.sources.size,
    };
  }

  function queueSignal(rawSignal, now = Date.now()) {
    if (!uploadEnabled) return null;
    const clean = sanitizeIntelSignal(rawSignal, nodeId, now);
    if (outbox.length < 256) outbox.push(clean);
    return clean;
  }

  async function sync() {
    if (!endpoint) return { ok: false, offline: true, reason: "no_endpoint" };
    const result = { ok: true, uploaded: 0, fetched: 0, offline: false };
    try {
      if (uploadEnabled && outbox.length > 0) {
        const batch = outbox.splice(0, 64);
        const body = JSON.stringify({ nodeId, signals: batch });
        const sig = await signPayload(body);
        const res = await fetchImpl(`${endpoint.replace(/\/$/, "")}/v1/signals`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-edgeaegis-node": nodeId,
            ...(sig ? { "x-edgeaegis-sig": sig } : {}),
          },
          body,
          signal: AbortSignal.timeout(5000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        result.uploaded = batch.length;
      }
      if (subscribeEnabled) {
        const res = await fetchImpl(`${endpoint.replace(/\/$/, "")}/v1/feed`, {
          headers: { "x-edgeaegis-node": nodeId },
          signal: AbortSignal.timeout(5000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const rawFeed = await res.text();
        if (rawFeed.length > 1024 * 1024) throw new Error("intel_feed_too_large");
        if (feedSigningSecret) {
          const signature = res.headers.get("x-edgeaegis-feed-sig") || "";
          if (!/^[a-f0-9]{64}$/i.test(signature)) throw new Error("unsigned_intel_feed");
          const key = await globalThis.crypto.subtle.importKey("raw", ENCODER.encode(feedSigningSecret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
          const expected = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, ENCODER.encode(rawFeed)));
          const hex = toHex(expected);
          let difference = 0;
          for (let i = 0; i < 64; i++) difference |= hex.charCodeAt(i) ^ signature.toLowerCase().charCodeAt(i);
          if (difference !== 0) throw new Error("invalid_intel_feed_signature");
        }
        const data = JSON.parse(rawFeed);
        for (const rev of data.revoked || []) revoke(rev);
        for (const item of data.signals || []) {
          if (ingest(item).accepted) result.fetched += 1;
        }
      }
      return result;
    } catch (err) {
      // 优雅离线降级：保留本地缓存，不影响主站请求处理
      return { ok: false, offline: true, reason: err instanceof Error ? err.message : "sync_error" };
    }
  }

  return {
    uploadEnabled,
    subscribeEnabled,
    autoApplyMode,
    ingest,
    revoke,
    adjustReputation,
    lookup,
    queueSignal,
    sync,
    getStats: () => ({
      uploadEnabled,
      subscribeEnabled,
      autoApplyMode,
      cachedSignals: cache.size,
      revokedCount: revokedHashes.size,
      outboxSize: outbox.length,
    }),
  };
}
