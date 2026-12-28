import { parseIp } from "./ip-address.js";

/**
 * EdgeAegis 跨请求行为关联与自适应风险评分决策引擎
 *
 * 零外部依赖、有界内存（LRU + TTL + 指数半衰期衰减），支持：
 * 1. 多维客户端标识（IPv4、IPv6 前缀归一化、可选会话绑定，兼容 NAT/共享出口）
 * 2. 路径序列与访问模式分析（修复旧版只记录 path changes 不参与分析的问题）
 * 3. 频率、请求间隔方差（低慢速探测识别）、HTTP 方法/UA/会话一致性变化
 * 4. CRS/CVE/行为事件多维加权融合、去重冷却、历史恢复（防正常流量投毒）
 * 5. 每路由基线、多级决策（observe / rate_limit / challenge / block / temp_ban）
 * 6. 策略版本化、误报反馈有界自调优、快速回滚、可解释决策事件
 * 7. 可选跨节点状态增量导出/合并（无强制云端 KV/数据库依赖）
 */

const VALID_MODES = new Set(["off", "observe", "block", "enforce"]);
const DEFAULT_ACTIONS = Object.freeze({
  observe: 4,
  rateLimit: 8,
  challenge: 12,
  block: 18,
  tempBan: 26,
});

const DEFAULT_SEVERITY_WEIGHTS = Object.freeze({
  low: 1.5,
  medium: 3.0,
  high: 5.0,
  critical: 8.0,
  info: 0.5,
});

const DEFAULT_CATEGORY_WEIGHTS = Object.freeze({
  sqli: 1.25,
  rce: 1.4,
  xss: 1.1,
  lfi: 1.2,
  ssrf: 1.25,
  cve: 1.35,
  scanner: 1.0,
  protocol: 0.85,
  auth: 1.15,
  custom: 1.0,
  intel: 1.2,
});

const PROBE_PATH_RE = /(?:^|\/)(?:\.env|\.git|\.svn|\.htaccess|wp-login|wp-admin|wp-config|xmlrpc\.php|phpinfo|phpmyadmin|adminer|actuator\/env|swagger|graphql\.json|server-status|id_rsa|etc\/passwd)(?:[/?#]|$)/i;
const UUID_SEG_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NUM_SEG_RE = /^\d{1,20}$/;

function normalizePathTemplate(rawPath) {
  if (!rawPath || typeof rawPath !== "string") return "/";
  const trimmed = rawPath.split("?", 1)[0].slice(0, 256);
  const parts = trimmed.split("/");
  const out = new Array(parts.length);
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (!seg) out[i] = "";
    else if (NUM_SEG_RE.test(seg)) out[i] = ":id";
    else if (UUID_SEG_RE.test(seg)) out[i] = ":uuid";
    else out[i] = seg;
  }
  return out.join("/") || "/";
}

function normalizeIpBucket(ip, ipv6Prefix = 64) {
  if (!ip || typeof ip !== "string") return "";
  const trimmed = ip.trim().toLowerCase();
  if (!trimmed.includes(":")) return trimmed;
  // IPv6 按前缀归一化（默认 /64），降低同网段 SLAAC 地址轮换带来的逃逸
  let address;
  try {
    address = parseIp(trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed);
  } catch { return trimmed; }
  if (address.isIPv4MappedAddress()) return address.bytes.subarray(12).join(".");
  const keepGroups = Math.max(1, Math.min(8, Math.floor(ipv6Prefix / 16)));
  const groups = [];
  for (let i = 0; i < keepGroups * 2; i += 2) {
    groups.push(((address.bytes[i] << 8) | address.bytes[i + 1]).toString(16).padStart(4, "0"));
  }
  return `${groups.join(":")}::/${keepGroups * 16}`;
}

function deriveClientIdentity(ip, meta = {}, ipv6Prefix = 64) {
  const bucket = normalizeIpBucket(ip, ipv6Prefix);
  if (!bucket) return "";
  const sessionId = typeof meta.sessionId === "string" && meta.sessionId
    ? meta.sessionId.slice(0, 64)
    : "";
  // 若存在显式会话标识，使用网段+会话组合降低 NAT/共享出口连坐误伤
  return sessionId ? `${bucket}|s:${sessionId}` : bucket;
}

function matchRouteBaseline(pathname, routeBaselines) {
  if (!routeBaselines || !routeBaselines.length) return null;
  let best = null;
  for (let i = 0; i < routeBaselines.length; i++) {
    const rule = routeBaselines[i];
    if (!rule?.prefix) continue;
    if (pathname.startsWith(rule.prefix)) {
      if (!best || rule.prefix.length > best.prefix.length) best = rule;
    }
  }
  return best;
}

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

function fnv1a(str) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16);
}

function clonePolicy(policy) {
  return {
    version: policy.version,
    mode: policy.mode,
    threshold: policy.threshold,
    actions: { ...policy.actions },
    minThreshold: policy.minThreshold,
    maxThreshold: policy.maxThreshold,
    halfLifeMs: policy.halfLifeMs,
    ttlMs: policy.ttlMs,
    dedupWindowMs: policy.dedupWindowMs,
    attackWeight: policy.attackWeight,
    probePathWeight: policy.probePathWeight,
    sequenceWeight: policy.sequenceWeight,
    intervalAnomalyWeight: policy.intervalAnomalyWeight,
    headerShiftWeight: policy.headerShiftWeight,
    normalRecoveryPerReq: policy.normalRecoveryPerReq,
    maxRecoveryPerWindow: policy.maxRecoveryPerWindow,
    benignPathDiversity: policy.benignPathDiversity,
    routeBaselines: (policy.routeBaselines || []).map((r) => ({ ...r })),
  };
}

export function createAdaptiveRisk(config = {}) {
  const initialMode = config.mode ?? "off";
  const capacity = config.capacity ?? 4096;
  const halfLifeMs = config.halfLifeMs ?? 60_000;
  const threshold = config.threshold ?? 12;
  const ttlMs = config.ttlMs ?? Math.max(halfLifeMs * 10, 600_000);
  const ipv6Prefix = config.ipv6Prefix ?? 64;
  const maxSequenceLength = config.maxSequenceLength ?? 16;
  const maxUniquePaths = config.maxUniquePaths ?? 24;
  const maxTimestamps = config.maxTimestamps ?? 20;
  const maxDedupEntries = config.maxDedupEntries ?? 24;
  const maxPolicyHistory = 10;

  if (
    !VALID_MODES.has(initialMode) ||
    !Number.isSafeInteger(capacity) || capacity < 1 || capacity > 100_000 ||
    !Number.isFinite(halfLifeMs) || halfLifeMs <= 0 ||
    !Number.isFinite(threshold) || threshold <= 0 ||
    !Number.isFinite(ttlMs) || ttlMs <= 0
  ) {
    throw new RangeError("Invalid adaptive risk configuration");
  }

  let policy = {
    version: config.policyVersion ?? "1.0.0",
    mode: initialMode,
    threshold,
    minThreshold: config.minThreshold ?? Math.max(4, threshold * 0.5),
    maxThreshold: config.maxThreshold ?? threshold * 2.5,
    actions: {
      observe: config.actions?.observe ?? Math.min(DEFAULT_ACTIONS.observe, threshold * 0.35),
      rateLimit: config.actions?.rateLimit ?? Math.min(DEFAULT_ACTIONS.rateLimit, threshold * 0.7),
      challenge: config.actions?.challenge ?? threshold,
      block: config.actions?.block ?? (initialMode === "block" ? threshold : DEFAULT_ACTIONS.block),
      tempBan: config.actions?.tempBan ?? Math.max(DEFAULT_ACTIONS.tempBan, threshold * 2),
    },
    halfLifeMs,
    ttlMs,
    dedupWindowMs: config.dedupWindowMs ?? 10_000,
    attackWeight: config.attackWeight ?? 1.0,
    probePathWeight: config.probePathWeight ?? 1.8,
    sequenceWeight: config.sequenceWeight ?? 0.65,
    intervalAnomalyWeight: config.intervalAnomalyWeight ?? 1.2,
    headerShiftWeight: config.headerShiftWeight ?? 0.9,
    normalRecoveryPerReq: config.normalRecoveryPerReq ?? 0.15,
    maxRecoveryPerWindow: config.maxRecoveryPerWindow ?? 1.5,
    benignPathDiversity: config.benignPathDiversity ?? 6,
    routeBaselines: Array.isArray(config.routeBaselines) ? config.routeBaselines.map((r) => ({ ...r })) : [],
  };

  const policyHistory = [];
  const states = new Map();
  let falsePositiveCount = 0;
  let totalDecisions = 0;

  function makeState(now) {
    return {
      score: 0,
      time: now,
      createdAt: now,
      lastAttackAt: 0,
      path: "",
      changes: 0,
      attackCount: 0,
      probeHits: 0,
      seq: [],           // 最近标准化路径模板环形序列
      uniquePaths: new Set(),
      methods: new Set(),
      uaHash: "",
      uaShifts: 0,
      timestamps: [],    // 最近请求时间戳
      categories: new Set(),
      dedup: new Map(),  // key -> lastTimestamp
      recoveryWindowStart: now,
      recoveredInWindow: 0,
      challengePassedUntil: 0,
      factors: Object.create(null),
      updatedAt: now,
    };
  }

  function decayState(s, now) {
    const elapsed = Math.max(0, now - s.time);
    if (elapsed > 0 && s.score > 0) {
      const factor = Math.pow(0.5, elapsed / policy.halfLifeMs);
      s.score *= factor;
      if (s.score < 0.01) s.score = 0;
      for (const key of Object.keys(s.factors)) {
        s.factors[key] *= factor;
        if (s.factors[key] < 0.01) delete s.factors[key];
      }
    }
    if (now - s.recoveryWindowStart >= policy.halfLifeMs) {
      s.recoveryWindowStart = now;
      s.recoveredInWindow = 0;
    }
    s.time = now;
    s.updatedAt = now;
  }

  function pruneExpired(now) {
    for (const [key, entry] of states) {
      if (now - entry.time > policy.ttlMs) states.delete(key);
      else break; // Map 按最近访问排序，遇到未过期的即可提前终止
    }
  }

  function access(identity, now) {
    let s = states.get(identity);
    if (s) {
      if (now - s.time > policy.ttlMs) {
        s = makeState(now);
      } else {
        decayState(s, now);
      }
      states.delete(identity);
    } else {
      if (states.size >= capacity) {
        pruneExpired(now);
        if (states.size >= capacity) {
          states.delete(states.keys().next().value);
        }
      }
      s = makeState(now);
    }
    states.set(identity, s);
    return s;
  }

  function addFactor(s, name, delta) {
    if (!Number.isFinite(delta) || delta === 0) return;
    s.factors[name] = Math.max(0, (s.factors[name] || 0) + delta);
  }

  function computeIntervalAnomaly(timestamps) {
    if (timestamps.length < 5) return 0;
    let sum = 0;
    const intervals = [];
    for (let i = 1; i < timestamps.length; i++) {
      const dt = timestamps[i] - timestamps[i - 1];
      if (dt >= 0) {
        intervals.push(dt);
        sum += dt;
      }
    }
    if (intervals.length < 4) return 0;
    const mean = sum / intervals.length;
    if (mean <= 0) return 0;
    let variance = 0;
    for (let i = 0; i < intervals.length; i++) {
      const d = intervals[i] - mean;
      variance += d * d;
    }
    const cv = Math.sqrt(variance / intervals.length) / mean;
    // 低慢速/机械定时扫描往往呈现极低变异系数 (cv < 0.15)
    if (cv < 0.12 && mean >= 200 && mean <= 30_000) return 1.0;
    if (mean < 50 && intervals.length >= 8) return 0.9; // 极高频突发
    return 0;
  }

  function decideAction(s, pathname, now) {
    const baseline = matchRouteBaseline(pathname, policy.routeBaselines);
    const multiplier = baseline?.riskMultiplier ?? 1.0;
    const effectiveScore = s.score * multiplier;
    const trustDiscount = s.challengePassedUntil > now ? 0.5 : 1.0;
    const finalScore = effectiveScore * trustDiscount;

    if (policy.mode === "off") {
      return { action: "allow", blocked: false, challenged: false, rateLimited: false, score: 0, reason: "disabled" };
    }
    if (policy.mode === "observe") {
      let hint = "allow";
      if (finalScore >= policy.actions.tempBan) hint = "temp_ban";
      else if (finalScore >= policy.actions.block) hint = "block";
      else if (finalScore >= policy.actions.challenge) hint = "challenge";
      else if (finalScore >= policy.actions.rateLimit) hint = "rate_limit";
      else if (finalScore >= policy.actions.observe) hint = "observe";
      return { action: "observe", suggestedAction: hint, blocked: false, challenged: false, rateLimited: false, score: finalScore, reason: hint === "allow" ? "normal" : `would_${hint}` };
    }
    if (policy.mode === "block") {
      // 兼容旧版 block 模式：达到 threshold 即阻断
      const blocked = finalScore >= (baseline?.threshold ?? policy.threshold);
      return {
        action: blocked ? "block" : (finalScore >= policy.actions.observe ? "observe" : "allow"),
        blocked,
        challenged: false,
        rateLimited: false,
        score: finalScore,
        reason: blocked ? "risk_threshold_exceeded" : "normal",
      };
    }

    // enforce 模式：完整多级梯度决策
    const banT = baseline?.tempBanThreshold ?? policy.actions.tempBan;
    const blockT = baseline?.blockThreshold ?? policy.actions.block;
    const chalT = baseline?.challengeThreshold ?? policy.actions.challenge;
    const rlT = baseline?.rateLimitThreshold ?? policy.actions.rateLimit;
    const obsT = baseline?.observeThreshold ?? policy.actions.observe;

    if (finalScore >= banT) {
      return { action: "temp_ban", blocked: true, challenged: false, rateLimited: false, score: finalScore, reason: "risk_temp_ban" };
    }
    if (finalScore >= blockT) {
      return { action: "block", blocked: true, challenged: false, rateLimited: false, score: finalScore, reason: "risk_block" };
    }
    if (finalScore >= chalT) {
      return { action: "challenge", blocked: false, challenged: true, rateLimited: false, score: finalScore, reason: "risk_challenge" };
    }
    if (finalScore >= rlT) {
      return { action: "rate_limit", blocked: false, challenged: false, rateLimited: true, score: finalScore, reason: "risk_rate_limit" };
    }
    return {
      action: finalScore >= obsT ? "observe" : "allow",
      blocked: false,
      challenged: false,
      rateLimited: false,
      score: finalScore,
      reason: finalScore >= obsT ? "risk_observe" : "normal",
    };
  }

  function observe(ip, path, now = Date.now(), meta = {}) {
    if (policy.mode === "off" || !ip) {
      return {
        score: 0,
        blocked: false,
        challenged: false,
        rateLimited: false,
        action: "allow",
        reason: "disabled",
        factors: {},
        policyVersion: policy.version,
      };
    }

    totalDecisions += 1;
    const identity = deriveClientIdentity(ip, meta, ipv6Prefix);
    const s = access(identity, now);
    const template = normalizePathTemplate(path);
    const rawPath = typeof path === "string" ? path.slice(0, 256) : "/";
    const isNewPath = s.path && s.path !== rawPath;
    if (isNewPath) s.changes += 1;
    s.path = rawPath;

    // 路径序列维护（有界环形数组）
    if (s.seq.length === 0 || s.seq[s.seq.length - 1] !== template) {
      s.seq.push(template);
      if (s.seq.length > maxSequenceLength) s.seq.shift();
    }
    if (s.uniquePaths.size < maxUniquePaths) s.uniquePaths.add(template);

    if (meta.method) {
      if (s.methods.size < 10) s.methods.add(String(meta.method).toUpperCase());
    }

    // UA/头特征一致性偏移（同一会话短时间内 UA 突然跳变加少量风险，不单独定罪）
    if (meta.userAgent) {
      const uaHash = fnv1a(String(meta.userAgent).slice(0, 256));
      if (s.uaHash && s.uaHash !== uaHash) {
        s.uaShifts += 1;
        if (s.uaShifts >= 2) {
          const delta = Math.min(2.0, policy.headerShiftWeight);
          s.score = Math.min(policy.threshold * 5, s.score + delta);
          addFactor(s, "header_shift", delta);
        }
      }
      s.uaHash = uaHash;
    }

    // 敏感路径探测特征（非正常路径多样性本身，必须命中高危探测模式）
    if (PROBE_PATH_RE.test(rawPath)) {
      s.probeHits += 1;
      const dedupKey = `probe:${template}`;
      const last = s.dedup.get(dedupKey) || 0;
      if (now - last >= policy.dedupWindowMs) {
        s.dedup.set(dedupKey, now);
        if (s.dedup.size > maxDedupEntries) s.dedup.delete(s.dedup.keys().next().value);
        const delta = policy.probePathWeight;
        s.score = Math.min(policy.threshold * 5, s.score + delta);
        addFactor(s, "probe_path", delta);
      }
    }

    // 跨路径扫描序列关联：只有当「路径切换显著高于正常基线」且「伴随探测或历史攻击」时才计分
    if (s.changes > policy.benignPathDiversity && (s.probeHits > 0 || s.attackCount > 0)) {
      const diversityFactor = Math.min(1.5, (s.uniquePaths.size - policy.benignPathDiversity) / 10);
      if (diversityFactor > 0) {
        const delta = policy.sequenceWeight * diversityFactor;
        s.score = Math.min(policy.threshold * 5, s.score + delta);
        addFactor(s, "path_sequence", delta);
      }
    }

    // 请求时间戳与间隔异常检测（低慢速周期扫描 / 极高频突发）
    s.timestamps.push(now);
    if (s.timestamps.length > maxTimestamps) s.timestamps.shift();
    if (s.timestamps.length >= 5 && (s.probeHits > 0 || s.attackCount > 0 || s.changes > policy.benignPathDiversity)) {
      const intervalScore = computeIntervalAnomaly(s.timestamps);
      if (intervalScore > 0) {
        const delta = intervalScore * policy.intervalAnomalyWeight;
        s.score = Math.min(policy.threshold * 5, s.score + delta);
        addFactor(s, "interval_anomaly", delta);
      }
    }

    // 防投毒有界正常恢复：不能用大量假正常请求瞬间洗白近期攻击
    if (
      s.score > 0 &&
      !PROBE_PATH_RE.test(rawPath) &&
      now - s.lastAttackAt > policy.dedupWindowMs &&
      s.recoveredInWindow < policy.maxRecoveryPerWindow
    ) {
      const credit = Math.min(policy.normalRecoveryPerReq, policy.maxRecoveryPerWindow - s.recoveredInWindow, s.score);
      s.score -= credit;
      s.recoveredInWindow += credit;
    }

    const decision = decideAction(s, rawPath, now);
    return {
      ...decision,
      identity,
      pathChanges: s.changes,
      uniquePaths: s.uniquePaths.size,
      attackCount: s.attackCount,
      factors: { ...s.factors },
      policyVersion: policy.version,
    };
  }

  function attack(ip, now = Date.now(), evidence = {}) {
    if (policy.mode === "off" || !ip) return { score: 0, deduplicated: false };
    const identity = deriveClientIdentity(ip, evidence, ipv6Prefix);
    const s = access(identity, now);

    const ruleId = String(evidence.ruleId || "generic");
    const category = String(evidence.category || "custom").toLowerCase();
    const severity = String(evidence.severity || "high").toLowerCase();
    const reliability = clamp(Number.isFinite(evidence.reliability) ? evidence.reliability : 1.0, 0.1, 1.5);
    const dedupKey = `atk:${ruleId}:${normalizePathTemplate(evidence.path || s.path || "/")}`;
    const last = s.dedup.get(dedupKey) || 0;

    if (now - last < policy.dedupWindowMs) {
      // 同类攻击在去重冷却期内仅做轻量累加，避免误报放大
      s.dedup.set(dedupKey, now);
      const dampened = 0.5 * policy.attackWeight;
      s.score = Math.min(policy.threshold * 5, s.score + dampened);
      addFactor(s, "repeat_dampened", dampened);
      return { score: s.score, deduplicated: true, identity };
    }

    s.dedup.set(dedupKey, now);
    if (s.dedup.size > maxDedupEntries) s.dedup.delete(s.dedup.keys().next().value);

    const sevWeight = DEFAULT_SEVERITY_WEIGHTS[severity] ?? 4.0;
    const catWeight = DEFAULT_CATEGORY_WEIGHTS[category] ?? 1.0;
    // 跨攻击类别组合升级加成
    const crossCategoryBonus = s.categories.size > 0 && !s.categories.has(category) ? 1.2 : 1.0;
    s.categories.add(category);
    s.attackCount += 1;
    s.lastAttackAt = now;

    const delta = Math.max(0.5, sevWeight * catWeight * reliability * crossCategoryBonus * policy.attackWeight);
    s.score = Math.min(policy.threshold * 5, s.score + delta);
    addFactor(s, `attack_${category}`, delta);

    return { score: s.score, deduplicated: false, delta, identity };
  }

  function recordChallengePass(ip, now = Date.now(), meta = {}, trustTtlMs = 300_000) {
    if (!ip) return;
    const identity = deriveClientIdentity(ip, meta, ipv6Prefix);
    const s = access(identity, now);
    s.challengePassedUntil = now + Math.max(10_000, Math.min(3_600_000, trustTtlMs));
    // 挑战通过仅提供有限风险缓解，绝不清零攻击记录，也绝不跳过 CRS 特征检查
    s.score = Math.max(0, s.score * 0.6);
  }

  function recordFalsePositive(ip, now = Date.now(), meta = {}) {
    falsePositiveCount += 1;
    if (ip) {
      const identity = deriveClientIdentity(ip, meta, ipv6Prefix);
      const s = states.get(identity);
      if (s) {
        s.score = Math.max(0, s.score * 0.25);
        s.factors = Object.create(null);
      }
    }
    // 有界自动调优：误报率偏高时微调阈值，但不超出 [minThreshold, maxThreshold]
    if (totalDecisions >= 50 && falsePositiveCount / totalDecisions > 0.02) {
      const next = Math.min(policy.maxThreshold, policy.threshold + 0.5);
      if (next > policy.threshold) {
        if (policy.mode === "enforce") {
          const increase = next - policy.threshold;
          for (const action of Object.keys(DEFAULT_ACTIONS)) {
            const ceiling = Math.max(policy.maxThreshold, DEFAULT_ACTIONS[action]);
            policy.actions[action] = clamp(policy.actions[action] + increase, 0, ceiling);
          }
        }
        policy.threshold = next;
      }
    }
  }

  function updatePolicy(nextConfig = {}) {
    policyHistory.push(clonePolicy(policy));
    if (policyHistory.length > maxPolicyHistory) policyHistory.shift();
    if (nextConfig.mode && VALID_MODES.has(nextConfig.mode)) policy.mode = nextConfig.mode;
    if (Number.isFinite(nextConfig.threshold) && nextConfig.threshold > 0) policy.threshold = nextConfig.threshold;
    if (nextConfig.actions) policy.actions = { ...policy.actions, ...nextConfig.actions };
    if (Array.isArray(nextConfig.routeBaselines)) policy.routeBaselines = nextConfig.routeBaselines.map((r) => ({ ...r }));
    if (typeof nextConfig.version === "string" && nextConfig.version) policy.version = nextConfig.version;
    return clonePolicy(policy);
  }

  function rollbackPolicy() {
    const previous = policyHistory.pop();
    if (!previous) return null;
    policy = previous;
    return clonePolicy(policy);
  }

  function exportDelta(sinceMs = 0) {
    const records = [];
    for (const [identity, s] of states) {
      if (s.updatedAt >= sinceMs && s.score >= 1.0) {
        records.push({
          identity,
          score: Number(s.score.toFixed(3)),
          attackCount: s.attackCount,
          probeHits: s.probeHits,
          categories: Array.from(s.categories),
          updatedAt: s.updatedAt,
        });
      }
    }
    return records;
  }

  function mergeRemoteState(records = [], now = Date.now()) {
    if (!Array.isArray(records)) return 0;
    let merged = 0;
    for (const rec of records) {
      if (!rec || typeof rec.identity !== "string" || !Number.isFinite(rec.score)) continue;
      if (rec.updatedAt && now - rec.updatedAt > policy.ttlMs) continue;
      const s = access(rec.identity, now);
      // 跨节点合并采用保守加权最大，避免多节点重复计分放大
      const remoteScore = clamp(rec.score, 0, policy.threshold * 4);
      if (remoteScore > s.score) {
        s.score = (s.score * 0.3) + (remoteScore * 0.7);
        addFactor(s, "remote_sync", remoteScore * 0.7);
        merged += 1;
      }
      if (Array.isArray(rec.categories)) {
        for (const cat of rec.categories.slice(0, 8)) s.categories.add(String(cat));
      }
    }
    return merged;
  }

  return {
    observe,
    attack,
    recordChallengePass,
    recordFalsePositive,
    updatePolicy,
    rollbackPolicy,
    exportDelta,
    mergeRemoteState,
    getPolicy: () => clonePolicy(policy),
    getPolicyVersion: () => policy.version,
    getStats: () => ({
      mode: policy.mode,
      trackedIdentities: states.size,
      capacity,
      totalDecisions,
      falsePositiveCount,
      policyVersion: policy.version,
    }),
    get size() { return states.size; },
  };
}

export { deriveClientIdentity, normalizeIpBucket, normalizePathTemplate };
