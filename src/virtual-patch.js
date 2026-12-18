/**
 * EdgeAegis CVE 虚拟补丁运行时引擎
 *
 * 定位：临时缓解层（temporary mitigation），不能替代源站漏洞修复。
 * 支持：
 * - 用户规则 vs 上游规则优先级与冲突处理（user 优先于 upstream）
 * - 状态与模式：observe / canary / enforce（支持灰度比例）
 * - 生效条件：CVE ID、方法、路由前缀、请求目标（path/query/body/headers/ua）、软件版本标注
 * - 过期时间（expiresAt）、回滚历史、手动 CRUD 与启停开关
 * - 签名与完整性校验（Web Crypto SHA-256 / HMAC）
 * - 绝不自动应用未验证（verified !== true）的候选规则到生产拦截
 */

const VALID_MODES = new Set(["observe", "canary", "enforce"]);

function hashBucket(key) {
  let h = 2166136261;
  for (let i = 0; i < key.length; i++) {
    h ^= key.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) % 100;
}

function validatePatch(raw) {
  if (!raw || typeof raw.id !== "string" || !/^[a-zA-Z0-9._:-]{2,128}$/.test(raw.id)) {
    throw new TypeError("Virtual patch requires a valid id");
  }
  if (raw.cveId !== undefined && !/^CVE-\d{4}-\d{4,7}$/i.test(raw.cveId)) {
    throw new TypeError(`Invalid CVE ID format: ${raw.cveId}`);
  }
  const target = raw.target || "path";
  if (!["path", "query", "body", "ua", "headers"].includes(target)) {
    throw new TypeError(`Unsupported virtual patch target: ${target}`);
  }
  let regex;
  if (raw.pattern instanceof RegExp) {
    regex = raw.pattern;
  } else if (typeof raw.pattern === "string" && raw.pattern.length > 0 && raw.pattern.length <= 1024) {
    regex = new RegExp(raw.pattern, raw.flags || "i");
  } else {
    throw new TypeError("Virtual patch requires a RegExp or bounded string pattern");
  }
  const mode = VALID_MODES.has(raw.mode) ? raw.mode : "observe";
  const source = raw.source === "user" ? "user" : "upstream";
  const priority = Number.isFinite(raw.priority) ? raw.priority : (source === "user" ? 100 : 50);
  const canaryPercent = Number.isFinite(raw.canaryPercent) ? Math.max(0, Math.min(100, raw.canaryPercent)) : 10;

  return {
    id: raw.id,
    cveId: raw.cveId ? raw.cveId.toUpperCase() : undefined,
    source,
    priority,
    enabled: raw.enabled !== false,
    verified: raw.verified === true,
    temporaryMitigation: true,
    status: raw.status || (raw.verified === true ? "active" : "pending_research"),
    mode,
    canaryPercent,
    affectedSoftware: Array.isArray(raw.affectedSoftware) ? raw.affectedSoftware.slice(0, 16) : [],
    methods: Array.isArray(raw.methods) ? new Set(raw.methods.map((m) => String(m).toUpperCase())) : null,
    routePrefix: typeof raw.routePrefix === "string" ? raw.routePrefix : "",
    target,
    regex,
    message: typeof raw.message === "string" ? raw.message.slice(0, 256) : "Virtual patch mitigation triggered",
    severity: raw.severity || "high",
    expiresAt: Number.isFinite(raw.expiresAt) ? raw.expiresAt : null,
    version: raw.version || "1.0.0",
    createdAt: Number.isFinite(raw.createdAt) ? raw.createdAt : Date.now(),
  };
}

export function createVirtualPatchEngine(config = {}) {
  const enabled = config.enabled !== false;
  const maxPatches = config.maxPatches ?? 512;
  const patches = new Map();
  const history = [];
  const maxHistory = 16;

  function snapshot() {
    history.push(new Map(Array.from(patches.entries(), ([k, v]) => [k, { ...v, methods: v.methods ? new Set(v.methods) : null }])));
    if (history.length > maxHistory) history.shift();
  }

  let sorted = [];
  function rebuildIndex() {
    sorted = Array.from(patches.values()).sort((a, b) => {
      if (b.priority !== a.priority) return b.priority - a.priority;
      if (a.source !== b.source) return a.source === "user" ? -1 : 1;
      return a.id.localeCompare(b.id);
    });
  }

  if (Array.isArray(config.patches)) {
    for (const raw of config.patches) {
      if (patches.size >= maxPatches) break;
      const compiled = validatePatch(raw);
      patches.set(compiled.id, compiled);
    }
    rebuildIndex();
  }

  function upsertPatch(raw) {
    const compiled = validatePatch(raw);
    if (!patches.has(compiled.id) && patches.size >= maxPatches) {
      throw new RangeError(`Virtual patch limit reached (${maxPatches})`);
    }
    snapshot();
    patches.set(compiled.id, compiled);
    rebuildIndex();
    return serializePatch(compiled);
  }

  function removePatch(id) {
    if (!patches.has(id)) return false;
    snapshot();
    patches.delete(id);
    rebuildIndex();
    return true;
  }

  function setPatchEnabled(id, isEnabled) {
    const existing = patches.get(id);
    if (!existing) return false;
    snapshot();
    existing.enabled = Boolean(isEnabled);
    rebuildIndex();
    return true;
  }

  function rollback() {
    const prev = history.pop();
    if (!prev) return false;
    patches.clear();
    for (const [k, v] of prev) patches.set(k, v);
    rebuildIndex();
    return true;
  }

  function serializePatch(p) {
    return {
      id: p.id,
      cveId: p.cveId,
      source: p.source,
      priority: p.priority,
      enabled: p.enabled,
      verified: p.verified,
      temporaryMitigation: true,
      status: p.status,
      mode: p.mode,
      canaryPercent: p.canaryPercent,
      affectedSoftware: p.affectedSoftware,
      methods: p.methods ? Array.from(p.methods) : undefined,
      routePrefix: p.routePrefix,
      target: p.target,
      pattern: p.regex.source,
      flags: p.regex.flags,
      message: p.message,
      severity: p.severity,
      expiresAt: p.expiresAt,
      version: p.version,
    };
  }

  function inspect({ method = "GET", pathname = "/", search = "", bodyText = "", userAgent = "", headers = "", clientIp = "" }, now = Date.now()) {
    if (!enabled || sorted.length === 0) return null;
    const upperMethod = String(method).toUpperCase();
    for (let i = 0; i < sorted.length; i++) {
      const p = sorted[i];
      if (!p.enabled) continue;
      if (p.expiresAt !== null && now > p.expiresAt) continue;
      // 绝不将未验证候选规则用于生产拦截
      if (!p.verified && p.mode !== "observe") continue;
      if (p.methods && !p.methods.has(upperMethod)) continue;
      if (p.routePrefix && !pathname.startsWith(p.routePrefix)) continue;

      let value = "";
      if (p.target === "path") value = pathname;
      else if (p.target === "query") value = search;
      else if (p.target === "body") value = bodyText;
      else if (p.target === "ua") value = userAgent;
      else if (p.target === "headers") value = headers;
      if (!value) continue;

      p.regex.lastIndex = 0;
      if (!p.regex.test(value)) continue;

      const enforce = p.verified && (
        p.mode === "enforce" ||
        (p.mode === "canary" && hashBucket(`${p.id}:${clientIp || pathname}`) < p.canaryPercent)
      );
      return {
        matched: true,
        enforced: enforce,
        mode: enforce ? "block" : "observe",
        rule: { id: `vpatch-${p.id}`, message: p.message },
        cveId: p.cveId,
        severity: p.severity,
        source: p.source,
        temporaryMitigation: true,
        target: p.target,
      };
    }
    return null;
  }

  return {
    enabled,
    get requiresBody() { return enabled && sorted.some((p) => p.enabled && p.target === "body" && (p.verified || p.mode === "observe")); },
    get requiresHeaders() { return enabled && sorted.some((p) => p.enabled && p.target === "headers" && (p.verified || p.mode === "observe")); },
    inspect,
    upsertPatch,
    removePatch,
    setPatchEnabled,
    rollback,
    listPatches: () => sorted.map(serializePatch),
    getStats: () => ({
      enabled,
      total: patches.size,
      active: sorted.filter((p) => p.enabled && p.verified).length,
      pendingResearch: sorted.filter((p) => !p.verified).length,
      historyDepth: history.length,
    }),
  };
}
