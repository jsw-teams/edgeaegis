/**
 * 有界 O(1) LRU 缓存与令牌桶限流器
 * 设计目标：
 * 1. 利用 JS Map 的插入顺序特性实现纯 O(1) get/set/evict，零额外对象链表分配。
 * 2. 严格固定最大容量 maxEntries，遭遇随机 IP DDoS 攻击时绝不 OOM。
 * 3. 单次限流判定仅做纯数值算术，CPU 耗时微秒级。
 */
export class BoundedLRU {
  constructor(maxEntries = 10000) {
    this.maxEntries = Math.max(16, maxEntries | 0);
    this.map = new Map();
  }

  get(key) {
    const val = this.map.get(key);
    if (val === undefined) return undefined;
    // 刷新活跃顺序（O(1)）
    this.map.delete(key);
    this.map.set(key, val);
    return val;
  }

  set(key, value) {
    if (this.map.has(key)) {
      this.map.delete(key);
    } else if (this.map.size >= this.maxEntries) {
      // 淘汰最久未使用的第一个键
      const oldestKey = this.map.keys().next().value;
      this.map.delete(oldestKey);
    }
    this.map.set(key, value);
  }

  delete(key) {
    return this.map.delete(key);
  }

  get size() {
    return this.map.size;
  }

  clear() {
    this.map.clear();
  }
}

/**
 * 生产级高并发 IP 限流 + 自动封禁控制器
 */
export class RateLimiter {
  constructor(options = {}) {
    this.enabled = options.enabled !== false;
    this.burst = Math.max(1, options.burst ?? 120);
    this.refillPerSec = Math.max(0.1, options.refillPerSec ?? 20);
    this.banMs = Math.max(1, options.banSeconds ?? 300) * 1000;
    this.attackThreshold = Math.max(1, options.attackThreshold ?? 3);
    this.store = new BoundedLRU(options.maxTrackedIps ?? 10000);
  }

  /**
   * 检查并消耗 1 个令牌
   * @returns {{ allowed: boolean, reason?: string, retryAfter?: number, remaining: number }}
   */
  check(ip, now = Date.now()) {
    if (!this.enabled || !ip) {
      return { allowed: true, remaining: this.burst };
    }

    let entry = this.store.get(ip);
    if (!entry) {
      entry = {
        tokens: this.burst - 1,
        lastRefill: now,
        bannedUntil: 0,
        attacks: 0,
        attackWindowStart: now
      };
      this.store.set(ip, entry);
      return { allowed: true, remaining: Math.floor(entry.tokens) };
    }

    // 1. 快速判断封禁状态
    if (entry.bannedUntil > now) {
      return {
        allowed: false,
        reason: "ip_temporarily_banned",
        retryAfter: Math.ceil((entry.bannedUntil - now) / 1000),
        remaining: 0
      };
    }

    // 2. 令牌桶按经过时间平滑回充
    const elapsedSec = Math.max(0, (now - entry.lastRefill) / 1000);
    if (elapsedSec > 0) {
      entry.tokens = Math.min(this.burst, entry.tokens + elapsedSec * this.refillPerSec);
      entry.lastRefill = now;
    }

    if (entry.tokens < 1) {
      entry.bannedUntil = now + this.banMs;
      return {
        allowed: false,
        reason: "rate_limit_exceeded",
        retryAfter: Math.ceil(this.banMs / 1000),
        remaining: 0
      };
    }

    entry.tokens -= 1;
    return { allowed: true, remaining: Math.floor(entry.tokens) };
  }

  /**
   * 记录一次确认的 WAF 攻击，达到阈值则触发自动封禁
   */
  recordAttack(ip, now = Date.now()) {
    if (!this.enabled || !ip) return false;
    let entry = this.store.get(ip);
    if (!entry) {
      entry = {
        tokens: this.burst,
        lastRefill: now,
        bannedUntil: 0,
        attacks: 0,
        attackWindowStart: now
      };
      this.store.set(ip, entry);
    }

    if (now - entry.attackWindowStart > 60_000) {
      entry.attacks = 1;
      entry.attackWindowStart = now;
    } else {
      entry.attacks += 1;
    }

    if (entry.attacks >= this.attackThreshold) {
      entry.bannedUntil = now + this.banMs;
      entry.attacks = 0;
      return true;
    }
    return false;
  }

  get trackedCount() {
    return this.store.size;
  }
}
