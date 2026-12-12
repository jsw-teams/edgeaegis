/** Bounded O(1) LRU storage and IP token bucket limiter. */
export class BoundedLRU {
  constructor(maxEntries = 10000) {
    this.maxEntries = Math.max(16, maxEntries | 0);
    this.map = new Map();
  }

  get(key) {
    const value = this.map.get(key);
    if (value === undefined) return undefined;
    this.map.delete(key);
    this.map.set(key, value);
    return value;
  }

  set(key, value) {
    if (this.map.has(key)) this.map.delete(key);
    else if (this.map.size >= this.maxEntries) this.map.delete(this.map.keys().next().value);
    this.map.set(key, value);
  }

  delete(key) { return this.map.delete(key); }
  get size() { return this.map.size; }
  clear() { this.map.clear(); }
}

/** Active bans live outside the evicting token LRU and are independently bounded. */
class BanTable {
  constructor(maxEntries, escalationWindowMs) {
    this.maxEntries = Math.max(16, maxEntries | 0);
    this.escalationWindowMs = escalationWindowMs;
    this.map = new Map();
  }

  get(ip, now) {
    const entry = this.map.get(ip);
    if (!entry) return undefined;
    if (entry.until > now) return entry;
    return undefined;
  }

  ban(ip, now, baseDurationMs, maxDurationMs) {
    let entry = this.map.get(ip);
    if (!entry) {
      if (this.map.size >= this.maxEntries) {
        for (const [key, candidate] of this.map) {
          if (now - candidate.lastBan >= this.escalationWindowMs && candidate.until <= now) this.map.delete(key);
        }
      }
      if (this.map.size >= this.maxEntries) {
        let victim;
        for (const [key, candidate] of this.map) {
          const remaining = Math.max(0, candidate.until - now);
          if (!victim || remaining < victim.remaining ||
              (remaining === victim.remaining && candidate.level < victim.level) ||
              (remaining === victim.remaining && candidate.level === victim.level && candidate.lastBan < victim.lastBan)) {
            victim = { key, remaining, level: candidate.level, lastBan: candidate.lastBan };
          }
        }
        if (victim) this.map.delete(victim.key);
      }
      entry = { until: 0, level: 0, lastBan: 0 };
      this.map.set(ip, entry);
    }

    entry.level = now - entry.lastBan <= this.escalationWindowMs ? entry.level + 1 : 1;
    entry.lastBan = now;
    entry.until = now + Math.min(maxDurationMs, baseDurationMs * (2 ** Math.min(entry.level - 1, 20)));
    return entry;
  }

  get size() { return this.map.size; }
}

/** Separate bounded IP token buckets from non-evicting active bans. */
export class RateLimiter {
  constructor(options = {}) {
    this.enabled = options.enabled !== false;
    this.burst = Math.max(1, options.burst ?? 120);
    this.refillPerSec = Math.max(0.1, options.refillPerSec ?? 20);
    this.banMs = Math.max(1, options.banSeconds ?? 300) * 1000;
    this.maxBanMs = Math.max(
      this.banMs,
      Math.max(1, options.maxBanSeconds ?? Math.max(3600, options.banSeconds ?? 300)) * 1000,
    );
    this.escalationWindowMs = Math.max(1, options.escalationWindowSeconds ?? 3600) * 1000;
    this.attackThreshold = Math.max(1, options.attackThreshold ?? 3);
    this.rateLimitBanThreshold = Math.max(2, options.rateLimitBanThreshold ?? 5);
    this.store = new BoundedLRU(options.maxTrackedIps ?? 10000);
    this.bans = new BanTable(options.maxBannedIps ?? options.maxTrackedIps ?? 10000, this.escalationWindowMs);
  }

  check(ip, now = Date.now()) {
    if (!this.enabled || !ip) return { allowed: true, remaining: this.burst };

    const ban = this.bans.get(ip, now);
    if (ban) {
      return {
        allowed: false,
        reason: "ip_temporarily_banned",
        retryAfter: Math.ceil((ban.until - now) / 1000),
        remaining: 0,
      };
    }

    let entry = this.store.get(ip);
    if (!entry) {
      entry = { tokens: this.burst, lastRefill: now, attacks: 0, attackWindowStart: now, overLimit: 0 };
      this.store.set(ip, entry);
    }

    const elapsedSec = Math.max(0, (now - entry.lastRefill) / 1000);
    if (elapsedSec > 0) {
      entry.tokens = Math.min(this.burst, entry.tokens + elapsedSec * this.refillPerSec);
      entry.lastRefill = now;
    }

    if (entry.tokens < 1) {
      entry.overLimit++;
      const retryAfter = Math.max(1, Math.ceil((1 - entry.tokens) / this.refillPerSec));
      if (entry.overLimit >= this.rateLimitBanThreshold) {
        const escalated = this.bans.ban(ip, now, this.banMs, this.maxBanMs);
        if (escalated) {
          entry.overLimit = 0;
          return {
            allowed: false,
            reason: "ip_temporarily_banned",
            retryAfter: Math.ceil((escalated.until - now) / 1000),
            remaining: 0,
          };
        }
      }
      return { allowed: false, reason: "rate_limit_exceeded", retryAfter, remaining: 0 };
    }

    entry.tokens -= 1;
    entry.overLimit = 0;
    return { allowed: true, remaining: Math.floor(entry.tokens) };
  }

  recordAttack(ip, now = Date.now()) {
    if (!this.enabled || !ip) return false;
    let entry = this.store.get(ip);
    if (!entry) {
      entry = { tokens: this.burst, lastRefill: now, attacks: 0, attackWindowStart: now, overLimit: 0 };
      this.store.set(ip, entry);
    }
    if (now - entry.attackWindowStart > 60_000) {
      entry.attacks = 1;
      entry.attackWindowStart = now;
    } else {
      entry.attacks++;
    }
    if (entry.attacks < this.attackThreshold) return false;
    entry.attacks = 0;
    return Boolean(this.bans.ban(ip, now, this.banMs, this.maxBanMs));
  }

  get trackedCount() { return this.store.size; }
  get bannedCount() { return this.bans.size; }
}
