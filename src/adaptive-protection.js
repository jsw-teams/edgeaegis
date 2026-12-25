import { parseIp } from "./ip-address.js";

const MINUTE_MS = 60_000;
const ROUTE_ID = /^[a-z][a-z0-9._-]{0,63}$/;
const CRS_RULE_ID = /^(?:seclang-\d{1,12}|stream-libinjection-(?:sqli|xss)|edge-partial-(?:protocol-nul|lfi-path|restricted-file|sensitive-file|rce-command|ssrf-metadata|ssrf-loopback|php-wrapper|java-jndi|node-exec))$/;
const clamp = (value, minimum, maximum) => Math.min(maximum, Math.max(minimum, value));

function boundedInteger(value, name, fallback, minimum, maximum) {
  const result = value ?? fallback;
  if (!Number.isSafeInteger(result) || result < minimum || result > maximum) {
    throw new RangeError(`adaptiveProtection.${name} must be an integer from ${minimum} to ${maximum}`);
  }
  return result;
}

function median(values) {
  if (!values.length) return 0;
  values.sort((a, b) => a - b);
  const middle = values.length >> 1;
  return values.length % 2 ? values[middle] : (values[middle - 1] + values[middle]) / 2;
}

function normalizeClientIp(value) {
  try {
    const ip = parseIp(value);
    return ip.isIPv4MappedAddress() ? ip.toIPv4Address().toString() : ip.toString();
  } catch {
    return "";
  }
}

/**
 * Bounded per-isolate adaptive learning. Only successful, fully inspected
 * requests and native inbound CRS blocks are accepted as labels. Client keys
 * remain in the bounded in-memory map and are never included in reports.
 */
export function createAdaptiveProtection(options = {}) {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("adaptiveProtection must be an object");
  }
  const windowMs = boundedInteger(options.windowMs, "windowMs", 5 * MINUTE_MS, MINUTE_MS, 60 * MINUTE_MS);
  const baselineWindowMs = boundedInteger(options.baselineWindowMs, "baselineWindowMs", 60 * MINUTE_MS,
    10 * MINUTE_MS, 24 * 60 * MINUTE_MS);
  const minTrainingMinutes = boundedInteger(options.minTrainingMinutes, "minTrainingMinutes", 10, 2,
    Math.floor(baselineWindowMs / MINUTE_MS));
  const maxRoutes = boundedInteger(options.maxRoutes, "maxRoutes", 256, 1, 4096);
  const maxClients = boundedInteger(options.maxClients, "maxClients", 1024, 16, 100_000);
  const minAccepted = boundedInteger(options.minAccepted, "minAccepted", 100, 1, 1_000_000_000);
  const minConfirmed = boundedInteger(options.minConfirmed, "minConfirmed", 5, 1, 100_000);
  const minClients = boundedInteger(options.minClients, "minClients", 10, 2, 10_000);
  const minAnomalyRpm = boundedInteger(options.minAnomalyRpm, "minAnomalyRpm", 30, 1, 1_000_000);
  if (minClients > maxClients) throw new RangeError("adaptiveProtection.minClients cannot exceed maxClients");
  const now = options.now ?? Date.now;
  if (typeof now !== "function") throw new TypeError("adaptiveProtection.now must be a function");

  const baselineMinutes = Math.ceil(baselineWindowMs / MINUTE_MS);
  const alertMinutes = Math.ceil(windowMs / MINUTE_MS);
  const routes = new Map();
  const clients = new Map();
  const enforcementClients = new Map();

  function changePeak(route, peak, delta) {
    if (peak <= 0) return;
    const next = (route.clientPeakCounts.get(peak) || 0) + delta;
    if (next > 0) route.clientPeakCounts.set(peak, next);
    else route.clientPeakCounts.delete(peak);
  }

  function unschedule(route, key, expiresAt) {
    const keys = route.expiryBuckets.get(expiresAt);
    if (!keys) return;
    keys.delete(key);
    if (!keys.size) route.expiryBuckets.delete(expiresAt);
  }

  function removeClient(key, entry) {
    const route = routes.get(entry.routeId);
    if (route) {
      route.clientKeys.delete(key);
      changePeak(route, entry.peak, -1);
      unschedule(route, key, entry.expiresAt);
      for (const minute of entry.minutes.keys()) {
        const keys = route.clientsByMinute.get(minute);
        keys?.delete(key);
        if (keys && !keys.size) route.clientsByMinute.delete(minute);
      }
    }
    clients.delete(key);
  }

  function clockMinute() {
    const timestamp = now();
    return Number.isSafeInteger(timestamp) && timestamp >= 0 ? Math.floor(timestamp / MINUTE_MS) : null;
  }

  function getRoute(routeId, minute, create) {
    let route = routes.get(routeId);
    if (route) {
      routes.delete(routeId);
      routes.set(routeId, route);
      return route;
    }
    if (!create) return undefined;
    route = {
      firstMinute: minute,
      lastPrunedMinute: minute,
      buckets: new Map(),
      clientKeys: new Set(),
      clientsByMinute: new Map(),
      expiryBuckets: new Map(),
      clientPeakCounts: new Map(),
      analysisMinute: -1,
      analysis: null,
    };
    if (routes.size >= maxRoutes) {
      const [evictedId, evictedRoute] = routes.entries().next().value;
      routes.delete(evictedId);
      for (const key of evictedRoute.clientKeys) clients.delete(key);
      const prefix = `${evictedId}\0`;
      for (const key of enforcementClients.keys()) {
        if (key.startsWith(prefix)) enforcementClients.delete(key);
      }
    }
    routes.set(routeId, route);
    return route;
  }

  function getBucket(route, minute) {
    let bucket = route.buckets.get(minute);
    if (!bucket) {
      bucket = { accepted: 0, confirmed: 0, rules: new Map() };
      route.buckets.set(minute, bucket);
    }
    return bucket;
  }

  function prune(route, minute) {
    if (minute <= route.lastPrunedMinute) return;
    const earliest = minute - baselineMinutes;
    for (const key of route.buckets.keys()) {
      if (key < earliest) route.buckets.delete(key);
    }
    for (const key of route.clientsByMinute.keys()) {
      if (key < earliest) route.clientsByMinute.delete(key);
    }
    route.lastPrunedMinute = minute;
  }

  function contaminate(route, minute) {
    const bucket = route.buckets.get(minute);
    if (!bucket || bucket.contaminated) return;
    bucket.contaminated = true;
    const keys = route.clientsByMinute.get(minute);
    if (!keys) return;
    for (const key of keys) {
      const entry = clients.get(key);
      if (!entry) continue;
      const count = entry.minutes.get(minute);
      if (count === undefined) continue;
      entry.minutes.delete(minute);
      if (entry.peak === count) {
        const peak = Math.max(0, ...entry.minutes.values());
        changePeak(route, entry.peak, -1);
        changePeak(route, peak, 1);
        entry.peak = peak;
      }
    }
    route.clientsByMinute.delete(minute);
  }

  function recordClient(routeId, clientIp, minute) {
    const identity = normalizeClientIp(clientIp);
    if (!identity) return;
    const key = `${routeId}\0${identity}`;
    const route = routes.get(routeId);
    if (!route) return;
    let entry = clients.get(key);
    if (!entry) {
      entry = { routeId, minutes: new Map(), peak: 0, expiresAt: -1, lastMinute: minute };
      if (clients.size >= maxClients) {
        const oldestKey = clients.keys().next().value;
        removeClient(oldestKey, clients.get(oldestKey));
      }
      route.clientKeys.add(key);
    } else {
      clients.delete(key);
    }

    let expiredPeak = false;
    if (entry.lastMinute !== minute) {
      const earliest = minute - baselineMinutes;
      for (const keyMinute of entry.minutes.keys()) {
        if (keyMinute < earliest) {
          if (entry.minutes.get(keyMinute) === entry.peak) expiredPeak = true;
          entry.minutes.delete(keyMinute);
          const keys = route.clientsByMinute.get(keyMinute);
          keys?.delete(key);
          if (keys && !keys.size) route.clientsByMinute.delete(keyMinute);
        }
      }
    }
    const count = (entry.minutes.get(minute) || 0) + 1;
    entry.minutes.set(minute, count);
    let minuteClients = route.clientsByMinute.get(minute);
    if (!minuteClients) route.clientsByMinute.set(minute, minuteClients = new Set());
    minuteClients.add(key);
    let peak = expiredPeak ? Math.max(0, ...entry.minutes.values()) : entry.peak;
    if (count > peak) peak = count;
    changePeak(route, entry.peak, -1);
    changePeak(route, peak, 1);
    entry.peak = peak;
    if (entry.lastMinute !== minute || entry.expiresAt < 0) {
      unschedule(route, key, entry.expiresAt);
      entry.expiresAt = minute + baselineMinutes + 1;
      let expiry = route.expiryBuckets.get(entry.expiresAt);
      if (!expiry) route.expiryBuckets.set(entry.expiresAt, expiry = new Set());
      expiry.add(key);
    }
    entry.lastMinute = minute;
    clients.set(key, entry);
  }

  function analyze(routeId, route, minute) {
    if (route.analysisMinute === minute) return route.analysis;
    const elapsedMinutes = Math.max(0, minute - route.firstMinute);
    const sampleMinutes = Math.min(baselineMinutes, elapsedMinutes);
    const values = new Array(sampleMinutes);
    let acceptedTotal = 0;
    for (let offset = 0; offset < sampleMinutes; offset++) {
      const sampleMinute = minute - sampleMinutes + offset;
      const sample = route.buckets.get(sampleMinute);
      const accepted = sample && !sample.contaminated && sample.confirmed === 0 ? sample.accepted : 0;
      values[offset] = accepted;
      acceptedTotal += accepted;
    }
    const center = median([...values]);
    const deviation = median(values.map((value) => Math.abs(value - center)));
    const threshold = Math.max(minAnomalyRpm, center + Math.max(6 * deviation, center * 0.5, 10));

    for (const [expiresAt, keys] of route.expiryBuckets) {
      if (expiresAt > minute) continue;
      for (const key of keys) {
        const entry = clients.get(key);
        if (!entry || entry.expiresAt !== expiresAt) continue;
        route.clientKeys.delete(key);
        changePeak(route, entry.peak, -1);
        clients.delete(key);
      }
      route.expiryBuckets.delete(expiresAt);
    }
    const clientCount = [...route.clientPeakCounts.values()].reduce((sum, count) => sum + count, 0);
    const peakValues = [...route.clientPeakCounts.keys()].sort((a, b) => a - b);
    const targetRank = Math.ceil(clientCount * 0.95);
    let rank = 0;
    let clientP95Rpm = 0;
    for (const peak of peakValues) {
      rank += route.clientPeakCounts.get(peak);
      if (rank >= targetRank) { clientP95Rpm = peak; break; }
    }

    route.analysisMinute = minute;
    const trainingComplete = sampleMinutes >= minTrainingMinutes;
    const modelReady = trainingComplete && acceptedTotal >= minAccepted && clientCount >= minClients;
    const automaticPolicy = modelReady ? {
      burst: clamp(Math.ceil(clientP95Rpm * 4), 60, 500),
      refillPerSec: clamp(Number((clientP95Rpm * 3 / 60).toFixed(2)), 1, 500),
    } : null;
    route.analysis = {
      elapsedMinutes,
      sampleMinutes,
      acceptedTotal,
      medianRpm: center,
      madRpm: deviation,
      thresholdRpm: threshold,
      clientCount,
      clientP95Rpm,
      trainingComplete,
      automaticPolicy,
    };
    return route.analysis;
  }

  function evaluateOne(routeId, route, minute, timestamp) {
    prune(route, minute);
    const analysis = analyze(routeId, route, minute);
    const current = route.buckets.get(minute) || { accepted: 0, confirmed: 0, rules: new Map() };
    let confirmedWindow = 0;
    const confirmedRules = new Map();
    for (let offset = 0; offset < alertMinutes; offset++) {
      const bucket = route.buckets.get(minute - offset);
      if (!bucket) continue;
      confirmedWindow += bucket.confirmed;
      for (const [ruleId, count] of bucket.rules) {
        confirmedRules.set(ruleId, (confirmedRules.get(ruleId) || 0) + count);
      }
    }
    const currentRpm = current.accepted + current.confirmed;
    const volumetricAnomaly = analysis.trainingComplete && currentRpm > analysis.thresholdRpm;
    const confirmedSignal = confirmedWindow >= minConfirmed;
    const anomalyDetected = volumetricAnomaly || confirmedSignal;
    const reviewSuggested = !anomalyDetected && analysis.trainingComplete &&
      analysis.acceptedTotal >= minAccepted && analysis.clientCount >= minClients;
    if (!anomalyDetected && !reviewSuggested) return null;

    const ruleIds = [...confirmedRules]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 8)
      .map(([ruleId]) => ruleId);
    const evidenceId = `l2:${routeId}:${minute.toString(36)}:${anomalyDetected ? "anomaly" : "rate"}`;
    let suggestedPolicy;
    if (reviewSuggested && analysis.automaticPolicy) {
      suggestedPolicy = {
        routeId,
        ...analysis.automaticPolicy,
        windowSeconds: 60,
        evidenceId,
        expiresAt: timestamp + 10 * MINUTE_MS,
      };
    }
    const automaticPolicy = analysis.automaticPolicy ? Object.freeze({
      routeId,
      ...analysis.automaticPolicy,
      windowSeconds: 60,
      evidenceId: `l2:${routeId}:${minute.toString(36)}:rate`,
    }) : undefined;

    return Object.freeze({
      model: "route-client-p95-mad-v1",
      routeId,
      evidenceId,
      generatedAt: timestamp,
      anomalyDetected,
      reviewSuggested,
      anomalyScore: Number((currentRpm / Math.max(analysis.thresholdRpm, 1)).toFixed(2)),
      currentRpm,
      confirmedWindow,
      confirmedRuleIds: Object.freeze(ruleIds),
      training: Object.freeze({
        complete: analysis.trainingComplete,
        observedMinutes: analysis.sampleMinutes,
        requiredMinutes: minTrainingMinutes,
        acceptedRequests: analysis.acceptedTotal,
        distinctClients: analysis.clientCount,
      }),
      baseline: Object.freeze({
        medianRpm: analysis.medianRpm,
        madRpm: analysis.madRpm,
        thresholdRpm: analysis.thresholdRpm,
        currentRpm,
        sampleMinutes: analysis.sampleMinutes,
      }),
      ...(automaticPolicy ? { automaticPolicy } : {}),
      ...(suggestedPolicy ? { suggestedPolicy: Object.freeze(suggestedPolicy) } : {}),
    });
  }

  return Object.freeze({
    observe({ routeId, outcome, ruleId } = {}) {
      if (typeof routeId !== "string" || !ROUTE_ID.test(routeId) || (outcome !== "accepted" && outcome !== "confirmed")) return;
      if (outcome === "confirmed" && (typeof ruleId !== "string" || !CRS_RULE_ID.test(ruleId))) return;
      const minute = clockMinute();
      if (minute === null) return;
      const route = getRoute(routeId, minute, true);
      const bucket = getBucket(route, minute);
      if (outcome === "accepted") {
        bucket.accepted++;
      } else {
        bucket.confirmed++;
        contaminate(route, minute);
        if (bucket.rules.has(ruleId) || bucket.rules.size < 16) {
          bucket.rules.set(ruleId, (bucket.rules.get(ruleId) || 0) + 1);
        }
      }
      const analysis = analyze(routeId, route, minute);
      if (analysis.trainingComplete && bucket.accepted + bucket.confirmed > analysis.thresholdRpm) {
        contaminate(route, minute);
      }
      prune(route, minute);
    },
    observeClient({ routeId, clientIp } = {}) {
      if (typeof routeId !== "string" || !ROUTE_ID.test(routeId)) return;
      const minute = clockMinute();
      const route = minute === null ? undefined : getRoute(routeId, minute, false);
      if (!route || route.buckets.get(minute)?.contaminated) return;
      recordClient(routeId, clientIp, minute);
    },
    check({ routeId, clientIp } = {}) {
      if (typeof routeId !== "string" || !ROUTE_ID.test(routeId)) return { allowed: true };
      const timestamp = now();
      if (!Number.isSafeInteger(timestamp) || timestamp < 0) return { allowed: true };
      const minute = Math.floor(timestamp / MINUTE_MS);
      const route = getRoute(routeId, minute, false);
      if (!route) return { allowed: true };
      prune(route, minute);
      const policy = analyze(routeId, route, minute).automaticPolicy;
      if (!policy) return { allowed: true };
      const identity = normalizeClientIp(clientIp);
      if (!identity) return { allowed: true };

      const key = `${routeId}\0${identity}`;
      let client = enforcementClients.get(key);
      if (!client) {
        client = { tokens: policy.burst, last: timestamp, burst: policy.burst, refillPerSec: policy.refillPerSec };
        if (enforcementClients.size >= maxClients) enforcementClients.delete(enforcementClients.keys().next().value);
        enforcementClients.set(key, client);
      } else {
        enforcementClients.delete(key);
        if (timestamp > client.last) {
          client.tokens = Math.min(policy.burst, client.tokens + (timestamp - client.last) * policy.refillPerSec / 1000);
          client.last = timestamp;
        } else {
          client.tokens = Math.min(client.tokens, policy.burst);
        }
        client.burst = policy.burst;
        client.refillPerSec = policy.refillPerSec;
        enforcementClients.set(key, client);
      }
      if (client.tokens >= 1) {
        client.tokens--;
        return { allowed: true, automatic: true };
      }
      return {
        allowed: false,
        automatic: true,
        evidenceId: `l2:${routeId}:${minute.toString(36)}:rate`,
        retryAfter: Math.max(1, Math.min(3600, Math.ceil((1 - client.tokens) / policy.refillPerSec))),
      };
    },
    evaluate(routeId) {
      const minute = clockMinute();
      if (minute === null) return [];
      const timestamp = minute * MINUTE_MS;
      if (routeId !== undefined) {
        if (typeof routeId !== "string" || !ROUTE_ID.test(routeId)) return [];
        const route = getRoute(routeId, minute, false);
        if (!route) return [];
        const report = evaluateOne(routeId, route, minute, timestamp);
        return report ? [report] : [];
      }
      const reports = [];
      for (const [id, route] of routes) {
        const report = evaluateOne(id, route, minute, timestamp);
        if (report) reports.push(report);
      }
      return reports;
    },
  });
}
