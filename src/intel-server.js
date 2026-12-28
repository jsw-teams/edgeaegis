/**
 * 可自托管的 EdgeAegis 分布式安全情报交换服务（零外部依赖，仅使用 Node 内置模块）
 *
 * 协议端点：
 * - GET  /health         健康检查
 * - POST /v1/signals     接收节点签名后的脱敏情报摘要（校验 HMAC-SHA256 与节点白名单）
 * - GET  /v1/feed        增量拉取未过期且未吊销的情报与吊销列表
 * - POST /v1/revoke      管理员吊销指定 sigHash
 */
import http from "node:http";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { sanitizeIntelSignal } from "./shared-intel.js";

const MAX_SIGNAL_TTL_MS = 7 * 24 * 60 * 60_000;

function constantTimeTextEqual(left, right) {
  const a = createHash("sha256").update(String(left)).digest();
  const b = createHash("sha256").update(String(right)).digest();
  return timingSafeEqual(a, b);
}

export function createIntelServer(options = {}) {
  const host = options.host || "127.0.0.1";
  const port = options.port ?? 8790;
  const maxSignals = options.maxSignals ?? 10_000;
  const maxFeedSignals = options.maxFeedSignals ?? 1000;
  const maxRevoked = options.maxRevoked ?? 10_000;
  const maxRequestNonces = options.maxRequestNonces ?? 8192;
  const requestSkewMs = options.requestSkewMs ?? 60_000;
  const nodeKeys = options.nodeKeys && typeof options.nodeKeys === "object" ? options.nodeKeys : {};
  const adminToken = typeof options.adminToken === "string" ? options.adminToken : "";
  const feedSigningSecret = typeof options.feedSigningSecret === "string" ? options.feedSigningSecret : "";
  for (const [name, value] of [["maxSignals", maxSignals], ["maxRevoked", maxRevoked], ["maxRequestNonces", maxRequestNonces]])
    if (!Number.isSafeInteger(value) || value < 1) throw new RangeError(`${name} must be a positive integer`);
  if (!Number.isSafeInteger(maxFeedSignals) || maxFeedSignals < 1 || maxFeedSignals > 1000)
    throw new RangeError("maxFeedSignals must be an integer from 1 to 1000");
  if (!Number.isSafeInteger(requestSkewMs) || requestSkewMs < 1000 || requestSkewMs > 10 * 60_000)
    throw new RangeError("requestSkewMs must be between 1000 and 600000");
  const signals = new Map();
  const revoked = new Map(); // sigHash -> expiresAt; bounded to the longest accepted signal lifetime
  const requestNonces = new Map(); // nodeId:nonce -> expiresAt

  function verifyNodeSig(nodeId, method, target, timestamp, nonce, bodyText, sigHex, now) {
    if (!nodeId || nodeId.length > 64) return false;
    const secret = Object.hasOwn(nodeKeys, nodeId) ? nodeKeys[nodeId] : "";
    if (typeof secret !== "string" || secret.length < 16 || !/^[a-f0-9]{64}$/i.test(sigHex) ||
        !/^[A-Za-z0-9_-]{16,128}$/.test(nonce)) return false;
    const signedAt = Number(timestamp);
    if (!Number.isSafeInteger(signedAt) || Math.abs(now - signedAt) > requestSkewMs) return false;
    const canonical = `${method}\n${target}\n${timestamp}\n${nonce}\n${bodyText}`;
    const expected = createHmac("sha256", secret).update(canonical).digest();
    const provided = Buffer.from(sigHex, "hex");
    return expected.length === provided.length && timingSafeEqual(expected, provided);
  }

  function consumeRequestNonce(nodeId, nonce, expiresAt, now) {
    for (const [key, exp] of requestNonces) if (exp <= now) requestNonces.delete(key);
    const key = `${nodeId}:${nonce}`;
    if (requestNonces.has(key) || requestNonces.size >= maxRequestNonces) return false;
    requestNonces.set(key, expiresAt);
    return true;
  }

  function pruneRevoked(now) {
    for (const [hash, expiresAt] of revoked) if (expiresAt <= now) revoked.delete(hash);
  }

  function readBody(req, limit = 256 * 1024) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on("data", (c) => {
        total += c.length;
        if (total > limit) {
          req.destroy();
          reject(new Error("payload_too_large"));
          return;
        }
        chunks.push(c);
      });
      req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      req.on("error", reject);
    });
  }

  function sendJson(res, status, data, signFeed = false) {
    const body = JSON.stringify(data);
    const headers = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
    if (signFeed && feedSigningSecret.length >= 32)
      headers["x-edgeaegis-feed-sig"] = createHmac("sha256", feedSigningSecret).update(body).digest("hex");
    res.writeHead(status, headers);
    res.end(body);
  }

  const server = http.createServer(async (req, res) => {
    let url;
    try {
      if (typeof req.url !== "string" || !req.url.startsWith("/")) throw new Error("invalid_target");
      url = new URL(req.url, "http://localhost");
      if (url.origin !== "http://localhost") throw new Error("invalid_target");
    } catch {
      return sendJson(res, 400, { error: "invalid_target" });
    }
    if (req.method === "GET" && url.pathname === "/health") {
      return sendJson(res, 200, { ok: true, signals: signals.size, revoked: revoked.size });
    }
    if (req.method === "GET" && url.pathname === "/v1/feed") {
      const now = Date.now();
      const nodeId = String(req.headers["x-edgeaegis-node"] || "");
      const timestamp = String(req.headers["x-edgeaegis-ts"] || "");
      const nonce = String(req.headers["x-edgeaegis-nonce"] || "");
      const sig = String(req.headers["x-edgeaegis-sig"] || "");
      if (!verifyNodeSig(nodeId, "GET", `${url.pathname}${url.search}`, timestamp, nonce, "", sig, now) ||
          !consumeRequestNonce(nodeId, nonce, Number(timestamp) + requestSkewMs + 1, now))
        return sendJson(res, 401, { error: "invalid_signature" });
      const sinceText = url.searchParams.get("since");
      const since = sinceText === null ? 0 : Number(sinceText);
      if ((sinceText !== null && !sinceText.trim()) || !Number.isFinite(since) || since < 0)
        return sendJson(res, 400, { error: "invalid_since" });
      pruneRevoked(now);
      const list = [];
      for (const [k, v] of signals) {
        if (v.lastSeen + v.ttlMs < now) {
          signals.delete(k);
          continue;
        }
        if (v.lastSeen >= since && !revoked.has(v.sigHash)) {
          list.push(v);
          if (list.length >= maxFeedSignals) break;
        }
      }
      return sendJson(res, 200, { signals: list, revoked: Array.from(revoked.keys()), serverTime: now }, true);
    }
    if (req.method === "POST" && url.pathname === "/v1/signals") {
      let body;
      try {
        body = await readBody(req);
      } catch {
        return sendJson(res, 413, { error: "payload_too_large" });
      }
      const nodeId = String(req.headers["x-edgeaegis-node"] || "");
      const timestamp = String(req.headers["x-edgeaegis-ts"] || "");
      const nonce = String(req.headers["x-edgeaegis-nonce"] || "");
      const sig = String(req.headers["x-edgeaegis-sig"] || "");
      const now = Date.now();
      if (!verifyNodeSig(nodeId, "POST", `${url.pathname}${url.search}`, timestamp, nonce, body, sig, now) ||
          !consumeRequestNonce(nodeId, nonce, Number(timestamp) + requestSkewMs + 1, now)) {
        return sendJson(res, 401, { error: "invalid_signature" });
      }
      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch {
        return sendJson(res, 400, { error: "invalid_json" });
      }
      let accepted = 0;
      pruneRevoked(now);
      for (const raw of Array.isArray(parsed.signals) ? parsed.signals.slice(0, 64) : []) {
        const clean = sanitizeIntelSignal({ ...raw, sourceId: nodeId }, nodeId, now);
        if (revoked.has(clean.sigHash)) continue;
        const key = `${clean.sigHash}:${nodeId}`;
        if (!signals.has(key) && signals.size >= maxSignals) {
          signals.delete(signals.keys().next().value);
        }
        signals.set(key, clean);
        accepted += 1;
      }
      return sendJson(res, 202, { accepted });
    }
    if (req.method === "POST" && url.pathname === "/v1/revoke") {
      if (!adminToken || !constantTimeTextEqual(req.headers.authorization || "", `Bearer ${adminToken}`)) {
        return sendJson(res, 401, { error: "unauthorized" });
      }
      try {
        const parsed = JSON.parse(await readBody(req, 16 * 1024));
        const hash = String(parsed.sigHash || "").toLowerCase();
        if (!/^[a-f0-9]{8,64}$/.test(hash)) return sendJson(res, 400, { error: "invalid_sig_hash" });
        const now = Date.now();
        pruneRevoked(now);
        if (!revoked.has(hash) && revoked.size >= maxRevoked)
          return sendJson(res, 503, { error: "revocation_capacity_reached" });
        revoked.set(hash, now + MAX_SIGNAL_TTL_MS);
        for (const [key, value] of signals) if (value.sigHash === hash) signals.delete(key);
        return sendJson(res, 200, { revoked: hash });
      } catch {
        return sendJson(res, 400, { error: "invalid_request" });
      }
    }
    return sendJson(res, 404, { error: "not_found" });
  });

  return {
    server,
    start: () => new Promise((resolve) => server.listen(port, host, () => resolve(server.address()))),
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}
