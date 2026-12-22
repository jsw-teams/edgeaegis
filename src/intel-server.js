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
import { createHmac, timingSafeEqual } from "node:crypto";
import { sanitizeIntelSignal } from "./shared-intel.js";

export function createIntelServer(options = {}) {
  const host = options.host || "127.0.0.1";
  const port = options.port ?? 8790;
  const maxSignals = options.maxSignals ?? 10_000;
  const nodeKeys = options.nodeKeys && typeof options.nodeKeys === "object" ? options.nodeKeys : {};
  const adminToken = typeof options.adminToken === "string" ? options.adminToken : "";
  const feedSigningSecret = typeof options.feedSigningSecret === "string" ? options.feedSigningSecret : "";
  const signals = new Map();
  const revoked = new Set();

  function verifyNodeSig(nodeId, bodyText, sigHex) {
    const secret = nodeKeys[nodeId];
    if (!secret || !sigHex || !/^[a-f0-9]{64}$/i.test(sigHex)) return false;
    const expected = createHmac("sha256", secret).update(bodyText).digest();
    const provided = Buffer.from(sigHex, "hex");
    return expected.length === provided.length && timingSafeEqual(expected, provided);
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
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    if (req.method === "GET" && url.pathname === "/health") {
      return sendJson(res, 200, { ok: true, signals: signals.size, revoked: revoked.size });
    }
    if (req.method === "GET" && url.pathname === "/v1/feed") {
      const now = Date.now();
      const since = Number(url.searchParams.get("since") || 0);
      const list = [];
      for (const [k, v] of signals) {
        if (v.lastSeen + v.ttlMs < now) {
          signals.delete(k);
          continue;
        }
        if (v.lastSeen >= since && !revoked.has(v.sigHash)) list.push(v);
      }
      return sendJson(res, 200, { signals: list, revoked: Array.from(revoked), serverTime: now }, true);
    }
    if (req.method === "POST" && url.pathname === "/v1/signals") {
      let body;
      try {
        body = await readBody(req);
      } catch {
        return sendJson(res, 413, { error: "payload_too_large" });
      }
      const nodeId = String(req.headers["x-edgeaegis-node"] || "");
      const sig = String(req.headers["x-edgeaegis-sig"] || "");
      if (!verifyNodeSig(nodeId, body, sig)) {
        return sendJson(res, 401, { error: "invalid_signature" });
      }
      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch {
        return sendJson(res, 400, { error: "invalid_json" });
      }
      let accepted = 0;
      const now = Date.now();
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
      if (!adminToken || req.headers.authorization !== `Bearer ${adminToken}`) {
        return sendJson(res, 401, { error: "unauthorized" });
      }
      try {
        const parsed = JSON.parse(await readBody(req, 16 * 1024));
        const hash = String(parsed.sigHash || "").toLowerCase();
        if (!/^[a-f0-9]{8,64}$/.test(hash)) return sendJson(res, 400, { error: "invalid_sig_hash" });
        revoked.add(hash);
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
