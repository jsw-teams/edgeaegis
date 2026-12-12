/**
 * Node.js 生产级高并发 HTTP 服务器（零依赖）
 * - 开启 Keep-Alive 连接复用与严格防慢速攻击超时
 * - 流式读写响应体，避免大文件占满堆内存
 * - 支持 SIGINT / SIGTERM 优雅停机
 */
import { createServer } from "node:http";
import { Readable } from "node:stream";
import { isIpInCidr, parseCidr, parseIp } from "./ip-address.js";

function normalizeIp(value) {
  try {
    const address = parseIp(value);
    return address.isIPv4MappedAddress() ? address.toIPv4Address().toString() : address.toString();
  } catch {
    return undefined;
  }
}

function compileTrustedProxies(cidrs = []) {
  if (!Array.isArray(cidrs)) throw new TypeError("trustedProxyCidrs must be an array");
  return cidrs.map((value) => parseCidr(value));
}

function isTrustedProxy(value, networks) {
  let address;
  try { address = parseIp(value); } catch { return false; }
  const mapped = address.isIPv4MappedAddress();
  const v4 = mapped ? address.toIPv4Address() : address;
  return networks.some(([network, prefix]) => {
    if (network.family === v4.family && isIpInCidr(v4, network, prefix)) return true;
    return mapped && network.family === 6 && prefix >= 96 && isIpInCidr(address, network, prefix);
  });
}

export function resolveNodeClientIp(req, trustedProxyCidrs = []) {
  const peer = normalizeIp(req.socket?.remoteAddress || "");
  if (!peer) return "127.0.0.1";
  const networks = Array.isArray(trustedProxyCidrs) && trustedProxyCidrs.every((entry) =>
    Array.isArray(entry) && entry.length === 2 && entry[0]?.bytes)
    ? trustedProxyCidrs
    : compileTrustedProxies(trustedProxyCidrs);
  if (!isTrustedProxy(peer, networks)) return peer;

  const raw = req.headers?.["x-forwarded-for"];
  const chain = typeof raw === "string" ? raw.split(",").map((part) => part.trim()) : [];
  if (!chain.length || chain.length > 32) return peer;
  let current = peer;
  for (let index = chain.length - 1; index >= 0; index--) {
    if (!isTrustedProxy(current, networks)) break;
    const candidate = normalizeIp(chain[index]);
    if (!candidate) return peer;
    current = candidate;
  }
  return current;
}

function waitForDrain(res, req) {
  return new Promise((resolve, reject) => {
    const cleanup = () => {
      res.off("drain", onDrain);
      res.off("close", onClose);
      res.off("error", onError);
      req.off("aborted", onClose);
    };
    const onDrain = () => { cleanup(); resolve(true); };
    const onClose = () => { cleanup(); resolve(false); };
    const onError = (error) => { cleanup(); reject(error); };
    res.once("drain", onDrain);
    res.once("close", onClose);
    res.once("error", onError);
    req.once("aborted", onClose);
    if (res.destroyed || req.aborted) onClose();
  });
}

export function startNodeServer(shield, options = {}) {
  const host = options.host || "127.0.0.1";
  const port = options.port ?? 8787;
  const trustedProxyCidrs = compileTrustedProxies(options.trustedProxyCidrs || []);

  const server = createServer(
    {
      maxHeaderSize: 16384,
      requestTimeout: 15000,
      headersTimeout: 10000,
      keepAliveTimeout: 5000
    },
    async (req, res) => {
      const abortController = new AbortController();
      let reader;
      let clientDisconnected = false;
      const abortRequest = () => {
        clientDisconnected = true;
        abortController.abort();
        if (reader) void reader.cancel().catch(() => {});
      };
      const onResponseClose = () => {
        if (!res.writableEnded) abortRequest();
      };
      req.once("aborted", abortRequest);
      res.once("close", onResponseClose);
      res.once("error", abortRequest);
      try {
        const reqHost = req.headers.host || `${host}:${port}`;
        const urlStr = `http://${reqHost}${req.url || "/"}`;

        const headers = new Headers();
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          headers.append(req.rawHeaders[i], req.rawHeaders[i + 1]);
        }

        const method = req.method || "GET";
        const init = { method, headers, signal: abortController.signal };
        if (method !== "GET" && method !== "HEAD") {
          init.body = Readable.toWeb(req);
          init.duplex = "half";
        }

        const webReq = new Request(urlStr, init);
        const clientIp = resolveNodeClientIp(req, trustedProxyCidrs);
        const webRes = await shield.handle(webReq, { clientIp });

        res.statusCode = webRes.status;
        webRes.headers.forEach((value, key) => {
          if (key.toLowerCase() !== "set-cookie") {
            res.setHeader(key, value);
          }
        });
        if (typeof webRes.headers.getSetCookie === "function") {
          const cookies = webRes.headers.getSetCookie();
          if (cookies.length) res.setHeader("set-cookie", cookies);
        }

        if (!webRes.body) {
          res.end();
          return;
        }

        reader = webRes.body.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!res.write(value)) {
            if (!await waitForDrain(res, req)) throw new Error("client_disconnected");
          }
        }
        if (!res.destroyed) res.end();
      } catch {
        if (clientDisconnected || res.destroyed || req.aborted) {
          // The response stream has been cancelled and the connection is gone.
        } else if (!res.headersSent) {
          res.writeHead(400, { "content-type": "application/json; charset=utf-8" });
          res.end('{"error":"bad_request"}');
        } else {
          res.destroy();
        }
      } finally {
        req.off("aborted", abortRequest);
        res.off("close", onResponseClose);
        res.off("error", abortRequest);
        if (reader) {
          if (clientDisconnected) void reader.cancel().catch(() => {});
          try { reader.releaseLock(); } catch { /* Already released by the stream. */ }
        }
      }
    }
  );

  // 高并发连接队列上限
  server.maxConnections = options.maxConnections ?? 4096;

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const close = () =>
        new Promise((done) => {
          server.close(() => done());
        });
      resolve({
        server,
        host: typeof addr === "object" && addr ? addr.address : host,
        port: typeof addr === "object" && addr ? addr.port : port,
        close
      });
    });
  });
}
