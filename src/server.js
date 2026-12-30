/**
 * Node.js 生产级高并发 HTTP 服务器（零依赖）
 * - 开启 Keep-Alive 连接复用与严格防慢速攻击超时
 * - 流式读写响应体，避免大文件占满堆内存
 * - 支持 SIGINT / SIGTERM 优雅停机
 */
import { createServer as createHttpServer, request as httpRequest, STATUS_CODES } from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import { Readable } from "node:stream";
import { createHash } from "node:crypto";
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

export function resolveNodeClientLocation(req, trustedProxyCidrs = []) {
  let networks;
  try {
    networks = Array.isArray(trustedProxyCidrs) && trustedProxyCidrs.every((entry) =>
      Array.isArray(entry) && entry.length === 2 && entry[0]?.bytes)
      ? trustedProxyCidrs
      : compileTrustedProxies(trustedProxyCidrs);
  } catch { return undefined; }
  let peer;
  try { peer = parseIp(req.socket?.remoteAddress || ""); }
  catch { return undefined; }
  if (!isTrustedProxy(peer.toString(), networks)) return undefined;
  const country = typeof req.headers?.["cf-ipcountry"] === "string" ? req.headers["cf-ipcountry"].trim().toUpperCase() : "";
  if (country !== "CN") return "GL";
  const region = typeof req.headers?.["cf-region-code"] === "string" ? req.headers["cf-region-code"].trim().toUpperCase() : "";
  const match = /^(?:CN-)?([A-Z0-9]{1,3})$/.exec(region);
  return match ? `CN-${match[1]}` : "CN";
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

const WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function compileWebSocketProxies(routes = []) {
  if (!Array.isArray(routes) || routes.length > 128) throw new TypeError("webSocketProxies must be an array with at most 128 entries");
  return routes.map(({ host, path, target, timeoutMs = 5000 }) => {
    if (typeof host !== "string" || !/^[A-Za-z0-9.-]{1,253}$/.test(host) ||
        typeof path !== "string" || !path.startsWith("/") || path.length > 2048 || /[?#]/.test(path))
      throw new TypeError("webSocketProxies requires an exact host and path");
    const upstream = new URL(target);
    if (!/^https?:$/.test(upstream.protocol) || upstream.username || upstream.password || upstream.search || upstream.hash)
      throw new TypeError("webSocketProxies.target must be an HTTP(S) URL");
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120000)
      throw new RangeError("webSocketProxies.timeoutMs must be from 100 to 120000");
    return { host: host.toLowerCase(), path, target: upstream, timeoutMs };
  });
}

function webSocketRoute(routes, req) {
  try {
    if (typeof req.headers.host !== "string" || /[@/\\?#]/.test(req.headers.host)) return undefined;
    const url = new URL(req.url, "http://" + req.headers.host);
    if (url.username || url.password) return undefined;
    return routes.find((route) => route.host === url.hostname.toLowerCase() && route.path === url.pathname);
  } catch { return undefined; }
}

function validWebSocket(req) {
  const key = req.headers["sec-websocket-key"];
  return req.method === "GET" && String(req.headers.upgrade).toLowerCase() === "websocket" &&
    req.headers["sec-websocket-version"] === "13" &&
    String(req.headers.connection).split(",").some((part) => part.trim().toLowerCase() === "upgrade") &&
    typeof key === "string" && /^[A-Za-z0-9+/]{22}==$/.test(key) &&
    Buffer.from(key, "base64").toString("base64") === key && Buffer.from(key, "base64").length === 16;
}

function rejectUpgrade(socket, status, headers = {}) {
  if (socket.destroyed) return;
  const lines = ["HTTP/1.1 " + status + " " + (STATUS_CODES[status] || "Error"), "Connection: close"];
  if (headers["retry-after"]) lines.push("Retry-After: " + headers["retry-after"]);
  lines.push("Content-Length: 0", "", "");
  socket.end(lines.join("\r\n"));
}

function proxyWebSocket(req, socket, head, route, clientIp, encrypted) {
  const source = new URL(req.url, "http://" + req.headers.host);
  const target = route.target;
  const headers = { host: req.headers.host || target.host, connection: "Upgrade", upgrade: "websocket", "x-forwarded-for": clientIp };
  for (const name of ["user-agent", "origin", "cookie", "authorization", "sec-websocket-key", "sec-websocket-version", "sec-websocket-protocol", "sec-websocket-extensions"])
    if (typeof req.headers[name] === "string") headers[name] = req.headers[name];
  headers["x-forwarded-proto"] = encrypted ? "https" : "http";
  const upstreamRequest = (target.protocol === "https:" ? httpsRequest : httpRequest)({
    hostname: target.hostname,
    port: target.port || undefined,
    path: target.pathname + source.search,
    method: "GET",
    headers,
    agent: false,
    timeout: route.timeoutMs,
  });
  let settled = false;
  const fail = () => {
    if (settled) return;
    settled = true;
    rejectUpgrade(socket, 502);
  };
  upstreamRequest.setTimeout(route.timeoutMs, () => upstreamRequest.destroy(new Error("websocket_upstream_timeout")));
  upstreamRequest.once("upgrade", (response, upstream, upstreamHead) => {
    if (settled) { upstream.destroy(); return; }
    const upgraded = response.statusCode === 101 &&
      String(response.headers.upgrade).toLowerCase() === "websocket" &&
      String(response.headers.connection).toLowerCase().split(",").some((part) => part.trim() === "upgrade");
    if (!upgraded || socket.destroyed) { settled = true; upstream.destroy(); rejectUpgrade(socket, 502); return; }
    settled = true;
    const accept = createHash("sha1").update(req.headers["sec-websocket-key"] + WEBSOCKET_GUID).digest("base64");
    const responseLines = ["HTTP/1.1 101 Switching Protocols", "Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Accept: " + accept];
    for (const name of ["sec-websocket-protocol", "sec-websocket-extensions"]) {
      const value = response.headers[name];
      if (typeof value === "string" && !/[\r\n]/.test(value)) responseLines.push(name + ": " + value);
    }
    socket.write(responseLines.join("\r\n") + "\r\n\r\n");
    if (upstreamHead.length) socket.write(upstreamHead);
    if (head.length) upstream.write(head);
    socket.once("close", () => upstream.destroy());
    upstream.once("close", () => socket.end());
    socket.pipe(upstream);
    upstream.pipe(socket);
  });
  upstreamRequest.once("response", (response) => { response.destroy(); fail(); });
  upstreamRequest.once("error", fail);
  socket.once("close", () => upstreamRequest.destroy());
  upstreamRequest.end();
}

export function startNodeServer(shield, options = {}) {
  const host = options.host || "127.0.0.1";
  const port = options.port ?? 8787;
  const trustedProxyCidrs = compileTrustedProxies(options.trustedProxyCidrs || []);
  const webSocketProxies = compileWebSocketProxies(options.webSocketProxies || []);
  const redirectHostsInput = options.httpRedirectHosts ?? [];
  if (!Array.isArray(redirectHostsInput) || redirectHostsInput.some((value) => typeof value !== "string" || !/^[A-Za-z0-9.-]{1,253}$/.test(value)))
    throw new TypeError("httpRedirectHosts must contain valid host names");
  const httpRedirectHosts = new Set(redirectHostsInput.map((value) => value.toLowerCase()));
  const tls = options.tls;
  const requestTimeoutMs = options.requestTimeoutMs ?? 15000;
  if (!Number.isSafeInteger(requestTimeoutMs) || requestTimeoutMs < 1000 || requestTimeoutMs > 1800000)
    throw new RangeError("requestTimeoutMs must be an integer from 1000 to 1800000");
  if (tls !== undefined && (!tls || typeof tls !== "object" || !tls.key || !tls.cert))
    throw new TypeError("tls must provide both key and cert when enabled");

  const createServer = tls ? createHttpsServer : createHttpServer;
  const serverOptions = {
    ...(tls || {}),
    minVersion: tls?.minVersion || "TLSv1.2",
    maxHeaderSize: 16384,
    requestTimeout: requestTimeoutMs,
    headersTimeout: 10000,
    keepAliveTimeout: 5000
  };
  const activeUpgrades = new Set();
  const server = createServer(
    serverOptions,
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
        const configuredRequestHost = new URL(`http://${reqHost}`).hostname.toLowerCase();
        const requestUrl = new URL(req.url || "/", `http://${reqHost}`);
        if (!tls && httpRedirectHosts.has(configuredRequestHost)) {
          res.statusCode = 308;
          res.setHeader("location", `https://${configuredRequestHost}${requestUrl.pathname}${requestUrl.search}`);
          res.setHeader("cache-control", "public, max-age=300");
          res.setHeader("content-length", "0");
          res.end();
          return;
        }
        const urlStr = `http://${reqHost}${req.url || "/"}`;

        const headers = new Headers();
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          headers.append(req.rawHeaders[i], req.rawHeaders[i + 1]);
        }
        headers.delete("x-client-location");
        const clientLocation = resolveNodeClientLocation(req, trustedProxyCidrs);
        if (clientLocation) headers.set("x-client-location", clientLocation);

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

  server.on("upgrade", async (req, socket, head) => {
    activeUpgrades.add(socket);
    socket.once("close", () => activeUpgrades.delete(socket));
    const route = webSocketRoute(webSocketProxies, req);
    if (!route) { rejectUpgrade(socket, 404); return; }
    if (!validWebSocket(req)) { rejectUpgrade(socket, 400); return; }
    const controller = new AbortController();
    socket.once("close", () => controller.abort());
    try {
      const requestHost = req.headers.host || `${host}:${port}`;
      const scheme = tls ? "https" : "http";
      const headers = new Headers();
      for (let index = 0; index < req.rawHeaders.length; index += 2)
        headers.append(req.rawHeaders[index], req.rawHeaders[index + 1]);
      const webRequest = new Request(`${scheme}://${requestHost}${req.url}`, { method: "GET", headers, signal: controller.signal });
      const clientIp = resolveNodeClientIp(req, trustedProxyCidrs);
      const response = await shield.handle(webRequest, { clientIp });
      if (socket.destroyed) return;
      if (response.status < 200 || response.status >= 300) {
        rejectUpgrade(socket, response.status, { "retry-after": response.headers.get("retry-after") });
        return;
      }
      proxyWebSocket(req, socket, head, route, clientIp, Boolean(tls));
    } catch {
      if (!socket.destroyed) rejectUpgrade(socket, 400);
    }
  });

  // 高并发连接队列上限
  server.maxConnections = options.maxConnections ?? 4096;

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const close = () =>
        new Promise((done) => {
          for (const socket of activeUpgrades) socket.destroy();
          server.close(() => done());
          server.closeAllConnections?.();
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
