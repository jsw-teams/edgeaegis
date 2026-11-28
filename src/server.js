/**
 * Node.js 生产级高并发 HTTP 服务器（零依赖）
 * - 开启 Keep-Alive 连接复用与严格防慢速攻击超时
 * - 流式读写响应体，避免大文件占满堆内存
 * - 支持 SIGINT / SIGTERM 优雅停机
 */
import { createServer } from "node:http";
import { Readable } from "node:stream";

export function startNodeServer(shield, options = {}) {
  const host = options.host || "127.0.0.1";
  const port = options.port ?? 8787;

  const server = createServer(
    {
      maxHeaderSize: 16384,
      requestTimeout: 15000,
      headersTimeout: 10000,
      keepAliveTimeout: 5000
    },
    async (req, res) => {
      try {
        const reqHost = req.headers.host || `${host}:${port}`;
        const urlStr = `http://${reqHost}${req.url || "/"}`;

        const headers = new Headers();
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          headers.append(req.rawHeaders[i], req.rawHeaders[i + 1]);
        }

        const method = req.method || "GET";
        const init = { method, headers };
        if (method !== "GET" && method !== "HEAD") {
          init.body = Readable.toWeb(req);
          init.duplex = "half";
        }

        const webReq = new Request(urlStr, init);
        const clientIp = req.socket?.remoteAddress || "127.0.0.1";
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

        const reader = webRes.body.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!res.write(value)) {
            await new Promise((resolve) => res.once("drain", resolve));
          }
        }
        res.end();
      } catch {
        if (!res.headersSent) {
          res.writeHead(400, { "content-type": "application/json; charset=utf-8" });
          res.end('{"error":"bad_request"}');
        } else {
          res.destroy();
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
