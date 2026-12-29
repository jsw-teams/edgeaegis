import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { createServer } from "node:http";
import { connect } from "node:net";
import { PassThrough } from "node:stream";
import test from "node:test";
import { parseNginxConfig } from "../src/nginx-config.js";
import { createLuaFileHandler } from "../src/lua-functions.js";
import { createShield } from "../src/shield.js";
import { startNodeServer } from "../src/server.js";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

function openUpgrade(port, { path = "/connect/us/warp?token=ok", key = "dGhlIHNhbXBsZSBub25jZQ==" } = {}) {
  return new Promise((resolve, reject) => {
    const socket = connect(port, "127.0.0.1");
    const chunks = [];
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) { settled = true; socket.destroy(); reject(new Error("upgrade response timed out")); }
    }, 3000);
    socket.once("error", (error) => {
      if (!settled) { settled = true; clearTimeout(timer); reject(error); }
    });
    socket.on("data", (chunk) => {
      chunks.push(chunk);
      const value = Buffer.concat(chunks).toString("latin1");
      if (value.includes("\r\n\r\n") && !settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ socket, response: value.slice(0, value.indexOf("\r\n\r\n")) });
      }
    });
    socket.once("connect", () => {
      socket.write(`GET ${path} HTTP/1.1\r\nHost: api.example.test:${port}\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\nOrigin: https://site.example.test\r\n\r\n`);
    });
  });
}

function createTestShield() {
  return createShield({
    publicHosts: ["api.example.test"],
    rateLimit: { enabled: false },
    waf: { enabled: false },
    routes: [{ pattern: "api.example.test/connect/us/warp", target: "function:warp", methods: ["GET"], adaptiveId: false }],
  }, { functions: { warp: () => new Response(null, { status: 204 }) } });
}

test("Node ingress inspects and proxies an exact WebSocket route", async () => {
  let seenPath;
  let seenClientIp;
  let upstreamSocket;
  const upstream = createServer();
  upstream.on("upgrade", (req, socket) => {
    seenPath = req.url;
    seenClientIp = req.headers["x-forwarded-for"];
    upstreamSocket = socket;
    socket.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
  });
  const upstreamPort = await listen(upstream);
  const instance = await startNodeServer(createTestShield(), {
    host: "127.0.0.1",
    port: 0,
    webSocketProxies: [{ host: "api.example.test", path: "/connect/us/warp", target: `http://127.0.0.1:${upstreamPort}/warp-worker` }],
  });
  let client;
  try {
    const result = await openUpgrade(instance.port);
    client = result.socket;
    assert.match(result.response, /^HTTP\/1\.1 101 Switching Protocols/);
    assert.match(result.response, /sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK\+xOo=/i);
    assert.equal(seenPath, "/warp-worker?token=ok");
    assert.equal(seenClientIp, "127.0.0.1");
  } finally {
    client?.destroy();
    upstreamSocket?.destroy();
    await instance.close();
    await close(upstream);
  }
});

test("Node ingress rejects unconfigured and malformed WebSocket upgrades", async () => {
  const instance = await startNodeServer(createTestShield(), {
    host: "127.0.0.1",
    port: 0,
    webSocketProxies: [{ host: "api.example.test", path: "/connect/us/warp", target: "http://127.0.0.1:1/warp-worker" }],
  });
  const sockets = [];
  try {
    const missing = await openUpgrade(instance.port, { path: "/unknown" });
    sockets.push(missing.socket);
    assert.match(missing.response, /^HTTP\/1\.1 404/);
    const bad = await openUpgrade(instance.port, { path: "/connect/us/warp", key: "not-a-key" });
    sockets.push(bad.socket);
    assert.match(bad.response, /^HTTP\/1\.1 400/);
  } finally {
    for (const socket of sockets) socket.destroy();
    await instance.close();
  }
});

test("Node ingress validates TLS and WebSocket configuration before listening", () => {
  assert.throws(() => startNodeServer(createTestShield(), { tls: { key: "key-only" } }), /both key and cert/);
  assert.throws(() => startNodeServer(createTestShield(), {
    webSocketProxies: [{ host: "api.example.test", path: "/connect", target: "file:///etc/passwd" }],
  }), /HTTP\(S\) URL/);
});

test("Nginx-style config builds HTTP routes and loads internal functions only from .lua files", async () => {
  const config = await parseNginxConfig(`
    http {
      lua_interpreter /usr/bin/lua;
      server {
        listen 127.0.0.1:8787;
        server_name api.example.test;
        location = /health { health_check on; }
        location = /internal { content_by_lua_file functions/health.lua; }
        location = /connect/dquery { proxy_pass http://127.0.0.1:18081/connect/dquery; }
      }
    }
  `, { baseDir: "C:/edgeaegis-test" });
  assert.deepEqual(config.publicHosts, ["api.example.test"]);
  assert.deepEqual(config.listen.httpPorts, [8787]);
  assert.equal(config.routes.find((route) => route.pattern.endsWith("/internal")).target, "function:lua.1");
  assert.match(config.luaFunctions[0].path, /edgeaegis-test[\\/]functions[\\/]health\.lua$/);
  const dquery = config.routes.find((route) => route.pattern.endsWith("/connect/dquery"));
  assert.equal(dquery.target, "http://127.0.0.1:18081/connect/dquery");
  assert.equal(dquery.stripPrefix, true);

  await assert.rejects(() => parseNginxConfig(`http { server { listen 127.0.0.1:8787; server_name api.example.test; location = /bad { content_by_lua_file functions/bad.js; } } }`), /must use the \.lua extension/);
});

test("Lua function handler runs the process boundary and preserves binary response bytes", async () => {
  const requestBody = Buffer.from([0x00, 0xff, 0x10]);
  const responseBody = Buffer.from([0x00, 0xff, 0x81, 0x0a]);
  let source;
  let receivedBody;
  const spawnImpl = (_binary, args) => {
    source = args[1];
    const child = new EventEmitter();
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.kill = () => true;
    const chunks = [];
    child.stdin.on("data", (chunk) => chunks.push(chunk));
    child.stdin.once("finish", () => {
      receivedBody = Buffer.concat(chunks);
      child.stdout.once("end", () => child.emit("close", 0));
      child.stdout.end(Buffer.concat([
        Buffer.from("\x1eEDGEAEGIS\x1e201\nH\tcontent-type\tapplication/octet-stream\n\x1eBODY\x1e\n"),
        responseBody,
      ]));
      child.stderr.end();
    });
    return child;
  };
  const handler = createLuaFileHandler("/srv/edgeaegis/functions/dquery.lua", { luaBinary: "/usr/bin/lua", spawnImpl });
  const response = await handler(new Request("http://api.example.test/dquery?name=example.com", { method: "POST", body: requestBody }));
  assert.equal(response.status, 201);
  assert.equal(response.headers.get("content-type"), "application/octet-stream");
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), responseBody);
  assert.deepEqual(receivedBody, requestBody);
  assert.match(source, /local file="\/srv\/edgeaegis\/functions\/dquery\.lua"/);
  assert.match(source, /pcall\(dofile,file\)/);
});
