import test from "node:test";
import assert from "node:assert/strict";
import { createProxyHandler } from "../src/proxy.js";
import { createShield } from "../src/shield.js";

function mockUpgrade(socket) {
  return {
    status: 101,
    statusText: "Switching Protocols",
    headers: new Headers({ connection: "Upgrade", upgrade: "websocket" }),
    body: null,
    webSocket: socket,
  };
}

test("the reverse proxy forwards a WebSocket handshake and returns the live 101 response unchanged", async () => {
  const socket = { send() {}, close() {} };
  const upstream = mockUpgrade(socket);
  let seen;
  const proxy = createProxyHandler({
    fetchImpl: async (url, init) => {
      seen = { url, headers: new Headers(init.headers) };
      return upstream;
    },
  });
  const request = new Request("https://site.example/connect/live", {
    headers: {
      connection: "keep-alive, Upgrade",
      upgrade: "websocket",
      "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
      "sec-websocket-version": "13",
      "sec-websocket-protocol": "vless",
    },
  });

  const response = await proxy(request, new URL(request.url), { target: "http://private.example" });
  assert.equal(response, upstream);
  assert.equal(response.webSocket, socket);
  assert.equal(seen.url, "http://private.example/connect/live");
  assert.equal(seen.headers.get("connection"), "Upgrade");
  assert.equal(seen.headers.get("upgrade"), "websocket");
  assert.equal(seen.headers.get("sec-websocket-key"), "dGhlIHNhbXBsZSBub25jZQ==");
  assert.equal(seen.headers.get("sec-websocket-protocol"), "vless");
});

test("the shield does not rebuild upgraded responses when response headers are configured", async () => {
  const socket = { send() {}, close() {} };
  const upgraded = mockUpgrade(socket);
  const shield = createShield({
    rateLimit: { enabled: false },
    securityHeaders: { "x-content-type-options": "nosniff" },
    routes: [{ pattern: "/connect/live", target: "function:upgrade", methods: ["GET"] }],
  }, {
    functions: { upgrade: async () => upgraded },
  });

  const response = await shield.handle(new Request("https://site.example/connect/live", {
    headers: { connection: "Upgrade", upgrade: "websocket" },
  }));
  assert.equal(response, upgraded);
  assert.equal(response.status, 101);
  assert.equal(response.webSocket, socket);
});

test("an upstream 500 is reported as a gateway failure while an EdgeAegis internal exception stays 500", async () => {
  const events = [];
  const env = { CONNECT_US: {}, API_SECRET: "must-not-reach-event-subscribers" };
  const executionContext = { waitUntil() {} };
  const shield = createShield({
    rateLimit: { enabled: false },
    routes: [
      { pattern: "/upstream", target: "function:upstream", methods: ["GET"] },
      { pattern: "/internal", target: "function:internal", methods: ["GET"] },
    ],
  }, {
    functions: {
      upstream: async () => new Response("origin failure", { status: 500 }),
      internal: async () => { throw new Error("unexpected failure"); },
    },
    eventEnvBindings: ["CONNECT_US"],
    onEvent: (event, context) => events.push({ event, context }),
  });

  const upstream = await shield.handle(new Request("https://site.example/upstream"), {
    env, ctx: executionContext, clientIp: "192.0.2.10", rayId: "abc12345", requestId: "req-12345678"
  });
  assert.equal(upstream.status, 502);
  assert.deepEqual(events[0].event, { type: "upstream_error", ip: "192.0.2.10", path: "/upstream", status: 500 });
  assert.equal(events[0].context.env.CONNECT_US, env.CONNECT_US);
  assert.equal(events[0].context.env.API_SECRET, undefined);
  assert.equal(events[0].context.ctx, executionContext);
  assert.equal(events[0].context.rayId, "abc12345");
  assert.equal(events[0].context.requestId, "req-12345678");

  const internal = await shield.handle(new Request("https://site.example/internal"));
  assert.equal(internal.status, 500);
  assert.equal(events[1].event.type, "internal_error");
  assert.equal(events[1].event.path, "/internal");
  assert.equal(events[1].event.errorName, "Error");
});
