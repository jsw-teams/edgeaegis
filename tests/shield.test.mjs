import test from "node:test";
import assert from "node:assert/strict";
import { createShield, BoundedLRU, RateLimiter, startNodeServer } from "../src/index.js";
import healthFn from "../functions/health.js";

const baseConfig = {
  limits: { maxBodyBytes: 4096, maxConcurrentRequests: 32, upstreamTimeoutMs: 2000 },
  rateLimit: { enabled: true, maxTrackedIps: 100, burst: 5, refillPerSec: 1, banSeconds: 60, attackThreshold: 2 },
  waf: {
    enabled: true,
    mode: "block",
    inspectBody: true,
    allowPaths: ["/health"],
    customRules: [
      { id: "custom-secret", target: "path", pattern: /^\/internal-secret/, message: "No access" }
    ]
  },
  routes: [
    { pattern: "/health", target: "function:health", methods: ["GET"] },
    { pattern: "/api/*", target: "https://upstream.local", methods: ["GET", "POST"] }
  ]
};

test("BoundedLRU enforces strict memory cap", () => {
  const lru = new BoundedLRU(16);
  for (let i = 0; i < 100; i++) lru.set(`ip-${i}`, i);
  assert.equal(lru.size, 16);
  assert.equal(lru.get("ip-0"), undefined);
  assert.equal(lru.get("ip-99"), 99);
});

test("WAF blocks SQLi, XSS, path traversal, sensitive files, bad bots, and custom rules", async () => {
  const mockFetch = async () => Response.json({ ok: true, upstream: true });
  const shield = createShield({ ...baseConfig, rateLimit: { enabled: false } }, { fetch: mockFetch, functions: { health: healthFn } });

  const cases = [
    ["SQLi query", new Request("http://test.local/api/items?id=1%20UNION%20SELECT%201,2")],
    ["XSS query", new Request("http://test.local/api/items?q=<script>alert(1)</script>")],
    ["Path traversal", new Request("http://test.local/api/../../etc/passwd")],
    ["Sensitive file", new Request("http://test.local/api/.env")],
    ["Bad bot UA", new Request("http://test.local/api/items", { headers: { "user-agent": "sqlmap/1.7" } })],
    ["Custom rule", new Request("http://test.local/api/ok").url ? new Request("http://test.local/internal-secret") : null],
    ["SQLi JSON body", new Request("http://test.local/api/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ user: "' OR 1=1--" }) })]
  ];

  // Add route for custom rule test
  const shield2 = createShield(
    { ...baseConfig, rateLimit: { enabled: false }, routes: [...baseConfig.routes, { pattern: "/*", target: "https://upstream.local" }] },
    { fetch: mockFetch, functions: { health: healthFn } }
  );

  for (const [label, req] of cases) {
    const res = await shield2.handle(req, { clientIp: "203.0.113.10" });
    assert.equal(res.status, 403, `Expected 403 for ${label}`);
  }

  // Normal request passes through to upstream
  const okRes = await shield.handle(new Request("http://test.local/api/items?page=2"), { clientIp: "203.0.113.11" });
  assert.equal(okRes.status, 200);
  const body = await okRes.json();
  assert.equal(body.upstream, true);
});

test("RateLimiter bursts and temporarily bans abusive IPs", async () => {
  const mockFetch = async () => Response.json({ ok: true });
  const shield = createShield(baseConfig, { fetch: mockFetch, functions: { health: healthFn } });

  for (let i = 0; i < 5; i++) {
    const r = await shield.handle(new Request("http://test.local/api/ping"), { clientIp: "198.51.100.9" });
    assert.equal(r.status, 200);
  }
  const limited = await shield.handle(new Request("http://test.local/api/ping"), { clientIp: "198.51.100.9" });
  assert.equal(limited.status, 429);
});

test("Node production server handles concurrent requests cleanly", async () => {
  const shield = createShield({ ...baseConfig, rateLimit: { enabled: false } }, { functions: { health: healthFn } });
  const srv = await startNodeServer(shield, { host: "127.0.0.1", port: 0 });
  try {
    const reqs = Array.from({ length: 20 }, () => fetch(`http://127.0.0.1:${srv.port}/health`));
    const responses = await Promise.all(reqs);
    for (const r of responses) {
      assert.equal(r.status, 200);
      const data = await r.json();
      assert.equal(data.ok, true);
    }
  } finally {
    await srv.close();
  }
});
