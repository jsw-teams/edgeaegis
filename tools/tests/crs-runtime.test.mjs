import test from "node:test";
import assert from "node:assert/strict";
import { createShield } from "../../src/shield.js";
import { createCrsWafFromFiles } from "../../src/crs-node.js";

test("the v2 shield executes the verified full OWASP CRS engine", async (t) => {
  const wafInspector = await createCrsWafFromFiles();
  t.after(() => wafInspector.dispose());

  const shield = createShield(
    {
      limits: { maxBodyBytes: 16 * 1024, maxConcurrentRequests: 16 },
      rateLimit: { enabled: false },
      waf: { engine: "crs", enabled: true, mode: "block", inspectBody: true },
      routes: [{ pattern: "/*", target: "https://origin.example", methods: ["GET", "POST"] }],
    },
    {
      wafInspector,
      htmlErrors: {
        "403": "<!doctype html><html><body><h1>Blocked {{status}} by {{ruleId}}</h1></body></html>",
      },
      fetch: async (input) => {
        if (new URL(input).pathname === "/leak")
          return new Response("<title>=[ 1n73ct10n privat shell ]=</title>", {
            headers: { "content-type": "text/html" },
          });
        return Response.json({ ok: true });
      },
    },
  );

  const normal = await shield.handle(new Request("https://site.example/search?q=ordinary+text"), {
    clientIp: "192.0.2.9",
  });
  assert.equal(normal.status, 200);

  for (const payload of [
    "1 UNION SELECT password FROM users",
    "<script>alert(1)</script>",
    "../../../../etc/passwd",
    ";cat /etc/passwd",
  ]) {
    const url = `https://site.example/search?q=${encodeURIComponent(payload)}`;
    const blocked = await shield.handle(new Request(url), { clientIp: "192.0.2.10" });
    assert.equal(blocked.status, 403, `full CRS failed to block ${payload}`);
    assert.match(blocked.headers.get("x-edgeaegis-rule"), /^seclang-94911[01]$/);
  }

  const responseBlocked = await shield.handle(new Request("https://site.example/leak"), {
    clientIp: "192.0.2.11",
  });
  assert.equal(responseBlocked.status, 403);
  assert.match(responseBlocked.headers.get("x-edgeaegis-rule"), /^seclang-9\d{5}$/);

  const browserBlocked = await shield.handle(
    new Request("https://site.example/search?q=%3Cscript%3Ealert(1)%3C/script%3E", {
      headers: { accept: "text/html" },
    }),
    { clientIp: "192.0.2.12" },
  );
  assert.equal(browserBlocked.status, 403);
  assert.equal(browserBlocked.headers.get("content-type"), "text/html; charset=utf-8");
  assert.match(await browserBlocked.text(), /Blocked 403 by seclang-949110/);

  assert.ok(wafInspector.stats.sourceRules > 0);
  assert.ok(wafInspector.stats.executableRules > 0);
});

test("CRS response inspection honors and releases the shared buffer budget", async (t) => {
  const wafInspector = await createCrsWafFromFiles({ maxResponseBytes: 1024 });
  t.after(() => wafInspector.dispose());

  let bufferedBytes = 500;
  const tryReserveBuffer = (bytes) => {
    if (bufferedBytes + bytes > 1024) return false;
    bufferedBytes += bytes;
    return true;
  };
  const releaseBuffer = (bytes) => { bufferedBytes -= bytes; };

  const overloadedRequest = new Request("https://site.example/large-response");
  assert.equal(wafInspector.inspect({ request: overloadedRequest, bodyText: "", clientIp: "192.0.2.1" }), null);
  const overload = await wafInspector.inspectResponse({
    request: overloadedRequest,
    response: new Response("x".repeat(200), { headers: { "content-type": "text/html" } }),
    tryReserveBuffer,
    releaseBuffer,
  });
  assert.deepEqual(overload, { error: "response_buffer_capacity" });
  assert.equal(bufferedBytes, 500);

  const normalRequest = new Request("https://site.example/small-response");
  assert.equal(wafInspector.inspect({ request: normalRequest, bodyText: "", clientIp: "192.0.2.1" }), null);
  const normal = await wafInspector.inspectResponse({
    request: normalRequest,
    response: new Response("x".repeat(100), { headers: { "content-type": "text/html" } }),
    tryReserveBuffer,
    releaseBuffer,
  });
  assert.equal(normal, null);
  assert.equal(bufferedBytes, 500);
});

test("CRS keeps its full inspector on allowlisted paths and still evaluates business custom rules", async () => {
  let inspected = 0;
  const shield = createShield({
    rateLimit: { enabled: false },
    waf: {
      engine: "crs",
      enabled: true,
      mode: "block",
      inspectBody: true,
      allowPaths: ["/health"],
      customRules: [{
        id: "sensitive-query-credentials",
        target: "query",
        pattern: /[?&](?:api_key|access_token)(?:=|&|$)/i,
      }],
    },
    routes: [{ pattern: "/*", target: "function:health", methods: ["GET"] }],
  }, {
    functions: { health: async () => Response.json({ ok: true }) },
    wafInspector: {
      inspect: () => { inspected++; return null; },
      inspectResponse: async () => null,
    },
  });

  const response = await shield.handle(new Request("https://site.example/health?api_key=private"));
  assert.equal(response.status, 403);
  assert.equal(response.headers.get("x-edgeaegis-rule"), "sensitive-query-credentials");
  assert.equal(inspected, 1);
});

test("CRS accepts a declared business MIME type without disabling its protocol rules", async (t) => {
  const wafInspector = await createCrsWafFromFiles({
    allowedRequestContentTypes: ["application/dns-message"],
  });
  t.after(() => wafInspector.dispose());
  const bytes = Uint8Array.from([
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x03, 0x77, 0x77, 0x77, 0x02, 0x71, 0x71, 0x03, 0x63, 0x6f, 0x6d,
    0x00, 0x00, 0x01, 0x00, 0x01,
  ]);
  const request = new Request("https://site.example/connect/dquery", {
    method: "POST",
    headers: { "content-type": "application/dns-message" },
    body: bytes,
  });
  assert.equal(wafInspector.inspect({ request, bodyBytes: bytes, clientIp: "192.0.2.20" }), null);
});
