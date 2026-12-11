import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createShield } from "../src/shield.js";
import { createErrorPageResponse, selectErrorLocale, wantsHtml } from "../src/error-pages.js";
import { buildErrorPages } from "../tools/build-error-pages.mjs";

const customPages = {
  "403": "<!doctype html><html><body><p>Blocked {{status}}: {{ruleId}}</p></body></html>",
  "404": "<!doctype html><html><body><p>Missing {{status}}</p></body></html>",
  "5xx": "<!doctype html><html><body><p>Failed {{status}}: {{errorCode}}</p></body></html>",
};

test("negotiates browser HTML while keeping API errors JSON and HEAD empty", async () => {
  const browser = new Request("https://site.example/", { headers: { accept: "text/html" } });
  const page = createErrorPageResponse(browser, 403, "waf_blocked", "<img onerror=x>", customPages);
  assert.equal(page.headers.get("content-type"), "text/html; charset=utf-8");
  assert.match(await page.text(), /Blocked 403: &lt;img onerror=x&gt;/);
  assert.equal(page.headers.get("cache-control"), "no-store");
  assert.equal(page.headers.get("x-robots-tag"), "noindex, nofollow");

  const api = createErrorPageResponse(
    new Request("https://site.example/", { headers: { accept: "application/json" } }),
    403,
    "waf_blocked",
    "rule-1",
    customPages,
  );
  assert.equal(api.headers.get("content-type"), "application/json; charset=utf-8");
  assert.deepEqual(await api.json(), { error: "waf_blocked", rule: "rule-1" });

  const head = createErrorPageResponse(
    new Request("https://site.example/", { method: "HEAD", headers: { accept: "text/html" } }),
    404,
    "route_not_found",
    undefined,
    customPages,
  );
  assert.equal(await head.text(), "");
  assert.equal(head.status, 404);
  assert.equal(wantsHtml(new Request("https://site.example/", { headers: { accept: "text/html;q=0" } })), false);
});

test("default HTML error pages use readable titles and metadata without decorative separators", async () => {
  const request = new Request("https://site.example/", { headers: { accept: "text/html" } });
  for (const [status, errorCode, ruleId] of [
    [403, "waf_blocked", "rule-42"],
    [404, "route_not_found", undefined],
    [413, "body_too_large", undefined],
    [502, "upstream_error", undefined],
  ]) {
    const response = createErrorPageResponse(request, status, errorCode, ruleId);
    const html = await response.text();
    assert.match(html, new RegExp(`<title>EdgeAegis HTTP ${status}</title>`));
    assert.doesNotMatch(html, /\u00b7/);
    if (status === 403) assert.match(html, /HTTP 403 Rule rule-42/);
  }
});

test("browser language selects a supported error translation with English as the safe default", async () => {
  assert.equal(selectErrorLocale("fr-CA,ja;q=0.8,en;q=0.7"), "ja");
  assert.equal(selectErrorLocale("zh-Hant-TW,zh;q=0.8,en;q=0.7"), "zh-TW");
  assert.equal(selectErrorLocale("zh-CN,zh;q=0.9,en;q=0.8"), "zh-CN");
  assert.equal(selectErrorLocale("ko-KR"), "ko");
  assert.equal(selectErrorLocale("fr-FR, *;q=0.5"), "en");

  const english = createErrorPageResponse(
    new Request("https://site.example/missing", { headers: { accept: "text/html" } }),
    404,
    "route_not_found",
  );
  const englishHtml = await english.text();
  assert.match(englishHtml, /<html lang="en">/);
  assert.match(englishHtml, /<h1>Page not found<\/h1>/);
  assert.equal(english.headers.get("vary"), "Accept, Accept-Language");

  const chinese = createErrorPageResponse(
    new Request("https://site.example/missing", { headers: { accept: "text/html", "accept-language": "zh-CN, en;q=0.8" } }),
    404,
    "route_not_found",
  );
  const chineseHtml = await chinese.text();
  assert.match(chineseHtml, /<html lang="zh-CN">/);
  assert.match(chineseHtml, /<h1>找不到这个页面<\/h1>/);
});

test("WAF, route-not-found, overload, and upstream failures use their custom static pages", async () => {
  const config = {
    rateLimit: { enabled: false },
    waf: { enabled: true, mode: "block" },
    routes: [
      { pattern: "/upstream/*", target: "https://origin.example", methods: ["GET"] },
      { pattern: "/fault", target: "function:fault", methods: ["GET"] },
    ],
  };
  const shield = createShield(config, {
    htmlErrors: customPages,
    functions: { fault: async () => { throw new Error("origin token must not appear in response"); } },
    fetch: async () => new Response("origin details", { status: 502 }),
  });

  const attack = await shield.handle(
    new Request("https://site.example/upstream/?q=1%20UNION%20SELECT%20password%20FROM%20users", {
      headers: { accept: "text/html" },
    }),
  );
  assert.equal(attack.status, 403);
  assert.match(await attack.text(), /Blocked 403: waf-sqli/);

  const missing = await shield.handle(
    new Request("https://site.example/not-routed", { headers: { accept: "text/html" } }),
  );
  assert.equal(missing.status, 404);
  assert.match(await missing.text(), /Missing 404/);

  const upstream = await shield.handle(
    new Request("https://site.example/upstream/item", { headers: { accept: "text/html" } }),
  );
  assert.equal(upstream.status, 502);
  const upstreamHtml = await upstream.text();
  assert.match(upstreamHtml, /Failed 502: upstream_error/);
  assert.doesNotMatch(upstreamHtml, /origin details/);

  const internal = await shield.handle(
    new Request("https://site.example/fault", { headers: { accept: "text/html" } }),
  );
  assert.equal(internal.status, 500);
  const internalHtml = await internal.text();
  assert.match(internalHtml, /Failed 500: internal_error/);
  assert.doesNotMatch(internalHtml, /origin token/);

  let unblock;
  const gate = new Promise((resolve) => { unblock = resolve; });
  const overloaded = createShield(
    {
      ...config,
      routes: [{ pattern: "/hold", target: "function:hold", methods: ["GET"] }],
      limits: { maxConcurrentRequests: 1 },
    },
    { htmlErrors: customPages, functions: { hold: async () => { await gate; return new Response("released"); } } },
  );
  const pending = overloaded.handle(new Request("https://site.example/hold"));
  const busy = await overloaded.handle(
    new Request("https://site.example/hold", { headers: { accept: "text/html" } }),
  );
  assert.equal(busy.status, 503);
  assert.equal(busy.headers.get("retry-after"), "1");
  assert.match(await busy.text(), /Failed 503: server_overloaded/);
  unblock();
  assert.equal((await pending).status, 200);
});

test("validates custom pages before serving and emits standalone static HTML files", async () => {
  assert.throws(() => createShield({}, { htmlErrors: { "403": "not a complete document" } }), /complete HTML/);
  assert.throws(() => createShield({ waf: { engine: "crs" } }), /did not load a CRS inspector/);
  const directory = await mkdtemp(join(tmpdir(), "edgeaegis-errors-"));
  try {
    const output = await buildErrorPages(directory);
    assert.deepEqual(output.map(({ page }) => page), ["4xx", "403", "404", "5xx"]);
    for (const name of ["4xx", "403", "404", "5xx"]) {
      const html = await readFile(join(directory, `${name}.html`), "utf8");
      assert.match(html, /<html\b/i);
      assert.doesNotMatch(html, /\{\{(?:errorCode|ruleId)\}\}/);
      assert.doesNotMatch(html, /\{\{(?:status|locale|heading|message|action|errorCode|ruleId|errorLabel|ruleLabel)\}\}/);
      assert.doesNotMatch(html, /\u00b7/);
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("can emit language-neutral templates for an edge adapter to localize per request", async () => {
  const directory = await mkdtemp(join(tmpdir(), "edgeaegis-error-templates-"));
  try {
    await buildErrorPages(directory, {}, { template: true });
    const html = await readFile(join(directory, "403.html"), "utf8");
    assert.match(html, /<html lang="\{\{locale\}\}">/);
    assert.match(html, /\{\{heading\}\}/);
    assert.match(html, /\{\{ruleId\}\}/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
