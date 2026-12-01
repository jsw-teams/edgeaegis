import test from "node:test";
import assert from "node:assert/strict";
import { compileIpGroups } from "../src/ip-groups.js";
import { getTrustedClientIp } from "../src/client-ip.js";
import { createShield } from "../src/shield.js";

test("IP groups match IPv4, IPv6, and IPv4-mapped addresses using prefix tries", () => {
  const groups = compileIpGroups([
    { id: "abuse-v4", action: "block", cidrs: ["198.51.100.0/24"] },
    { id: "abuse-v6", action: "block", cidrs: ["2001:db8:abcd::/48"] },
    { id: "trusted", action: "allow", cidrs: ["203.0.113.8"] }
  ]);

  assert.deepEqual(groups.match("198.51.100.42"), { id: "abuse-v4", action: "block" });
  assert.deepEqual(groups.match("2001:db8:abcd::1234"), { id: "abuse-v6", action: "block" });
  assert.deepEqual(groups.match("203.0.113.8"), { id: "trusted", action: "allow" });
  assert.deepEqual(groups.match("::ffff:203.0.113.8"), { id: "trusted", action: "allow" });
  assert.equal(groups.match("192.0.2.1"), null);
});

test("an IP block group takes precedence over an overlapping allow group", () => {
  const groups = compileIpGroups([
    { id: "trusted-range", action: "allow", cidrs: ["203.0.113.0/24"] },
    { id: "blocked-host", action: "block", cidrs: ["203.0.113.9/32"] }
  ]);
  assert.deepEqual(groups.match("203.0.113.9"), { id: "blocked-host", action: "block" });
  assert.deepEqual(groups.match("203.0.113.10"), { id: "trusted-range", action: "allow" });
});

test("invalid and ambiguous IP group configuration fails at startup", () => {
  assert.throws(() => compileIpGroups([{ id: "bad", action: "deny", cidrs: ["192.0.2.0/24"] }]), /action/);
  assert.throws(() => compileIpGroups([{ id: "bad", action: "block", cidrs: ["192.0.2.300"] }]), /invalid/);
  assert.throws(() => compileIpGroups([
    { id: "one", action: "block", cidrs: ["192.0.2.1"] },
    { id: "two", action: "block", cidrs: ["192.0.2.1/32"] }
  ]), /Duplicate block CIDR/);
  assert.throws(() => compileIpGroups(Array.from({ length: 33 }, (_, i) => ({ id: `g${i}`, action: "block", cidrs: [] }))), /at most 32/);
});

test("IP group blocks before rate limiting and allow groups bypass the WAF", async () => {
  const events = [];
  const shield = createShield({
    ipGroups: [
      { id: "blocked-edge-range", action: "block", cidrs: ["198.51.100.0/24"] },
      { id: "trusted-office", action: "allow", cidrs: ["203.0.113.5"] }
    ],
    rateLimit: { enabled: true, burst: 1, refillPerSec: 1 },
    waf: { enabled: true, mode: "block", customRules: [{ id: "always-block", target: "path", pattern: /^\// }] },
    routes: [{ pattern: "/*", target: "function:ok", methods: ["GET"] }]
  }, { functions: { ok: async () => new Response("ok") }, onEvent: (event) => events.push(event) });

  const blocked = await shield.handle(new Request("https://test.local/"), { clientIp: "198.51.100.7" });
  assert.equal(blocked.status, 403);
  assert.equal(shield.getStats().blockedIpGroups, 1);
  assert.equal(events[0].groupId, "blocked-edge-range");

  const allowed = await shield.handle(new Request("https://test.local/"), { clientIp: "203.0.113.5" });
  assert.equal(allowed.status, 200);
  assert.equal(await allowed.text(), "ok");
});

test("platform client IP extraction accepts only documented platform headers", () => {
  const cf = new Request("https://test.local/", { headers: { "cf-connecting-ip": "::ffff:198.51.100.4", "x-real-ip": "192.0.2.99" } });
  assert.equal(getTrustedClientIp(cf, "cloudflare"), "198.51.100.4");
  assert.equal(getTrustedClientIp(cf, "esa"), undefined);

  const esa = new Request("https://test.local/", { headers: { "ali-real-client-ip": "198.51.100.8", "x-real-ip": "192.0.2.99" } });
  assert.equal(getTrustedClientIp(esa, "esa"), "198.51.100.8");
  const edgeone = new Request("https://test.local/", { headers: { "eo-connecting-ip": "2001:db8::1" } });
  assert.equal(getTrustedClientIp(edgeone, "edgeone"), "2001:db8::1");
  const spoofed = new Request("https://test.local/", { headers: { "x-real-ip": "198.51.100.8", "x-forwarded-for": "198.51.100.8" } });
  assert.equal(getTrustedClientIp(spoofed, "cloudflare"), undefined);
});

test("missing platform IP does not alias the request to loopback", async () => {
  const shield = createShield({
    ipGroups: [{ id: "loopback-only", action: "block", cidrs: ["127.0.0.1"] }],
    rateLimit: { enabled: false },
    waf: { enabled: false },
    routes: [{ pattern: "/*", target: "function:ok", methods: ["GET"] }]
  }, { functions: { ok: async () => new Response("ok") } });

  const response = await shield.handle(new Request("https://test.local/"));
  assert.equal(response.status, 200);
});
