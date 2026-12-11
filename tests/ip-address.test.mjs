import test from "node:test";
import assert from "node:assert/strict";
import { isIpInCidr, parseCidr, parseIp } from "../src/ip-address.js";

test("strict IPv4 and IPv6 parsing returns canonical addresses", () => {
  assert.equal(parseIp("203.0.113.42").toString(), "203.0.113.42");
  assert.equal(parseIp("2001:0db8:0000:0000:0000:0000:0000:0001").toString(), "2001:db8::1");
  assert.equal(parseIp("::").toString(), "::");
  assert.equal(parseIp("::ffff:192.0.2.1").toString(), "::ffff:c000:201");
  assert.equal(parseIp("::ffff:192.0.2.1").toIPv4Address().toString(), "192.0.2.1");
  assert.equal(parseIp("192.0.2.1").kind(), "ipv4");
  assert.equal(parseIp("::1").kind(), "ipv6");
});

test("CIDR matching compares full and partial bytes for both address families", () => {
  const [v4, v4Prefix] = parseCidr("203.0.113.0/24");
  assert.equal(isIpInCidr(parseIp("203.0.113.99"), v4, v4Prefix), true);
  assert.equal(isIpInCidr(parseIp("203.0.114.1"), v4, v4Prefix), false);

  const [v6, v6Prefix] = parseCidr("2001:db8:abcd::/49");
  assert.equal(isIpInCidr(parseIp("2001:db8:abcd:0:ffff::1"), v6, v6Prefix), true);
  assert.equal(isIpInCidr(parseIp("2001:db8:abce::1"), v6, v6Prefix), false);
});

test("invalid addresses, IPv6 zones and prefixes are rejected", () => {
  for (const value of ["1.2.3.256", "1.2.3.4.5", "01.2.3.4", "2001:::1", "1::2::3", "fe80::1%eth0"])
    assert.throws(() => parseIp(value), TypeError);
  for (const value of ["192.0.2.1/33", "2001:db8::1/129", "192.0.2.1/nope", "192.0.2.1/24/1"])
    assert.throws(() => parseCidr(value), TypeError);
});
