import assert from "node:assert/strict";
import { compileIpGroups } from "../src/ip-groups.js";

const empty = compileIpGroups();
assert.equal(empty.groupCount, 0);
assert.equal(empty.cidrCount, 0);
assert.equal(empty.match("not-an-ip"), null);

const noCidrs = compileIpGroups([{ id: "empty", action: "block", cidrs: [] }]);
assert.equal(noCidrs.groupCount, 1);
assert.equal(noCidrs.cidrCount, 0);
assert.equal(noCidrs.match("192.0.2.1"), null);

const configured = compileIpGroups([
  { id: "blocked", action: "block", cidrs: ["192.0.2.0/24"] },
  { id: "allowed", action: "allow", cidrs: ["192.0.2.0/25"] },
]);
assert.deepEqual(configured.match("192.0.2.1"), { id: "blocked", action: "block" });
assert.deepEqual(configured.match("198.51.100.1"), null);

console.log(JSON.stringify({ emptyGroups: true, emptyCidrs: true, configuredMatches: true }));
