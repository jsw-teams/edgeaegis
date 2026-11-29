import assert from "node:assert/strict";
import { test } from "node:test";
import { compileSecLang, executeSecLang } from "./seclang-helpers.js";

test("logging phase executes after an earlier phase interrupts the transaction", () => {
  const vm = compileSecLang(
    'SecRule ARGS:q "@contains attack" "id:46001,deny"\nSecAction "id:46002,phase:5,pass,setvar:tx.logged=1"\nSecAction "id:46003,phase:5,pass,setvar:tx.logged=+1"',
    { strict: true },
  );
  const result = executeSecLang(
    vm,
    { url: "https://test/?q=attack", method: "GET" },
    { phases: [1, 2, 3, 4, 5] },
  );
  assert.equal(result.blocked, true);
  assert.equal(result.tx.logged, 2);
  assert.deepEqual(result.matched, ["46001", "46002", "46003"]);
});

test("initcol and setvar persist actual per-IP state across transactions", () => {
  const vm = compileSecLang(
    'SecAction "id:46004,phase:1,initcol:ip=%{remote_addr},setvar:ip.requests=+1"\nSecRule IP:requests "@gt 1" "id:46005,deny"',
    { strict: true },
  );
  const request = { url: "https://test/", method: "GET", remoteAddr: "192.0.2.1" };
  assert.equal(executeSecLang(vm, request).blocked, false);
  assert.equal(executeSecLang(vm, request).blocked, true);
  assert.equal(executeSecLang(vm, { ...request, remoteAddr: "192.0.2.2" }).blocked, false);
});
