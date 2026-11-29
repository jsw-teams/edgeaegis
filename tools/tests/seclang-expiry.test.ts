import assert from "node:assert/strict";
import { test } from "node:test";
import { compileSecLang, executeSecLang } from "./seclang-helpers.js";

test("expirevar resets only when executed, removes at the deadline, and is isolated by IP", () => {
  let now = 0;
  const program = compileSecLang(
    'SecAction "id:1,phase:1,pass,initcol:ip=%{REMOTE_ADDR}"\nSecRule ARGS:q "@streq attack" "id:2,phase:2,pass,setvar:ip.bad=+1,expirevar:ip.bad=10"\nSecRule IP:bad "@ge 2" "id:3,phase:2,deny"',
    { strict: true, now: () => now },
  );
  const send = (q: string, ip = "192.0.2.1") =>
    executeSecLang(program, { url: `https://test/?q=${q}`, method: "GET", remoteAddr: ip });
  try {
    assert.equal(send("attack").blocked, false);
    now = 5000;
    assert.equal(send("attack").blocked, true);
    now = 12000;
    assert.equal(send("normal").blocked, true);
    assert.equal(send("normal", "192.0.2.2").blocked, false);
    now = 15000;
    assert.equal(send("normal").blocked, false);
  } finally {
    program.dispose();
  }
});
test("deprecatevar applies elapsed whole intervals without resetting the remainder or going below zero", () => {
  let now = 0;
  const program = compileSecLang(
    'SecAction "id:1,phase:1,pass,initcol:ip=%{REMOTE_ADDR}"\nSecRule &IP:score "@eq 0" "id:2,phase:1,pass,setvar:ip.score=10"\nSecAction "id:3,phase:1,pass,deprecatevar:ip.score=2/5,setvar:tx.score=%{ip.score}"',
    { strict: true, now: () => now },
  );
  const send = () =>
    executeSecLang(program, { url: "https://test/", method: "GET", remoteAddr: "192.0.2.1" }).tx
      .score;
  try {
    assert.equal(send(), "10");
    now = 12000;
    assert.equal(send(), "6");
    now = 14999;
    assert.equal(send(), "6");
    now = 15000;
    assert.equal(send(), "4");
    now = 50000;
    assert.equal(send(), "0");
  } finally {
    program.dispose();
  }
});
