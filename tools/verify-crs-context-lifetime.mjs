import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createCrsWaf } from "../src/crs-engine.js";
import { literalPrefilterMatcherPlan } from "../scr/seclang/prefilter-plans.js";
import { requestFeatureFamilies } from "../src/request-features.js";

const root = resolve(fileURLToPath(new URL("../", import.meta.url)));
const read = (path) => readFile(resolve(root, path));
const [bundleBytes, pcre2Bytes, injectionBytes] = await Promise.all([
  read("rules/seclang-bundle.json"),
  read("scr/seclang/vendor/pcre2.wasm"),
  read("scr/seclang/vendor/libinjection.wasm"),
]);
const [pcre2Module, injectionModule] = await Promise.all([
  WebAssembly.compile(pcre2Bytes),
  WebAssembly.compile(injectionBytes),
]);
const modules = { pcre2Module, injectionModule };
const bundle = JSON.parse(bundleBytes);

const inertWasm = await WebAssembly.compile(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0));
const lazyWasmProgram = await createCrsWaf({
  version: 1,
  format: "seclang-source-bundle",
  source: 'SecRule REQUEST_URI "@contains /safe" "id:1001004,phase:1,pass,nolog"\n',
  files: {},
}, { pcre2Module: inertWasm, injectionModule: inertWasm });
assert.equal(lazyWasmProgram.inspectHeaders({
  request: new Request("https://example.test/safe"),
  clientIp: "192.0.2.4",
}), null, "non-regex phase-1 rules must not instantiate unused WASM backends");
lazyWasmProgram.dispose();

const byteBackedProgram = await createCrsWaf({
  version: 1,
  format: "seclang-source-bundle",
  source: 'SecRule REQUEST_URI "@contains /safe" "id:1001005,phase:1,pass,nolog"\n',
  files: {},
}, { pcre2Module: pcre2Bytes, injectionModule: injectionBytes });
assert.equal(byteBackedProgram.inspectHeaders({
  request: new Request("https://example.test/safe"),
  clientIp: "192.0.2.4",
}), null, "createCrsWaf must keep accepting raw WASM bytes");
byteBackedProgram.dispose();

const fullCrs = await createCrsWaf(bundle, modules);
const matcherBindingCount = literalPrefilterMatcherPlan.bindings.size;
assert.ok(matcherBindingCount > 0, "the shared CRS matcher bindings must stay available to other inspectors");
assert.equal(fullCrs.stats.responseRequiresRequestBody, false,
  "the complete upstream CRS response rules do not require buffered request bodies");

const benignBody = JSON.stringify({ note: "ordinary upload" });
const benign = new Request("https://example.test/upload", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: benignBody,
});
assert.equal(fullCrs.inspectHeaders({ request: benign, clientIp: "192.0.2.4" }), null,
  "phase 1 should finish before the request body is available");
assert.equal(fullCrs.inspect({
  request: benign,
  bodyText: benignBody,
  bodyBytes: new TextEncoder().encode(benignBody),
  clientIp: "192.0.2.4",
  inspectBody: true,
}), null);
assert.equal(await fullCrs.inspectResponse({ request: benign, response: new Response("ok") }), null);
const selectedAttack = new Request("https://example.test/search?q=1%20UNION%20SELECT%20password%20FROM%20users");
const selectedProfile = requestFeatureFamilies(
  selectedAttack,
  undefined,
  (text) => fullCrs.inspectInjectionText(text),
);
assert.ok(selectedProfile.families.includes("sqli"), "SQLi indicators select the SQLi CRS family");
assert.equal(fullCrs.inspectHeaders({ request: selectedAttack, clientIp: "192.0.2.4" }), null);
const selectedHit = fullCrs.inspect({
  request: selectedAttack,
  clientIp: "192.0.2.4",
  inspectBody: false,
  ruleFamilies: selectedProfile.families,
});
assert.match(selectedHit?.rule?.id || "", /^seclang-(?:942|949)\d+$/,
  "selected CRS families must preserve precise SQLi blocking");
const attack = new Request("https://example.test/?q=%3Cscript%3Ealert(1)%3C/script%3E");
const phase1Attack = fullCrs.inspectHeaders({ request: attack, clientIp: "192.0.2.4", inspectBody: false });
assert.ok(phase1Attack || fullCrs.inspect({ request: attack, clientIp: "192.0.2.4", inspectBody: false }),
  "split phase 1 and phase 2 execution must still block XSS");
fullCrs.dispose();

const secondFullCrs = await createCrsWaf(bundle, modules);
assert.equal(literalPrefilterMatcherPlan.bindings.size, matcherBindingCount,
  "building one inspector must not erase the shared precomputed matcher bindings");
const secondAttack = new Request("https://example.test/?q=%3Cscript%3Ealert(1)%3C/script%3E");
assert.ok(secondFullCrs.inspectHeaders({ request: secondAttack, clientIp: "192.0.2.4", inspectBody: false }) ||
  secondFullCrs.inspect({ request: secondAttack, clientIp: "192.0.2.4", inspectBody: false }),
"a second inspector must retain full CRS blocking after matcher reuse");
secondFullCrs.dispose();

const phase1Bundle = {
  version: 1,
  format: "seclang-source-bundle",
  source: 'SecRule REQUEST_URI "@contains /reject-before-body" "id:1001003,phase:1,deny,status:403"\n',
  files: {},
};
const phase1Rule = await createCrsWaf(phase1Bundle, modules);
const earlyUpload = new Request("https://example.test/reject-before-body", { method: "POST" });
assert.equal(phase1Rule.inspectHeaders({ request: earlyUpload, clientIp: "192.0.2.4" })?.rule?.id,
  "seclang-1001003", "a phase-1 block must be available before body buffering");
phase1Rule.dispose();

const requestBodyBundle = {
  version: 1,
  format: "seclang-source-bundle",
  source: 'SecRule REQUEST_BODY "@contains upload-marker" "id:1001001,phase:3,deny,status:403"\n',
  files: {},
};
const requestBodyRule = await createCrsWaf(requestBodyBundle, modules);
assert.equal(requestBodyRule.stats.responseRequiresRequestBody, true,
  "custom response rules that read request bodies must retain the request context");
const uploadBody = JSON.stringify({ value: "upload-marker" });
const upload = new Request("https://example.test/upload", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: uploadBody,
});
assert.equal(requestBodyRule.inspectHeaders({ request: upload, clientIp: "192.0.2.4" }), null);
assert.equal(requestBodyRule.inspect({
  request: upload,
  bodyText: uploadBody,
  bodyBytes: new TextEncoder().encode(uploadBody),
  clientIp: "192.0.2.4",
}), null);
const responseHit = await requestBodyRule.inspectResponse({ request: upload, response: new Response("ok") });
assert.equal(responseHit?.rule?.id, "seclang-1001001",
  "a response-phase request-body rule must remain executable");
requestBodyRule.dispose();

const requestBodyMacroBundle = {
  version: 1,
  format: "seclang-source-bundle",
  source: "SecRule REQUEST_URI \"@contains /upload\" \"id:1001002,phase:3,pass,nolog,setvar:'tx.marker=%{REQUEST_BODY}'\"\n",
  files: {},
};
const requestBodyMacroRule = await createCrsWaf(requestBodyMacroBundle, modules);
assert.equal(requestBodyMacroRule.stats.responseRequiresRequestBody, true,
  "compiled action macros that read request bodies must retain request context");
requestBodyMacroRule.dispose();

console.log(JSON.stringify({
  fullCrsRequestBodyReleased: !fullCrs.stats.responseRequiresRequestBody,
  fullCrsAttackBlocked: true,
  requestHeadersCheckedBeforeBody: true,
  phase1LargeRequestBlocked: true,
  unusedWasmBackendsStayedCold: true,
  customResponseRequestBodyPreserved: !!responseHit,
  customResponseRequestBodyMacroPreserved: requestBodyMacroRule.stats.responseRequiresRequestBody,
}));
