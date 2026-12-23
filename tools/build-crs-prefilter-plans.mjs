import assert from "node:assert/strict";
import { gzipSync, gunzipSync } from "../src/vendor/fflate-0.8.2.browser.js";
import { readFile, writeFile } from "node:fs/promises";
import { compileSecLang } from "./.build/scr/seclang/index.js";
import { PREFILTER_PLAN_VERSION, describeFastRegexRequiredLiteralPlan, readFastRegexPreparedLiteralPlan } from "./.build/scr/seclang/regex-fast.js";

const root = new URL("../", import.meta.url);
const bundle = JSON.parse(await readFile(new URL("rules/seclang-bundle.json", root), "utf8"));
assert.equal(bundle.format, "seclang-source-bundle");
assert(Array.isArray(bundle.ast));
const sidecar = new URL("scr/seclang/prefilter-plans.ts", root);
const rawOperands = new Set();
const plans = new Map();
for (const statement of bundle.ast) {
  if (statement.directive !== "SecRule") continue;
  const text = statement.args[1];
  if (typeof text !== "string") continue;
  const raw = text.startsWith("!") ? text.slice(1) : text;
  const match = /^@([A-Za-z][A-Za-z0-9]*)(?:\s+([\s\S]*))?$/.exec(raw);
  if (raw.startsWith("@") && !match) continue;
  if (match && match[1].toLowerCase() !== "rx") continue;
  const operand = match ? match[2] ?? "" : raw;
  if (operand.includes("%{")) continue;
  rawOperands.add(operand);
  const entry = describeFastRegexRequiredLiteralPlan(operand);
  if (entry) plans.set(entry.source, entry.plan);
}
const rows = [...plans].sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0);
// A gzip/base64 payload keeps the plan compact and avoids parsing a 1.6 MB
// generated JavaScript literal during cold start. The build verifies the exact
// serialized plan before emitting the runtime decoder.
const serializedRows = Buffer.from(JSON.stringify(rows), "utf8");
const compressedRows = gzipSync(serializedRows, { level: 9, mtime: 0 });
assert.deepEqual(Buffer.from(gunzipSync(compressedRows)), serializedRows, "Static prefilter plan gzip round-trip changed the data");
const encodedRows = Buffer.from(compressedRows).toString("base64");

const compiled = compileSecLang(bundle.source, {
  strict: true,
  lazyRegex: true,
  files: bundle.files,
  precompiledStatements: bundle.ast,
  regexBackend: { compile() { throw new Error("Build-time literal planning must not compile PCRE2"); } },
  detectors: { sqli: () => ({ matched: false, fingerprint: "" }), xss: () => false },
});
const matcher = compiled.requiredLiteralMatcher;
if (!matcher?.plan || bundle.integrity?.algorithm !== "sha256" || !/^[a-f0-9]{64}$/.test(bundle.integrity.digest || ""))
  throw new Error("Full CRS bundle has no build-verified literal matcher plan");
const matcherParts = [];
let matcherByteOffset = 0;
const appendMatcherBytes = (bytes, alignment) => {
  const padding = (alignment - matcherByteOffset % alignment) % alignment;
  if (padding) {
    matcherParts.push(Buffer.alloc(padding));
    matcherByteOffset += padding;
  }
  const offset = matcherByteOffset;
  matcherParts.push(bytes);
  matcherByteOffset += bytes.byteLength;
  return offset;
};
const typedBytes = (array) => Buffer.from(array.buffer, array.byteOffset, array.byteLength);
const edgeOffsetsByteOffset = appendMatcherBytes(typedBytes(matcher.plan.edgeOffsets), 4);
const edgeCharsByteOffset = appendMatcherBytes(typedBytes(matcher.plan.edgeChars), 1);
const edgeTargetsByteOffset = appendMatcherBytes(typedBytes(matcher.plan.edgeTargets), 2);
const failuresByteOffset = appendMatcherBytes(typedBytes(matcher.plan.failures), 2);
const outputOffsetBytes = typedBytes(matcher.plan.outputOffsets);
const outputOffsetsByteOffset = appendMatcherBytes(outputOffsetBytes, 4);
const outputIdBytes = typedBytes(matcher.plan.outputIds);
const outputIdsByteOffset = appendMatcherBytes(outputIdBytes, 4);
const serializedMatcher = Buffer.concat(matcherParts, matcherByteOffset);
const compressedMatcher = gzipSync(serializedMatcher, { level: 9, mtime: 0 });
assert.deepEqual(Buffer.from(gunzipSync(compressedMatcher)), serializedMatcher,
  "Static literal matcher gzip round-trip changed the automaton");
const encodedMatcher = Buffer.from(compressedMatcher).toString("base64");
const matcherProgram = [
  `const encodedMatcher = ${JSON.stringify(encodedMatcher)};`,
  "const matcherBytes = gunzipSync(Uint8Array.from(atob(encodedMatcher), (c) => c.charCodeAt(0)));",
  "if (matcherBytes.byteOffset !== 0 || matcherBytes.byteLength !== matcherBytes.buffer.byteLength) throw new Error(\"Invalid static literal matcher buffer\");",
  "const matcherBuffer = matcherBytes.buffer;",
  `export const literalPrefilterBundleDigest = ${JSON.stringify(bundle.integrity.digest)};`,
  "export const literalPrefilterMatcherPlan: RequiredLiteralMatcherPlan = {",
  `  terms: ${JSON.stringify(matcher.plan.terms)},`,
  `  stateCount: ${matcher.plan.stateCount},`,
  `  edgeOffsets: new Uint32Array(matcherBuffer, ${edgeOffsetsByteOffset}, ${matcher.plan.edgeOffsets.length}),`,
  `  edgeChars: new Uint8Array(matcherBuffer, ${edgeCharsByteOffset}, ${matcher.plan.edgeChars.length}),`,
  `  edgeTargets: new Uint16Array(matcherBuffer, ${edgeTargetsByteOffset}, ${matcher.plan.edgeTargets.length}),`,
  `  failures: new Uint16Array(matcherBuffer, ${failuresByteOffset}, ${matcher.plan.failures.length}),`,
  `  outputOffsets: new Uint32Array(matcherBuffer, ${outputOffsetsByteOffset}, ${matcher.plan.outputOffsets.length}),`,
  `  outputIds: new Uint32Array(matcherBuffer, ${outputIdsByteOffset}, ${matcher.plan.outputIds.length}),`,
  `  bindings: new Map(${JSON.stringify([...matcher.plan.bindings])}),`,
  "};",
].join("\n");
compiled.dispose();
const generated = "// Generated by tools/build-crs-prefilter-plans.mjs; do not edit.\n"
  + "export const literalPrefilterPlanVersion: number = " + PREFILTER_PLAN_VERSION + ";\n"
  + "import type { RequiredLiteralMatcherPlan } from \"./literal-search.js\";\n"
  + "import { gunzipSync } from \"../../src/vendor/fflate-0.8.2.browser.js\";\n"
  + "const encodedRows = " + JSON.stringify(encodedRows) + ";\n"
  + "export const literalPrefilterEntries: readonly (readonly [string, unknown])[] = JSON.parse(\n"
  + "  new TextDecoder().decode(gunzipSync(Uint8Array.from(atob(encodedRows), (c) => c.charCodeAt(0))))\n"
  + ");\n";
const staticMatcherExports = matcherProgram + "\n";
const completeGenerated = generated + staticMatcherExports;
if (process.argv.includes("--check")) {
  assert.equal((await readFile(sidecar,"utf8")).replaceAll("\r\n","\n"), completeGenerated, "Static prefilter plans differ from the full manifest planner");
  for (const operand of rawOperands) {
    assert.deepEqual(readFastRegexPreparedLiteralPlan(operand), describeFastRegexRequiredLiteralPlan(operand)?.plan);
  }
  assert.equal(readFastRegexPreparedLiteralPlan("(?:Notebook|Pencil)"), undefined);
} else await writeFile(sidecar, completeGenerated, "utf8");
console.log(JSON.stringify({ manifestStatements: bundle.ast.length, staticOperators: rawOperands.size,
  plans: plans.size, matcherTerms: matcher.termCount, matcherStates: matcher.stateCount,
  prefilterJsonBytes: serializedRows.length, prefilterGzipBytes: compressedRows.length,
  matcherRawBytes: serializedMatcher.length, matcherGzipBytes: compressedMatcher.length,
  verified: process.argv.includes("--check") }));
