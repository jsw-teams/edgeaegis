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
const bindings = new Map();
for (const rootRule of compiled.instructions) {
  for (let rule = rootRule; rule?.type === "rule"; rule = rule.next) {
    const fastRegexes = [rule.operator?.fastRegex, ...(rule.selectors ?? []).map((selector) => selector.keyFastRegex)];
    for (const fastRegex of fastRegexes) {
      if (!fastRegex?.requiredLiteralIds?.length || typeof fastRegex.planSource !== "string") continue;
      bindings.set(fastRegex.planSource, {
        ids: [...fastRegex.requiredLiteralIds],
        ...(fastRegex.requiredLiteralGroupIds
          ? { groupIds: fastRegex.requiredLiteralGroupIds.map((ids) => [...ids]) }
          : {}),
        ...(fastRegex.requiredLiteralAlternativeIds
          ? { alternativeIds: fastRegex.requiredLiteralAlternativeIds.map((branch) =>
            branch.map((ids) => [...ids])) }
          : {}),
      });
    }
  }
}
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
const bindingBytes = Buffer.from(JSON.stringify([...bindings]));
const compressedBindings = gzipSync(bindingBytes, { level: 9, mtime: 0 });
assert.deepEqual(Buffer.from(gunzipSync(compressedBindings)), bindingBytes,
  "Compressed literal binding metadata changed during its round-trip");
const encodedBindings = Buffer.from(compressedBindings).toString("base64");
const matcherProgram = [
  `const encodedMatcher = ${JSON.stringify(encodedMatcher)};`,
  "let cachedMatcherBuffer: ArrayBuffer | undefined;",
  "function loadMatcherBuffer() {",
  "  if (!cachedMatcherBuffer) {",
  "    const bytes = gunzipSync(Uint8Array.from(atob(encodedMatcher), (c) => c.charCodeAt(0)));",
  "    if (bytes.byteOffset !== 0 || bytes.byteLength !== bytes.buffer.byteLength) throw new Error(\"Invalid static literal matcher buffer\");",
  "    cachedMatcherBuffer = bytes.buffer as ArrayBuffer;",
  "  }",
  "  return cachedMatcherBuffer as ArrayBuffer;",
  "}",
  `const encodedBindings = ${JSON.stringify(encodedBindings)};`,
  "let cachedLiteralBindings: Map<string, RequiredLiteralMatcherBinding> | undefined;",
  "function loadLiteralBindings() {",
  "  if (!cachedLiteralBindings) {",
  "    const bytes = gunzipSync(Uint8Array.from(atob(encodedBindings), (c) => c.charCodeAt(0)));",
  "    cachedLiteralBindings = new Map(JSON.parse(new TextDecoder(\"utf-8\", { fatal: true }).decode(bytes)));",
  "  }",
  "  return cachedLiteralBindings;",
  "}",
  `export const literalPrefilterBundleDigest = ${JSON.stringify(bundle.integrity.digest)};`,
  "export const literalPrefilterMatcherPlan: RequiredLiteralMatcherPlan = {",
  `  terms: ${JSON.stringify(matcher.plan.terms)},`,
  `  stateCount: ${matcher.plan.stateCount},`,
  `  get edgeOffsets() { return new Uint32Array(loadMatcherBuffer(), ${edgeOffsetsByteOffset}, ${matcher.plan.edgeOffsets.length}); },`,
  `  get edgeChars() { return new Uint8Array(loadMatcherBuffer(), ${edgeCharsByteOffset}, ${matcher.plan.edgeChars.length}); },`,
  `  get edgeTargets() { return new Uint16Array(loadMatcherBuffer(), ${edgeTargetsByteOffset}, ${matcher.plan.edgeTargets.length}); },`,
  `  get failures() { return new Uint16Array(loadMatcherBuffer(), ${failuresByteOffset}, ${matcher.plan.failures.length}); },`,
  `  get outputOffsets() { return new Uint32Array(loadMatcherBuffer(), ${outputOffsetsByteOffset}, ${matcher.plan.outputOffsets.length}); },`,
  `  get outputIds() { return new Uint32Array(loadMatcherBuffer(), ${outputIdsByteOffset}, ${matcher.plan.outputIds.length}); },`,
  "  get bindings() { return loadLiteralBindings(); },",
  "};",
].join("\n");
compiled.dispose();
const generated = "// Generated by tools/build-crs-prefilter-plans.mjs; do not edit.\n"
  + "export const literalPrefilterPlanVersion: number = " + PREFILTER_PLAN_VERSION + ";\n"
  + "import type { RequiredLiteralMatcherBinding, RequiredLiteralMatcherPlan } from \"./literal-search.js\";\n"
  + "import { gunzipSync } from \"../../src/vendor/fflate-0.8.2.browser.js\";\n";
const staticMatcherExports = matcherProgram + "\n";
const completeGenerated = generated + staticMatcherExports;
if (process.argv.includes("--check")) {
  assert.equal((await readFile(sidecar,"utf8")).replaceAll("\r\n","\n"), completeGenerated, "Static prefilter plans differ from the full manifest planner");
  for (const operand of rawOperands) {
    assert.deepEqual(readFastRegexPreparedLiteralPlan(operand), describeFastRegexRequiredLiteralPlan(operand)?.plan);
  }
} else await writeFile(sidecar, completeGenerated, "utf8");
console.log(JSON.stringify({ manifestStatements: bundle.ast.length, staticOperators: rawOperands.size,
  plans: plans.size, matcherTerms: matcher.termCount, matcherStates: matcher.stateCount,
  matcherRawBytes: serializedMatcher.length, matcherGzipBytes: compressedMatcher.length,
  bindingRawBytes: bindingBytes.length, bindingGzipBytes: compressedBindings.length,
  verified: process.argv.includes("--check") }));
