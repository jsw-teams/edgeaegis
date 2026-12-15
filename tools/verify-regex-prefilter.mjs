import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { loadSecLangBackends } from "../scr/seclang/node.js";
import { compileFastRegex } from "../scr/seclang/regex-fast.js";

const patterns = [
  {
    source: "(?i)^.*(?<!foo)error$",
    values: ["error", "xerror", "fooerror", "xfooerror", "danger", "notice ERROR"],
  },
  {
    source: "(?i)^(?<!blocked)(?:alpha|beta)[a-z]*token$",
    values: ["alphatoken", "betatoken", "alphaxxtoken", "blockedalphatoken", "gammatoken", "token"],
  },
  {
    source: "(?i)^(?:select|union)[\\s_-]+(?:delete|drop)$",
    values: ["select delete", "union_drop", "select-drop", "delete select", "select", "union"],
  },
];

const { regexBackend } = await loadSecLangBackends();
const bundle = JSON.parse(await readFile(new URL("../rules/seclang-bundle.json", import.meta.url), "utf8"));
const corpus = new Set(patterns.flatMap(({ values }) => values));
for (let n = 0; n < 2_000; n++) {
  let value = "";
  const length = (n * 37) % 96;
  for (let i = 0; i < length; i++) {
    let code = 32 + ((n * 31 + i * 17) % 95);
    if (code === 92 || code === 93) code = 65 + (code % 26);
    value += String.fromCharCode(code);
  }
  corpus.add(value);
}

let genericWitnessVerified = false;
for (const { source, values } of patterns) {
  // A no-op group changes the pattern text as CRS revisions commonly do while
  // preserving the expression's matches and preventing exact-fingerprint use.
  const updated = `${source}(?:)`;
  const regex = regexBackend.compile(updated);
  const fast = compileFastRegex(updated);
  assert.ok(fast, `expected a safe fast path for updated pattern: ${updated}`);
  if (source.includes("(?<!")) {
    assert.equal(fast.test("plain text without a witness"), false);
    genericWitnessVerified = true;
  }
  for (const value of corpus) {
    const actual = regex.test(value);
    if (fast.test(value) === false)
      assert.equal(actual, false, `fast prefilter hid a PCRE2 match for ${JSON.stringify(value)} in ${updated}`);
  }
  // Unsupported byte encodings fail open so PCRE2 remains authoritative.
  if (source.includes("(?<!")) assert.equal(fast.test("Āerror"), undefined);
  regex.destroy?.();
}
const recentPcreQuantifier = "(?i)^select{,4}$";
const quantifierRegex = regexBackend.compile(recentPcreQuantifier);
assert.equal(quantifierRegex.test("selec"), true, "PCRE2 {,n} syntax must stay authoritative");
const quantifierFast = compileFastRegex(recentPcreQuantifier);
assert.ok(quantifierFast, "a safe required prefix may filter unsupported quantifier syntax");
for (const value of ["selec", "select", "selectttt", "shelf"])
  if (quantifierFast.test(value) === false)
    assert.equal(quantifierRegex.test(value), false, `prefix witness hid PCRE2 {,n} behavior for ${value}`);
assert.notEqual(quantifierFast.test("selec"), false, "unsupported quantifier match must stay on PCRE2");
quantifierRegex.destroy?.();
assert.ok(genericWitnessVerified, "expected the update-safe literal witness path to run");

for (const { id, matches, misses } of [
  { id: "921200", matches: [")(a=b", ") (uid=*)"], misses: ["a".repeat(1024 * 1024), "plain text without delimiters"] },
  { id: "921130", matches: ["http/1.1", "<html>", "<META charset=utf-8>"], misses: ["a".repeat(1024 * 1024), "plain response text"] },
]) {
  const statement = bundle.ast.find((entry) => entry.args?.[2]?.includes(`id:${id},`));
  assert.ok(statement, `full CRS rule ${id} must be present in the verification corpus`);
  const source = statement.args[1].slice(4);
  const regex = regexBackend.compile(source);
  const fast = compileFastRegex(source);
  assert.ok(fast, `rule ${id} must have a conservative long-input prefilter`);
  for (const value of [...matches, ...misses]) {
    const actual = regex.test(value);
    if (fast.test(value) === false)
      assert.equal(actual, false, `rule ${id} prefilter hid a PCRE2 match for ${JSON.stringify(value.slice(0, 80))}`);
    if (matches.includes(value)) {
      assert.equal(actual, true, `rule ${id} positive witness stopped matching`);
      assert.notEqual(fast.test(value), false, `rule ${id} fast path hid a positive witness`);
    }
  }
  regex.destroy?.();
}

let targetedRulesVerified = 0;
for (const { id, matches, misses } of [
  { id: "932175", matches: ["alias foo=bar", "alias ls=ls"], misses: ["ALIAS ls=ls", "plain text", "data0", "bash"] },
  { id: "941200", matches: ["<vmlframe src=x>", "<:VMLFRAME   SRC =x>"], misses: ["plain text", "<iframe src=x>"] },
  { id: "941260", matches: ["<META charset=utf-8>", "<meta/ charset =utf-8>"], misses: ["plain text", "<title>charset=utf-8</title>"] },
  { id: "942160", matches: ["sleep(5)", "BENCHMARK(1,2)"], misses: ["sleep", "benchmark(1)"] },
]) {
  const statement = bundle.ast.find((entry) => entry.args?.[2]?.includes(`id:${id},`));
  assert.ok(statement, `full CRS rule ${id} must be present in the verification corpus`);
  const source = statement.args[1].slice(4);
  const regex = regexBackend.compile(source);
  const fast = compileFastRegex(source);
  assert.ok(fast, `rule ${id} must have a conservative prefilter`);
  assert.ok(fast.requiredLiterals?.length || fast.requiredLiteralGroups?.length, `rule ${id} must derive required literal witnesses`);
  if (id === "932175") {
    const groups = fast.requiredLiteralGroups ?? [];
    assert.ok(groups.length >= 6, "rule 932175 should retain each independent mandatory literal group");
    for (const token of ["a", "l", "i", "s", "="])
      assert.ok(groups.some((group) => group.includes(token)), `rule 932175 lost mandatory literal ${token}`);
  }
  for (const value of [...corpus, ...matches, ...misses]) {
    const actual = regex.test(value);
    if (fast.test(value) === false)
      assert.equal(actual, false, `rule ${id} scoped-flag prefilter hid a match for ${JSON.stringify(value.slice(0, 80))}`);
  }
  for (const value of matches) {
    assert.equal(regex.test(value), true, `rule ${id} scoped-flag positive sample must match`);
    assert.notEqual(fast.test(value), false, `rule ${id} scoped-flag prefilter hid a positive sample`);
  }
  regex.destroy?.();
  targetedRulesVerified++;
}

for (const { source, matches, nonMatches } of [
  {
    source: String.raw`(?i)^\|(?<capture>abc)`,
    matches: ["|abc", "|ABC"],
    nonMatches: ["plain text", "abc", "x|abc"],
  },
  {
    source: String.raw`(?i)^foo?bar(?<capture>baz)`,
    matches: ["fobarbaz", "foobarbaz"],
    nonMatches: ["fbarbaz", "fbaz", "other"],
  },
]) {
  const regex = regexBackend.compile(source);
  const fast = compileFastRegex(source);
  assert.ok(fast, `expected a safe prefix witness for ${source}`);
  for (const value of [...matches, ...nonMatches]) {
    if (fast.test(value) === false)
      assert.equal(regex.test(value), false, `prefix witness hid a match for ${JSON.stringify(value)} in ${source}`);
  }
  for (const value of matches) {
    assert.equal(regex.test(value), true, `prefix witness case must match PCRE2: ${source}`);
    assert.notEqual(fast.test(value), false, `prefix witness hid a known match: ${source}`);
  }
  regex.destroy?.();
}

const topLevelAlternate = String.raw`(?i)^foo|bar(?<capture>baz)`;
assert.equal(
  compileFastRegex(topLevelAlternate),
  undefined,
  "a prefix from one top-level alternative must not filter the other alternative",
);
const alternateAfterAssertion = String.raw`(?i)^foo(?=bar)|bar(?<capture>baz)`;
assert.equal(
  compileFastRegex(alternateAfterAssertion),
  undefined,
  "a prefix before an assertion must not filter a later top-level alternative",
);

const unsupportedClass = compileFastRegex("(?i)^[[:alpha:]foo]bar$");
assert.equal(unsupportedClass, undefined, "ambiguous POSIX classes must fail open to PCRE2");
regexBackend.reset?.();
console.log(JSON.stringify({ patterns: patterns.length, candidatesPerPattern: corpus.size, updatedTextVariants: true, genericWitnessVerified, targetedRulesVerified }));
