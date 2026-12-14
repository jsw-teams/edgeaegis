import assert from "node:assert/strict";
import { formEntries, utf8Bytes } from "../scr/seclang/bytes.js";

function referenceFormEntries(value, binary = false) {
  if (!value) return [];
  return (binary ? value : utf8Bytes(value))
    .split("&")
    .filter(Boolean)
    .map((part) => {
      const at = part.indexOf("=");
      const decode = (component) =>
        /[%+]/.test(component)
          ? component.replace(
              /%([\da-f]{2})|\+/gi,
              (all, hex) =>
                hex ? String.fromCharCode(Number.parseInt(hex, 16)) : all === "+" ? " " : all,
            )
          : component;
      return [decode(at < 0 ? part : part.slice(0, at)), decode(at < 0 ? "" : part.slice(at + 1))];
    });
}

const samples = new Set([
  "",
  "&&",
  "name",
  "name=",
  "=value",
  "a=1&b=2",
  "&&a=1&&b=%2B+%20&",
  "a=bad%2&b=bad%GG",
  "café=東京",
  "key=ab1_XYZ-".padEnd(10240, "x"),
]);
const alphabet = "abcXYZ019&=%+ \t\r\n-._~你好";
let seed = 0x713bc9;
const random = (max) => {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
  return seed % max;
};
for (let n = 0; n < 10_000; n++) {
  const length = random(512);
  let value = "";
  for (let i = 0; i < length; i++) value += alphabet[random(alphabet.length)];
  samples.add(value);
}

for (const value of samples) {
  for (const binary of [false, true])
    assert.deepEqual(
      formEntries(value, binary),
      referenceFormEntries(value, binary),
      `form entry parsing changed for ${JSON.stringify(value.slice(0, 80))} (binary=${binary})`,
    );
}

console.log(JSON.stringify({ samples: samples.size, binaryAndText: true }));
