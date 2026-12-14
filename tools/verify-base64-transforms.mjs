import assert from "node:assert/strict";
import { transformations } from "../scr/seclang/transforms.js";

const samples = new Set([
  "",
  "YQ==",
  "YWI=",
  "YWJj",
  "YQ",
  "YWI",
  "YQ= ",
  "YQ===",
  "=YQ=",
  "Y Q = =",
  "note=ab1_XYZ-",
  "\v",
  "你好",
]);
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_- \t\n\f\r\v!你好";
let seed = 0x59a7c3;
const random = (max) => {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
  return seed % max;
};
for (let n = 0; n < 10_000; n++) {
  const length = random(384);
  let value = "";
  for (let i = 0; i < length; i++) value += alphabet[random(alphabet.length)];
  samples.add(value);
}
for (const length of [256, 1024, 10_240]) {
  let value = "";
  for (let i = 0; i < length; i++) value += String.fromCharCode((i * 73 + 19) & 0xff);
  const encoded = btoa(value);
  samples.add(encoded);
  samples.add(encoded.replace(/.{64}/g, "$&\n"));
  samples.add(`${encoded}!`);
  samples.add(`note=${encoded}`);
}
samples.add("note=" + "ab1_XYZ-".repeat(1280).slice(0, 10235));

function atobResult(value) {
  try {
    return atob(value);
  } catch {
    return value;
  }
}

function atobExtResult(value) {
  const normalized = value.replace(/[^\da-z+/=]/gi, "");
  try {
    return atob(normalized);
  } catch {
    return value;
  }
}

for (const value of samples) {
  assert.equal(
    transformations.base64decode(value),
    atobResult(value),
    `base64decode changed behavior for ${JSON.stringify(value.slice(0, 80))}`,
  );
  assert.equal(
    transformations.base64decodeext(value),
    atobExtResult(value),
    `base64decodeext changed behavior for ${JSON.stringify(value.slice(0, 80))}`,
  );
}

console.log(JSON.stringify({ samples: samples.size, standardAndExtended: true }));
