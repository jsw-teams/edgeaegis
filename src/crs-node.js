import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createCrsWaf } from "./crs-engine.js";

const defaultRules = fileURLToPath(new URL("../rules/seclang-bundle.json", import.meta.url));
const wasmDirectory = new URL("../scr/seclang/vendor/", import.meta.url);

/** Load the checked in, fully validated rule bundle and WASM backends for Node/VPS use. */
export async function createCrsWafFromFiles({
  bundlePath = defaultRules,
  maxResponseBytes,
  responseTooLarge,
  maxRequestBodyBytes,
  allowedRequestContentTypes,
} = {}) {
  const path = resolve(bundlePath);
  const bundle = JSON.parse(await readFile(path, "utf8"));
  const [pcre2Module, injectionModule] = await Promise.all([
    readFile(new URL("pcre2.wasm", wasmDirectory)),
    readFile(new URL("libinjection.wasm", wasmDirectory)),
  ]);
  return createCrsWaf(bundle, {
    pcre2Module,
    injectionModule,
    maxResponseBytes,
    responseTooLarge,
    maxRequestBodyBytes,
    allowedRequestContentTypes,
  });
}
