import bundle from "../rules/seclang-bundle.json" with { type: "json" };
import PCRE2 from "../scr/seclang/vendor/pcre2.wasm";
import INJECTION from "../scr/seclang/vendor/libinjection.wasm";
import { createCrsWaf } from "./crs-engine.js";

let wasmModulesPromise;

async function compiledWasmModules() {
  wasmModulesPromise ??= Promise.all([
    PCRE2 instanceof WebAssembly.Module ? PCRE2 : WebAssembly.compile(PCRE2),
    INJECTION instanceof WebAssembly.Module ? INJECTION : WebAssembly.compile(INJECTION),
  ]);
  return wasmModulesPromise;
}

/** Build the complete shared SecLang/CRS request and response inspector. */
export async function createEdgeCrsInspector(config = {}) {
  const [pcre2Module, injectionModule] = await compiledWasmModules();
  const crs = config.waf?.crs ?? {};
  return createCrsWaf(bundle, {
    pcre2Module,
    injectionModule,
    maxResponseBytes: crs.maxResponseBytes,
    responseTooLarge: crs.responseTooLarge,
    maxRequestBodyBytes: crs.maxRequestBodyBytes,
    allowedRequestContentTypes: crs.allowedRequestContentTypes,
    // The package build verifies the pinned source bundle and its digest.
    bundleVerifiedAtBuild: true,
  });
}
