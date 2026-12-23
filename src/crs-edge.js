import bundle from "../rules/seclang-bundle.json";
import PCRE2 from "../scr/seclang/vendor/pcre2.wasm";
import INJECTION from "../scr/seclang/vendor/libinjection.wasm";
import { createCrsWaf } from "./crs-engine.js";

/** Build the full checked-in CRS inspector once when an edge isolate starts. */
export function createEdgeCrsInspector(config) {
  return createCrsWaf(bundle, {
    pcre2Module: PCRE2,
    injectionModule: INJECTION,
    maxResponseBytes: config.waf?.crs?.maxResponseBytes,
    responseTooLarge: config.waf?.crs?.responseTooLarge,
    maxRequestBodyBytes: config.waf?.crs?.maxRequestBodyBytes,
    allowedRequestContentTypes: config.waf?.crs?.allowedRequestContentTypes,
    bundleVerifiedAtBuild: true,
  });
}
