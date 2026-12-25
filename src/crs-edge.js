import INJECTION from "../scr/seclang/vendor/libinjection.wasm";
import { createCrsFeatureInspector } from "./crs-feature-engine.js";

/** Build the shared lightweight CRS feature inspector for every cloud runtime. */
export async function createEdgeCrsInspector() {
  const injectionModule = INJECTION instanceof WebAssembly.Module
    ? INJECTION
    : await WebAssembly.compile(INJECTION);
  return createCrsFeatureInspector({ injectionModule });
}
