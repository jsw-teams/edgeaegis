import { createInjectionDetectorsSync } from "../scr/seclang/libinjection.js";
import { requestFeatureFamilies } from "./request-features.js";

/**
 * Shared edge WAF profile: run bounded feature extraction first, then block only
 * confirmed CRS detector matches or high-confidence signatures. The full CRS
 * compiler remains available to local/server callers, but is not constructed
 * for high-QPS edge isolates.
 */
export function createCrsFeatureInspector({ injectionModule } = {}) {
  if (!(injectionModule instanceof WebAssembly.Module))
    throw new TypeError("The edge CRS feature inspector requires a compiled libinjection module");

  let detectors;
  const encoder = new TextEncoder();
  const injection = (text, { sqli = true, xss = true } = {}) => {
    detectors ??= createInjectionDetectorsSync(injectionModule);
    return {
      sqli: sqli ? detectors.sqli(text) : { matched: false, fingerprint: "" },
      xss: xss ? detectors.xss(text) : false,
    };
  };

  const toHit = (profile) => {
    const signal = profile.hits[0];
    if (!signal) return null;
    return {
      rule: { id: signal.id, family: signal.family, ...(signal.crsRuleId ? { crsRuleId: signal.crsRuleId } : {}) },
      target: "request",
      status: 403,
      partial: true,
    };
  };

  return Object.freeze({
    stats: Object.freeze({
      responseRequiresRequestBody: false,
      inspectionTier: "selected-crs-signals",
    }),
    inspectHeaders({ request }) {
      if (!(request instanceof Request)) throw new TypeError("CRS feature inspection requires a Request");
      return toHit(requestFeatureFamilies(request, undefined, injection, true));
    },
    inspect({ request, bodyBytes, bodyText, featureProfile }) {
      if (!(request instanceof Request)) throw new TypeError("CRS feature inspection requires a Request");
      if (featureProfile && Array.isArray(featureProfile.hits)) return toHit(featureProfile);
      const bytes = bodyBytes ?? (typeof bodyText === "string" && bodyText ? encoder.encode(bodyText) : undefined);
      return toHit(requestFeatureFamilies(request, bytes, injection, true));
    },
    inspectInjectionText: injection,
    async inspectResponse() {
      return null;
    },
    dispose() {
      detectors?.reset?.();
      detectors = undefined;
    },
  });
}
