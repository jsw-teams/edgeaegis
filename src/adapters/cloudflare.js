import { createEdgeRuntimeAdapter } from "./edge-runtime.js";

const adapter = createEdgeRuntimeAdapter("cloudflare");

export default Object.freeze({
  fetch(request, env, ctx) {
    return adapter.fetch(request, env, ctx);
  },
});

export const getAdaptiveReport = () => adapter.getAdaptiveReport();
