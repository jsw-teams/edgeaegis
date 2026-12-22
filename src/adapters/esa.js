import { createEdgeRuntimeAdapter } from "./edge-runtime.js";

const adapter = createEdgeRuntimeAdapter("esa");

// ESA's module signature is fetch(request, context, env); keep the shared
// runtime contract identical by normalizing the platform arguments here.
export default Object.freeze({
  fetch(request, context, env) {
    return adapter.fetch(request, env, context);
  },
});
export const getAdaptiveReport = () => adapter.getAdaptiveReport();
