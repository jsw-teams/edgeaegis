import { createEdgeRuntimeAdapter } from "./edge-runtime.js";

const adapter = createEdgeRuntimeAdapter("edgeone");
export default adapter;

// EdgeOne Makers Pages routes call onRequest with a platform EventContext.
// The same handler also remains usable as a Fetch module through the default.
export function onRequest(context) {
  return adapter.fetch(context.request, context.env || {}, context);
}

export const getAdaptiveReport = () => adapter.getAdaptiveReport();
