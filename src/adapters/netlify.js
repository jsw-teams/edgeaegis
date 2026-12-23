import { createEdgeRuntimeAdapter } from "./edge-runtime.js";

const adapter = createEdgeRuntimeAdapter("netlify");

function netlifyEnvironment() {
  try {
    return globalThis.Netlify?.env?.toObject?.() || {};
  } catch {
    return {};
  }
}

export default function handler(request, context) {
  return adapter.fetch(request, netlifyEnvironment(), context);
}

export const getAdaptiveReport = () => adapter.getAdaptiveReport();
