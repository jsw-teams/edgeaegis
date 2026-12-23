const MODULE_NAME = /^[a-z][a-z0-9-]{0,31}$/;

/** Initialize independent firewall modules without letting optional modules crash the runtime. */
export function createModuleRegistry(definitions, onFailure = () => {}) {
  if (!definitions || typeof definitions !== "object" || Array.isArray(definitions))
    throw new TypeError("firewall module definitions must be an object");

  const modules = Object.create(null);
  const states = Object.create(null);
  for (const [name, definition] of Object.entries(definitions)) {
    if (!MODULE_NAME.test(name) || !definition || typeof definition.load !== "function" ||
        !Object.hasOwn(definition, "fallback")) {
      throw new TypeError(`invalid firewall module definition: ${name}`);
    }
    try {
      modules[name] = definition.load();
      states[name] = Object.freeze({ ready: true, critical: definition.critical === true });
    } catch (error) {
      modules[name] = typeof definition.fallback === "function" ? definition.fallback(error) : definition.fallback;
      states[name] = Object.freeze({ ready: false, critical: definition.critical === true });
      try { onFailure(name, error); } catch { /* Diagnostics cannot interrupt module isolation. */ }
    }
  }

  const frozenStates = Object.freeze(states);
  return Object.freeze({
    modules: Object.freeze(modules),
    getStatus() { return frozenStates; },
    getCriticalFailure() {
      for (const [name, state] of Object.entries(frozenStates)) {
        if (state.critical && !state.ready) return name;
      }
      return undefined;
    },
  });
}
