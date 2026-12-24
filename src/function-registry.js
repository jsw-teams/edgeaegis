const FUNCTION_NAME = /^[a-z][A-Za-z0-9._-]{0,63}$/;
const projectedEnvironments = new WeakMap();
const lazyFunctionModulePreloaders = new WeakMap();

function pluginUnavailable() {
  return new Response(JSON.stringify({ error: "temporarily_unavailable" }), {
    status: 503,
    headers: { "cache-control": "no-store", "content-type": "application/json" },
  });
}

/**
 * Register a trusted function plugin without loading its module at gateway
 * startup. Only a configured route can invoke one of the returned handlers.
 * Successful module initialization is shared by all handlers in the plugin.
 * Loader and handler failures stay inside that plugin and return a generic 503.
 */
export function createLazyFunctionModules(load, names) {
  if (typeof load !== "function") throw new TypeError("function plugin loader must be a function");
  if (!Array.isArray(names) || names.length === 0 || names.length > 64 ||
      names.some((name) => typeof name !== "string" || !FUNCTION_NAME.test(name)) ||
      new Set(names).size !== names.length) {
    throw new TypeError("function plugin names must be unique valid function names");
  }

  let loaded;
  let pending;
  async function ensureLoaded() {
    if (loaded) return loaded;
    if (!pending) {
      let attempt;
      attempt = Promise.resolve().then(load).then((candidate) => {
        if (!candidate || typeof candidate !== "object" || Array.isArray(candidate))
          throw new TypeError("function plugin loader must return a handler object");
        const validated = Object.create(null);
        for (const exportedName of names) {
          if (!Object.hasOwn(candidate, exportedName) || typeof candidate[exportedName] !== "function")
            throw new TypeError(`function plugin is missing handler: ${exportedName}`);
          validated[exportedName] = candidate[exportedName];
        }
        loaded = Object.freeze(validated);
        return loaded;
      }).catch((error) => {
        if (pending === attempt) pending = undefined;
        throw error;
      });
      pending = attempt;
    }
    return pending;
  }
  const modules = Object.create(null);
  for (const name of names) {
    modules[name] = async (...args) => {
      try {
        await ensureLoaded();
        const response = await loaded[name](...args);
        if (!response || typeof response.status !== "number" || !response.headers)
          return pluginUnavailable();
        return response;
      } catch {
        return pluginUnavailable();
      }
    };
  }
  const registered = Object.freeze(modules);
  lazyFunctionModulePreloaders.set(registered, ensureLoaded);
  return registered;
}

/** Preload module code without invoking handlers; failures remain plugin-local. */
export async function preloadFunctionModules(modules) {
  const preload = lazyFunctionModulePreloaders.get(modules);
  if (!preload) return true;
  try {
    await preload();
    return true;
  } catch {
    return false;
  }
}

/**
 * Build an immutable registry from statically imported, deployment-trusted
 * modules. Routes may select a name at runtime; request data never becomes
 * JavaScript source or a module path.
 */
export function createFunctionRegistry(modules = {}) {
  if (!modules || typeof modules !== "object" || Array.isArray(modules))
    throw new TypeError("function modules must be an object");
  const registry = Object.create(null);
  for (const [name, handler] of Object.entries(modules)) {
    if (!FUNCTION_NAME.test(name) || typeof handler !== "function")
      throw new TypeError(`invalid function module: ${name}`);
    registry[name] = handler;
  }
  return Object.freeze(registry);
}

/** Return a function's explicitly granted platform bindings and capabilities. */
export function createFunctionContext(route, requestContext = {}) {
  const sourceEnv = requestContext.env && typeof requestContext.env === "object"
    ? requestContext.env
    : {};
  let routeEnvironments = projectedEnvironments.get(sourceEnv);
  if (!routeEnvironments) projectedEnvironments.set(sourceEnv, routeEnvironments = new WeakMap());
  let env = routeEnvironments.get(route);
  if (!env) {
    env = Object.create(null);
    for (const name of route.functionBindings || []) {
      try {
        const value = sourceEnv[name];
        if (value !== undefined) env[name] = value;
      } catch {
        // Platform binding getters can be unavailable in a local/test runtime.
      }
    }
    Object.freeze(env);
    routeEnvironments.set(route, env);
  }

  const context = {
    url: requestContext.url,
    clientIp: requestContext.clientIp || "",
    env,
    rayId: requestContext.rayId,
    requestId: requestContext.requestId,
    method: requestContext.method,
    signal: requestContext.signal,
  };
  if (route.functionCapabilities?.includes("waitUntil") &&
      typeof requestContext.executionContext?.waitUntil === "function") {
    const executionContext = Object.freeze({
      waitUntil: requestContext.executionContext.waitUntil.bind(requestContext.executionContext),
    });
    context.ctx = executionContext;
    context.waitUntil = executionContext.waitUntil;
  }
  return Object.freeze(context);
}
