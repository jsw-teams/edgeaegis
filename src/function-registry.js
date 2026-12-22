const FUNCTION_NAME = /^[a-z][A-Za-z0-9._-]{0,63}$/;
const projectedEnvironments = new WeakMap();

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
