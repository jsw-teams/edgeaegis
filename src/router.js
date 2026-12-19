/**
 * 高性能 O(1) 精确路由 + 最长前缀路由器
 * 支持格式：
 * - "/health" (任意 Host 精确匹配)
 * - "/api/*" (任意 Host 前缀匹配)
 * - "api.example.com/v1/*" (指定 Host 前缀匹配)
 */
export function createRouter(routes = []) {
  const exactMap = new Map();
  const prefixList = [];

  for (const raw of routes) {
    if (!raw || !raw.pattern || !raw.target) {
      throw new Error(`Invalid route definition: ${JSON.stringify(raw)}`);
    }
    if (raw.maxBodyBytes !== undefined &&
        (!Number.isSafeInteger(raw.maxBodyBytes) || raw.maxBodyBytes < 1 || raw.maxBodyBytes > 1024 * 1024 * 1024)) {
      throw new RangeError("route.maxBodyBytes must be an integer from 1 to 1073741824");
    }

    if (raw.adaptiveId !== undefined && (typeof raw.adaptiveId !== "string" ||
        !/^[a-z][a-z0-9._-]{0,63}$/.test(raw.adaptiveId))) {
      throw new TypeError("route.adaptiveId must be a configured lowercase identifier");
    }

    let host = "";
    let pathPattern = raw.pattern.trim();
    if (!pathPattern.startsWith("/")) {
      const slashIdx = pathPattern.indexOf("/");
      if (slashIdx === -1) {
        host = pathPattern.toLowerCase();
        pathPattern = "/*";
      } else {
        host = pathPattern.slice(0, slashIdx).toLowerCase();
        pathPattern = pathPattern.slice(slashIdx);
      }
    }

    const methods = new Set((raw.methods || ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]).map((m) => m.toUpperCase()));
    const isPrefix = pathPattern.endsWith("*");
    const prefix = isPrefix ? pathPattern.slice(0, -1) : pathPattern;

    const compiled = {
      host,
      prefix,
      isPrefix,
      target: raw.target,
      adaptiveId: raw.adaptiveId,
      methods,
      preserveHost: Boolean(raw.preserveHost),
      stripPrefix: Boolean(raw.stripPrefix),
      bodyInspection: raw.bodyInspection === "passthrough" ? "passthrough" : "inspect",
      maxBodyBytes: raw.maxBodyBytes,
      timeoutMs: raw.timeoutMs
    };

    if (isPrefix) {
      prefixList.push(compiled);
    } else {
      exactMap.set(`${host}\0${prefix}`, compiled);
    }
  }

  // 最长前缀优先，指定 Host 优先于通配 Host
  prefixList.sort((a, b) => {
    if (b.prefix.length !== a.prefix.length) return b.prefix.length - a.prefix.length;
    return (b.host ? 1 : 0) - (a.host ? 1 : 0);
  });

  return {
    match(hostname, pathname) {
      const lowerHost = (hostname || "").toLowerCase();

      // 1. O(1) 精确匹配（先查带 Host，再查通配 Host）
      const exactHost = exactMap.get(`${lowerHost}\0${pathname}`);
      if (exactHost) return exactHost;
      const exactAny = exactMap.get(`\0${pathname}`);
      if (exactAny) return exactAny;

      // 2. 最长前缀匹配
      for (let i = 0; i < prefixList.length; i++) {
        const route = prefixList[i];
        if (route.host && route.host !== lowerHost) continue;
        if (pathname.startsWith(route.prefix)) return route;
      }

      return null;
    }
  };
}
