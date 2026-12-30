import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"]);

function tokenize(source) {
  if (typeof source !== "string" || source.length > 1_048_576) throw new TypeError("config must be a string under 1 MiB");
  const tokens = [];
  let index = 0;
  let line = 1;
  while (index < source.length) {
    const char = source[index];
    if (char === "\n") { line += 1; index += 1; continue; }
    if (/\s/.test(char)) { index += 1; continue; }
    if (char === "#") {
      while (index < source.length && source[index] !== "\n") index += 1;
      continue;
    }
    if ("{};".includes(char)) { tokens.push({ value: char, line }); index += 1; continue; }
    if (char === "\"" || char === "'") {
      const quote = char;
      const tokenLine = line;
      index += 1;
      let value = "";
      let closed = false;
      while (index < source.length) {
        const next = source[index++];
        if (next === "\n") line += 1;
        if (next === quote) { closed = true; break; }
        if (next === "\\" && index < source.length) {
          const escaped = source[index++];
          if (escaped === "\n") line += 1;
          value += escaped === "n" ? "\n" : escaped === "r" ? "\r" : escaped;
        } else value += next;
      }
      if (!closed) throw new SyntaxError(`line ${tokenLine}: unterminated quoted value`);
      tokens.push({ value, line: tokenLine });
      continue;
    }
    const tokenLine = line;
    const start = index;
    while (index < source.length && !/\s/.test(source[index]) && !"{};#\"'".includes(source[index])) index += 1;
    if (start === index) throw new SyntaxError(`line ${line}: invalid character`);
    tokens.push({ value: source.slice(start, index), line: tokenLine });
  }
  return tokens;
}

function parseBlock(tokens, start = 0, nested = false) {
  const directives = [];
  let index = start;
  while (index < tokens.length) {
    if (tokens[index].value === "}") {
      if (!nested) throw new SyntaxError(`line ${tokens[index].line}: unexpected }`);
      return { directives, next: index + 1 };
    }
    const name = tokens[index++];
    if (["{", ";"].includes(name.value)) throw new SyntaxError(`line ${name.line}: expected directive name`);
    const args = [];
    while (index < tokens.length && ![";", "{" , "}"].includes(tokens[index].value)) args.push(tokens[index++]);
    if (index >= tokens.length || tokens[index].value === "}") throw new SyntaxError(`line ${name.line}: missing ; or block`);
    if (tokens[index].value === ";") {
      directives.push({ name: name.value, args, line: name.line });
      index += 1;
    } else {
      index += 1;
      const child = parseBlock(tokens, index, true);
      directives.push({ name: name.value, args, children: child.directives, line: name.line });
      index = child.next;
    }
  }
  if (nested) throw new SyntaxError("unexpected end of file inside a block");
  return { directives, next: index };
}

function fail(directive, message) {
  throw new SyntaxError(`line ${directive.line}: ${message}`);
}

function one(directives, name, { required = false } = {}) {
  const matches = directives.filter((directive) => directive.name === name);
  if (matches.length > 1) fail(matches[1], `${name} may appear only once here`);
  if (required && matches.length === 0) throw new SyntaxError(`missing ${name}`);
  return matches[0];
}

function values(directive, count, message) {
  if (!directive || directive.args.length !== count || directive.children) fail(directive || { line: 1 }, message);
  return directive.args.map((item) => item.value);
}

function parseBoolean(directive, fallback) {
  if (!directive) return fallback;
  const [value] = values(directive, 1, `${directive.name} expects on or off`);
  if (value === "on") return true;
  if (value === "off") return false;
  fail(directive, `${directive.name} expects on or off`);
}

function parseDuration(value, directive) {
  const match = /^(\d{1,7})(ms|s|m|h)?$/.exec(value);
  if (!match) fail(directive, "invalid timeout duration");
  const scale = { ms: 1, s: 1000, m: 60_000, h: 3_600_000 }[match[2] || "s"];
  const milliseconds = Number(match[1]) * scale;
  if (!Number.isSafeInteger(milliseconds) || milliseconds < 1 || milliseconds > 1_800_000)
    fail(directive, "timeout must be between 1 ms and 30 minutes");
  return milliseconds;
}

function parseBytes(value, directive) {
  const match = /^(\d{1,10})(k|m|g)?$/i.exec(value);
  if (!match) fail(directive, "invalid client_max_body_size");
  const scale = { k: 1024, m: 1024 ** 2, g: 1024 ** 3 }[(match[2] || "").toLowerCase()] || 1;
  const bytes = Number(match[1]) * scale;
  if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > 1024 ** 3) fail(directive, "body limit must be between 1 byte and 1 GiB");
  return bytes;
}

function parseListen(directive) {
  if (!directive.args.length || directive.children) fail(directive, "listen expects an address and optional flags");
  const address = directive.args[0].value;
  let host = "0.0.0.0";
  let portText = address;
  if (address.startsWith("[")) {
    const match = /^\[([^\]]+)\]:(\d+)$/.exec(address);
    if (!match) fail(directive, "invalid IPv6 listen address");
    host = match[1];
    portText = match[2];
  } else if (address.includes(":")) {
    const split = address.lastIndexOf(":");
    host = address.slice(0, split);
    portText = address.slice(split + 1);
  }
  const port = Number(portText);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) fail(directive, "listen port must be from 1 to 65535");
  const flags = directive.args.slice(1).map((item) => item.value);
  if (flags.some((flag) => !["ssl", "default_server", "reuseport"].includes(flag))) fail(directive, "unsupported listen flag");
  return { host, port, ssl: flags.includes("ssl") };
}

async function loadJsonValue(reference, baseDir, directive, readFileImpl) {
  const match = /^@json\((.+)#([A-Za-z_][A-Za-z0-9_.-]{0,127})\)$/.exec(reference);
  if (!match) return reference;
  const file = resolve(baseDir, match[1]);
  let value;
  try { value = JSON.parse(await readFileImpl(file, "utf8")); }
  catch { fail(directive, "cannot read JSON value for proxy_set_header"); }
  for (const part of match[2].split(".")) value = value?.[part];
  if (typeof value !== "string" || !value || /[\r\n]/.test(value)) fail(directive, "proxy_set_header JSON value must be a nonempty safe string");
  return value;
}

async function headerMap(directives, baseDir, readFileImpl) {
  const result = Object.create(null);
  for (const directive of directives.filter((item) => item.name === "proxy_set_header")) {
    const [name, rawValue] = values(directive, 2, "proxy_set_header expects a header name and value");
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) fail(directive, "invalid proxy header name");
    result[name.toLowerCase()] = await loadJsonValue(rawValue, baseDir, directive, readFileImpl);
  }
  return result;
}

function limitMethods(directive) {
  if (!directive) return undefined;
  if (!directive.children || !directive.args.length) fail(directive, "limit_except expects methods and a deny all block");
  const denies = directive.children.filter((item) => item.name === "deny");
  if (denies.length !== 1 || denies[0].args.length !== 1 || denies[0].args[0].value !== "all" || directive.children.length !== 1)
    fail(directive, "limit_except supports only deny all");
  const result = directive.args.map((item) => item.value.toUpperCase());
  if (result.some((method) => !METHODS.has(method)) || new Set(result).size !== result.length) fail(directive, "limit_except contains an invalid or repeated method");
  return result;
}

function numberDirective(directives, name, { fallback, min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const directive = one(directives, name);
  if (!directive) return fallback;
  const [raw] = values(directive, 1, `${name} expects one integer`);
  if (!/^\d{1,12}$/.test(raw)) fail(directive, `${name} expects one integer`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) fail(directive, `${name} is outside its supported range`);
  return value;
}

function durationDirective(directives, name, fallback) {
  const directive = one(directives, name);
  if (!directive) return fallback;
  return parseDuration(values(directive, 1, `${name} expects one duration`)[0], directive);
}

function block(directives, name) {
  const directive = one(directives, name);
  if (directive && !directive.children) fail(directive, `${name} must be a block`);
  return directive?.children || [];
}

function parsePolicy(directives) {
  const policy = {};
  const limits = block(directives, "limits");
  if (limits.length) {
    policy.limits = {
      maxBodyBytes: one(limits, "max_body_size") ? parseBytes(values(one(limits, "max_body_size"), 1, "max_body_size expects one value")[0], one(limits, "max_body_size")) : undefined,
      maxBufferedBodyBytes: one(limits, "max_buffered_body_size") ? parseBytes(values(one(limits, "max_buffered_body_size"), 1, "max_buffered_body_size expects one value")[0], one(limits, "max_buffered_body_size")) : undefined,
      maxUrlLength: numberDirective(limits, "max_url_length", { min: 1, max: 1_048_576 }),
      maxConcurrentRequests: numberDirective(limits, "max_concurrent_requests", { min: 1, max: 65_536 }),
      maxQueuedRequests: numberDirective(limits, "max_queued_requests", { min: 0, max: 65_536 }),
      maxQueuedPerClient: numberDirective(limits, "max_queued_per_client", { min: 0, max: 65_536 }),
      maxQueueWaitMs: durationDirective(limits, "max_queue_wait", undefined),
      upstreamTimeoutMs: durationDirective(limits, "upstream_timeout", undefined),
    };
    for (const [key, value] of Object.entries(policy.limits)) if (value === undefined) delete policy.limits[key];
    const allowed = new Set(["max_body_size", "max_buffered_body_size", "max_url_length", "max_concurrent_requests", "max_queued_requests", "max_queued_per_client", "max_queue_wait", "upstream_timeout"]);
    if (limits.some((item) => !allowed.has(item.name))) fail(limits.find((item) => !allowed.has(item.name)), "unsupported limits directive");
  }

  const waf = block(directives, "waf");
  if (waf.length) {
    const enabled = parseBoolean(one(waf, "enabled"), true);
    const modeDirective = one(waf, "mode");
    const engineDirective = one(waf, "engine");
    const bodyDirective = one(waf, "inspect_body");
    const responseDirective = one(waf, "response_too_large");
    const mode = modeDirective ? values(modeDirective, 1, "mode expects block or monitor")[0] : "block";
    const engine = engineDirective ? values(engineDirective, 1, "engine expects crs")[0] : "crs";
    const responseTooLarge = responseDirective ? values(responseDirective, 1, "response_too_large expects reject or inspect")[0] : "reject";
    if (!["block", "monitor"].includes(mode) || engine !== "crs" || !["reject", "inspect"].includes(responseTooLarge)) fail(waf[0] || { line: 1 }, "invalid WAF setting");
    const customRules = [];
    for (const rule of waf.filter((item) => item.name === "custom_rule")) {
      if (rule.children || (rule.args.length !== 3 && rule.args.length !== 4)) fail(rule, "custom_rule expects id, target, pattern, and optional flags");
      const [id, target, pattern, flags = ""] = rule.args.map((item) => item.value);
      if (!/^[a-z][a-z0-9._-]{0,63}$/.test(id) || !["path", "query", "headers", "body"].includes(target) || !/^[imsu]*$/.test(flags)) fail(rule, "invalid custom_rule");
      try { customRules.push({ id, target, pattern: new RegExp(pattern, flags) }); }
      catch { fail(rule, "custom_rule pattern is invalid"); }
    }
    const allowPaths = waf.filter((item) => item.name === "allow_path").map((item) => values(item, 1, "allow_path expects one path")[0]);
    const allowIps = waf.filter((item) => item.name === "allow_ip").map((item) => values(item, 1, "allow_ip expects one address")[0]);
    policy.waf = {
      enabled,
      engine,
      mode,
      inspectBody: parseBoolean(bodyDirective, true),
      crs: {
        ...(one(waf, "max_request_body_size") ? { maxRequestBodyBytes: parseBytes(values(one(waf, "max_request_body_size"), 1, "max_request_body_size expects one value")[0], one(waf, "max_request_body_size")) } : {}),
        ...(one(waf, "max_response_body_size") ? { maxResponseBytes: parseBytes(values(one(waf, "max_response_body_size"), 1, "max_response_body_size expects one value")[0], one(waf, "max_response_body_size")) } : {}),
        responseTooLarge,
      },
      allowPaths,
      allowIps,
      customRules,
    };
    const allowed = new Set(["enabled", "mode", "engine", "inspect_body", "response_too_large", "max_request_body_size", "max_response_body_size", "allow_path", "allow_ip", "custom_rule"]);
    if (waf.some((item) => !allowed.has(item.name))) fail(waf.find((item) => !allowed.has(item.name)), "unsupported waf directive");
  }

  const rate = block(directives, "rate_limit");
  if (rate.length) {
    policy.rateLimit = {
      enabled: parseBoolean(one(rate, "enabled"), true),
      burst: numberDirective(rate, "burst", { min: 1, max: 1_000_000 }),
      refillPerSec: numberDirective(rate, "refill_per_sec", { min: 1, max: 1_000_000 }),
      banSeconds: numberDirective(rate, "ban_seconds", { min: 1, max: 86_400 }),
      maxBanSeconds: numberDirective(rate, "max_ban_seconds", { min: 1, max: 604_800 }),
      rateLimitBanThreshold: numberDirective(rate, "rate_limit_ban_threshold", { min: 1, max: 100 }),
      attackThreshold: numberDirective(rate, "attack_threshold", { min: 1, max: 100 }),
      maxTrackedIps: numberDirective(rate, "max_tracked_ips", { min: 1, max: 1_000_000 }),
      maxBannedIps: numberDirective(rate, "max_banned_ips", { min: 1, max: 1_000_000 }),
    };
    const allowed = new Set(["enabled", "burst", "refill_per_sec", "ban_seconds", "max_ban_seconds", "rate_limit_ban_threshold", "attack_threshold", "max_tracked_ips", "max_banned_ips"]);
    if (rate.some((item) => !allowed.has(item.name))) fail(rate.find((item) => !allowed.has(item.name)), "unsupported rate_limit directive");
  }

  const circuit = block(directives, "circuit_breaker");
  if (circuit.length) {
    const statuses = one(circuit, "failure_statuses");
    policy.circuitBreaker = {
      failureThreshold: numberDirective(circuit, "failure_threshold", { min: 1, max: 1000 }),
      openDurationMs: durationDirective(circuit, "open_duration", undefined),
      halfOpenMaxProbes: numberDirective(circuit, "half_open_max_probes", { min: 1, max: 100 }),
      ...(statuses ? { failureStatuses: values(statuses, statuses.args.length, "failure_statuses expects status codes").map(Number) } : {}),
    };
    const allowed = new Set(["failure_threshold", "open_duration", "half_open_max_probes", "failure_statuses"]);
    if (circuit.some((item) => !allowed.has(item.name))) fail(circuit.find((item) => !allowed.has(item.name)), "unsupported circuit_breaker directive");
  }

  const proxy = block(directives, "proxy");
  if (proxy.length) {
    policy.proxy = {
      connectTimeoutMs: durationDirective(proxy, "connect_timeout", undefined),
      sendTimeoutMs: durationDirective(proxy, "send_timeout", undefined),
      readTimeoutMs: durationDirective(proxy, "read_timeout", undefined),
      requestBuffering: parseBoolean(one(proxy, "request_buffering"), undefined) === undefined ? undefined : (parseBoolean(one(proxy, "request_buffering"), undefined) ? "on" : "off"),
      responseBuffering: parseBoolean(one(proxy, "response_buffering"), undefined) === undefined ? undefined : (parseBoolean(one(proxy, "response_buffering"), undefined) ? "on" : "off"),
      maxConcurrentPerOrigin: numberDirective(proxy, "max_concurrent_per_origin", { min: 1, max: 65_536 }),
      maxQueuedPerOrigin: numberDirective(proxy, "max_queued_per_origin", { min: 0, max: 65_536 }),
      upstreamQueueWaitMs: durationDirective(proxy, "upstream_queue_wait", undefined),
      maxResponseBufferBytes: one(proxy, "max_response_buffer_size") ? parseBytes(values(one(proxy, "max_response_buffer_size"), 1, "max_response_buffer_size expects one value")[0], one(proxy, "max_response_buffer_size")) : undefined,
      forwardHeaders: parseBoolean(one(proxy, "forward_headers"), undefined),
    };
    for (const [key, value] of Object.entries(policy.proxy)) if (value === undefined) delete policy.proxy[key];
    const allowed = new Set(["connect_timeout", "send_timeout", "read_timeout", "request_buffering", "response_buffering", "max_concurrent_per_origin", "max_queued_per_origin", "upstream_queue_wait", "max_response_buffer_size", "forward_headers"]);
    if (proxy.some((item) => !allowed.has(item.name))) fail(proxy.find((item) => !allowed.has(item.name)), "unsupported proxy directive");
  }

  const headers = block(directives, "security_headers");
  if (headers.length) {
    policy.securityHeaders = {};
    for (const directive of headers) {
      if (directive.name !== "add_header" || directive.children || (directive.args.length !== 2 && directive.args.length !== 3) || (directive.args[2] && directive.args[2].value !== "always")) fail(directive, "security_headers supports add_header name value [always]");
      const [name, value] = directive.args.map((item) => item.value);
      if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name) || /[\r\n]/.test(value)) fail(directive, "invalid security header");
      policy.securityHeaders[name.toLowerCase()] = value;
    }
  }

  const allowed = new Set(["limits", "waf", "rate_limit", "circuit_breaker", "proxy", "security_headers", "server"]);
  if (directives.some((item) => !allowed.has(item.name))) fail(directives.find((item) => !allowed.has(item.name)), "unsupported http directive");
  return policy;
}

async function parseLocation(directive, host, serverHeaders, serverRemovals, serverPreserveHost, baseDir, readFileImpl, luaFunctions) {
  if (!directive.children) fail(directive, "location must be a block");
  let exact = false;
  let prefix;
  if (directive.args.length === 2 && directive.args[0].value === "=") {
    exact = true;
    prefix = directive.args[1].value;
  } else if (directive.args.length === 2 && directive.args[0].value === "^~") {
    prefix = directive.args[1].value;
  } else if (directive.args.length === 1) prefix = directive.args[0].value;
  else fail(directive, "location supports exact (=) or prefix paths");
  if (!prefix.startsWith("/") || /[?#\r\n]/.test(prefix)) fail(directive, "location path must be an origin path");
  const pattern = `${host}${exact ? prefix : `${prefix}*`}`;
  const proxyPass = one(directive.children, "proxy_pass");
  const luaFile = one(directive.children, "content_by_lua_file");
  const health = one(directive.children, "health_check");
  if ([proxyPass, luaFile, health].filter(Boolean).length !== 1) fail(directive, "location needs exactly one proxy_pass, content_by_lua_file, or health_check");
  const websocket = parseBoolean(one(directive.children, "proxy_websocket"), false);
  const methods = limitMethods(one(directive.children, "limit_except"));
  const locationHeaders = await headerMap(directive.children, baseDir, readFileImpl);
  const requestHeaders = { ...serverHeaders, ...locationHeaders };
  const removals = [...serverRemovals];
  for (const item of directive.children.filter((entry) => entry.name === "proxy_remove_request_header")) {
    const [name] = values(item, 1, "proxy_remove_request_header expects one header name");
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) fail(item, "invalid removed header name");
    removals.push(name.toLowerCase());
  }
  const preserveHost = parseBoolean(one(directive.children, "proxy_preserve_host"), serverPreserveHost);
  const bodyDirective = one(directive.children, "client_max_body_size");
  const timeoutDirective = one(directive.children, "proxy_read_timeout");
  const requestBuffering = parseBoolean(one(directive.children, "proxy_request_buffering"), undefined);
  const responseBuffering = parseBoolean(one(directive.children, "proxy_buffering"), undefined);
  const adaptiveDirective = one(directive.children, "adaptive_id");
  let adaptiveId;
  if (adaptiveDirective) {
    const [value] = values(adaptiveDirective, 1, "adaptive_id expects off or an identifier");
    adaptiveId = value === "off" ? false : value;
  }
  const maxBodyBytes = bodyDirective ? parseBytes(values(bodyDirective, 1, "client_max_body_size expects one value")[0], bodyDirective) : undefined;
  const readTimeoutMs = timeoutDirective ? parseDuration(values(timeoutDirective, 1, "proxy_read_timeout expects one value")[0], timeoutDirective) : undefined;
  const allowedLocationDirectives = new Set(["proxy_pass", "content_by_lua_file", "health_check", "proxy_websocket", "limit_except", "client_max_body_size", "proxy_read_timeout", "proxy_request_buffering", "proxy_buffering", "proxy_preserve_host", "proxy_set_header", "proxy_remove_request_header", "adaptive_id"]);
  if (directive.children.some((item) => !allowedLocationDirectives.has(item.name))) fail(directive, "unsupported location directive");

  if (health) {
    if (websocket || luaFile || proxyPass || values(health, 1, "health_check expects on")[0] !== "on") fail(health, "health_check must be on");
    return { route: { pattern, target: "function:health", ...(methods ? { methods } : {}), adaptiveId: false } };
  }
  if (luaFile) {
    if (websocket) fail(luaFile, "Lua function routes cannot be WebSocket proxies");
    const [rawPath] = values(luaFile, 1, "content_by_lua_file expects one .lua file path");
    if (!rawPath.endsWith(".lua")) fail(luaFile, "internal function files must use the .lua extension");
    const name = `lua.${luaFunctions.length + 1}`;
    luaFunctions.push({ name, path: resolve(baseDir, rawPath) });
    return { route: { pattern, target: `function:${name}`, ...(methods ? { methods } : {}), ...(maxBodyBytes ? { maxBodyBytes } : {}) } };
  }

  const [rawTarget] = values(proxyPass, 1, "proxy_pass expects one target URL");
  let target;
  let stripPrefix = false;
  try {
    const url = new URL(rawTarget);
    if (!/^https?:$/.test(url.protocol) || url.username || url.password || url.search || url.hash) fail(proxyPass, "proxy_pass must be a safe HTTP(S) URL");
    target = url.origin;
    if (url.pathname !== "/" || rawTarget.endsWith("/")) {
      stripPrefix = true;
      target += url.pathname.replace(/\/+$/, "");
    }
  } catch (error) {
    if (error instanceof SyntaxError && error.message.startsWith("line ")) throw error;
    fail(proxyPass, "proxy_pass must be a safe HTTP(S) URL");
  }
  if (websocket) {
    if (!exact) fail(directive, "proxy_websocket requires an exact location");
    if (requestHeaders["sec-websocket-accept"]) fail(directive, "upstream WebSocket accept headers are generated by EdgeAegis");
    return { webSocketProxy: { host, path: prefix, target: rawTarget } };
  }
  const route = {
    pattern,
    target,
    ...(methods ? { methods } : {}),
    ...(stripPrefix ? { stripPrefix: true } : {}),
    ...(maxBodyBytes ? { maxBodyBytes } : {}),
    ...(adaptiveId !== undefined ? { adaptiveId } : {}),
    ...(preserveHost ? { preserveHost: true } : {}),
    proxy: {
      ...(Object.keys(requestHeaders).length ? { requestHeaders } : {}),
      ...(removals.length ? { removeRequestHeaders: [...new Set(removals)] } : {}),
      ...(readTimeoutMs ? { readTimeoutMs } : {}),
      ...(requestBuffering !== undefined ? { requestBuffering: requestBuffering ? "on" : "off" } : {}),
      ...(responseBuffering !== undefined ? { responseBuffering: responseBuffering ? "on" : "off" } : {}),
    },
  };
  return { route };
}

/** Parse the supported Nginx-style HTTP subset used by the Node ingress. */
export async function parseNginxConfig(source, { baseDir = process.cwd(), readFileImpl = readFile } = {}) {
  const parsed = parseBlock(tokenize(source));
  const http = one(parsed.directives, "http", { required: true });
  if (!http.children || parsed.directives.length !== 1) fail(http, "only one top-level http block is supported");
  const servers = http.children.filter((item) => item.name === "server");
  if (!servers.length || servers.some((server) => !server.children)) fail(http, "http must contain server blocks");
  const policy = parsePolicy(http.children);
  const httpPorts = new Set();
  const httpsPorts = new Set();
  const hosts = new Set();
  const routes = [];
  const webSocketProxies = [];
  const luaFunctions = [];
  const httpRedirectHosts = new Set();
  const listenHosts = new Set();
  let tls;
  let requestTimeoutMs;
  const trustedProxyCidrs = new Set();

  for (const server of servers) {
    const names = one(server.children, "server_name", { required: true });
    if (!names.args.length || names.children) fail(names, "server_name expects one or more host names");
    for (const item of names.args) {
      if (!/^[A-Za-z0-9.-]{1,253}$/.test(item.value)) fail(names, "invalid server_name");
      hosts.add(item.value.toLowerCase());
    }
    for (const listenDirective of server.children.filter((item) => item.name === "listen")) {
      const listener = parseListen(listenDirective);
      listenHosts.add(listener.host);
      (listener.ssl ? httpsPorts : httpPorts).add(listener.port);
    }
    if (!server.children.some((item) => item.name === "listen")) fail(server, "server needs at least one listen directive");
    const certDirective = one(server.children, "ssl_certificate");
    const keyDirective = one(server.children, "ssl_certificate_key");
    const protocolDirective = one(server.children, "ssl_protocols");
    const serverHasTls = [...server.children].some((item) => item.name === "listen" && item.args.some((arg) => arg.value === "ssl"));
    if (serverHasTls) {
      if (!certDirective || !keyDirective) fail(server, "TLS listeners require ssl_certificate and ssl_certificate_key");
      const certFile = values(certDirective, 1, "ssl_certificate expects one path")[0];
      const keyFile = values(keyDirective, 1, "ssl_certificate_key expects one path")[0];
      const protocols = protocolDirective ? protocolDirective.args.map((item) => item.value) : ["TLSv1.2", "TLSv1.3"];
      if (!protocols.length || protocols.some((protocol) => !["TLSv1.2", "TLSv1.3"].includes(protocol))) fail(protocolDirective || server, "ssl_protocols supports TLSv1.2 and TLSv1.3");
      const minVersion = protocols.includes("TLSv1.2") ? "TLSv1.2" : "TLSv1.3";
      if (tls && (tls.certFile !== certFile || tls.keyFile !== keyFile || tls.minVersion !== minVersion)) fail(server, "all TLS servers must share one certificate and protocol");
      tls = { certFile, keyFile, minVersion };
    } else if (certDirective || keyDirective || protocolDirective) fail(server, "TLS directives need a listen ... ssl directive");

    const returnDirective = one(server.children, "return");
    if (returnDirective) {
      const [status, destination] = values(returnDirective, 2, "return expects a redirect status and https://$host$request_uri");
      if (serverHasTls) fail(returnDirective, "HTTPS redirects must be defined in an HTTP-only server");
      if (!["301", "308"].includes(status) || destination !== "https://$host$request_uri")
        fail(returnDirective, "return supports only 301 or 308 to https://$host$request_uri");
      for (const item of names.args) httpRedirectHosts.add(item.value.toLowerCase());
    }

    const timeout = one(server.children, "request_timeout");
    if (timeout) {
      const value = parseDuration(values(timeout, 1, "request_timeout expects one duration")[0], timeout);
      if (requestTimeoutMs !== undefined && requestTimeoutMs !== value) fail(timeout, "all servers must share request_timeout");
      requestTimeoutMs = value;
    }
    const cidrFile = one(server.children, "trusted_proxy_cidrs_file");
    if (cidrFile) {
      const [rawPath] = values(cidrFile, 1, "trusted_proxy_cidrs_file expects one path");
      let content;
      try { content = await readFileImpl(resolve(baseDir, rawPath), "utf8"); }
      catch { fail(cidrFile, "cannot read trusted proxy CIDR file"); }
      for (const line of content.split(/\r?\n/)) {
        const cidr = line.replace(/#.*$/, "").trim();
        if (cidr) trustedProxyCidrs.add(cidr);
      }
    }
    const serverHeaders = await headerMap(server.children, baseDir, readFileImpl);
    const serverPreserveHost = parseBoolean(one(server.children, "proxy_preserve_host"), false);
    const serverRemovals = [];
    for (const item of server.children.filter((entry) => entry.name === "proxy_remove_request_header")) {
      const [name] = values(item, 1, "proxy_remove_request_header expects one header name");
      if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) fail(item, "invalid removed header name");
      serverRemovals.push(name.toLowerCase());
    }
    for (const hostName of names.args) {
      for (const location of server.children.filter((item) => item.name === "location")) {
        const result = await parseLocation(location, hostName.value.toLowerCase(), serverHeaders, serverRemovals, serverPreserveHost, baseDir, readFileImpl, luaFunctions);
        if (result.route) routes.push(result.route);
        if (result.webSocketProxy) webSocketProxies.push(result.webSocketProxy);
      }
    }
    const allowedServerDirectives = new Set(["server_name", "listen", "ssl_certificate", "ssl_certificate_key", "ssl_protocols", "request_timeout", "trusted_proxy_cidrs_file", "proxy_set_header", "proxy_remove_request_header", "proxy_preserve_host", "location", "return"]);
    if (server.children.some((item) => !allowedServerDirectives.has(item.name))) fail(server, "unsupported server directive");
  }
  if (listenHosts.size !== 1) throw new SyntaxError("all listen directives must use one address");
  if (!httpPorts.size && !httpsPorts.size) throw new SyntaxError("at least one HTTP or HTTPS listener is required");
  if (httpsPorts.size && !tls) throw new SyntaxError("TLS listeners require a certificate");
  if (!routes.length && !webSocketProxies.length) throw new SyntaxError("config must define at least one location");
  return {
    policy,
    publicHosts: [...hosts],
    listen: {
      host: [...listenHosts][0],
      httpPorts: [...httpPorts],
      httpsPorts: [...httpsPorts],
      ...(tls ? { tls } : {}),
      ...(requestTimeoutMs ? { requestTimeoutMs } : {}),
      trustedProxyCidrs: [...trustedProxyCidrs],
    },
    routes,
    webSocketProxies,
    luaFunctions,
    httpRedirectHosts: [...httpRedirectHosts],
  };
}
