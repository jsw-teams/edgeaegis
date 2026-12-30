#!/usr/bin/env node
/**
 * EdgeAegis 配置与构建 CLI
 * 命令：init | dev | start | build [platform] | doctor | bench
 */
import { readFile, writeFile, mkdir, access, readdir } from "node:fs/promises";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createShield } from "./shield.js";
import { startNodeServer } from "./server.js";
import { parseNginxConfig } from "./nginx-config.js";
import { createLuaFileHandler } from "./lua-functions.js";
import { getTrustedClientIp, supportedClientIpPlatforms } from "./client-ip.js";
import { isSupportedNodeVersion } from "./node-version.js";
import healthFn from "../functions/health.js";

const [, , command = "help", arg1] = process.argv;

async function loadUserConfig() {
  const cfgPath = resolve(process.cwd(), process.env.EDGEAEGIS_CONFIG || "aegis.config.js");
  if (cfgPath.endsWith(".config")) {
    const source = await readFile(cfgPath, "utf8");
    const overlay = await parseNginxConfig(source, { baseDir: dirname(cfgPath) });
    const defaultPolicyPath = resolve(dirname(fileURLToPath(import.meta.url)), "..", "aegis.config.js");
    const policyModule = await import(pathToFileURL(defaultPolicyPath).href);
    const policy = policyModule.default || policyModule;
    const { policy: policyOverrides, ...ingress } = overlay;
    return {
      ...policy,
      ...policyOverrides,
      ...ingress,
      listen: { ...policy.listen, ...ingress.listen },
    };
  }
  const mod = await import(pathToFileURL(cfgPath).href);
  return mod.default || mod;
}

async function loadHtmlErrors() {
  const pages = {};
  let entries;
  try {
    entries = await readdir(resolve(process.cwd(), "respond"), { withFileTypes: true });
  } catch (error) {
    if (error.code === "ENOENT") return pages;
    throw error;
  }
  for (const entry of entries) {
    const match = /^(4xx|5xx|[45]\d{2})\.html$/.exec(entry.name);
    if (!entry.isFile() || !match) continue;
    pages[match[1]] = await readFile(resolve(process.cwd(), "respond", entry.name), "utf8");
  }
  return pages;
}

async function createConfiguredShield(config, runtime = {}) {
  let wafInspector = runtime.wafInspector;
  if (!wafInspector && config.waf?.engine === "crs") {
    const { createCrsWafFromFiles } = await import("./crs-node.js");
    wafInspector = await createCrsWafFromFiles(config.waf.crs || {});
  }
  const webSocketProxies = Array.isArray(config.webSocketProxies) ? config.webSocketProxies : [];
  const functions = { ...(runtime.functions || {}) };
  let effectiveConfig = config;
  if (webSocketProxies.length) {
    const guardName = "edgeaegis.websocket-guard";
    functions[guardName] = (request) => {
      const isUpgrade = request.headers.get("upgrade")?.toLowerCase() === "websocket";
      return new Response(null, { status: isUpgrade ? 204 : 426, headers: { "cache-control": "no-store" } });
    };
    effectiveConfig = {
      ...config,
      routes: [
        ...(config.routes || []),
        ...webSocketProxies.map(({ host, path }) => ({
          pattern: `${host}${path}`,
          target: `function:${guardName}`,
          methods: ["GET"],
          adaptiveId: false,
        })),
      ],
    };
  }
  return createShield(effectiveConfig, {
    ...runtime,
    functions,
    ...(wafInspector ? { wafInspector } : {}),
  });
}
function configuredFunctions(config) {
  const functions = { health: healthFn };
  for (const entry of config.luaFunctions || []) {
    if (!entry || typeof entry.name !== "string" || typeof entry.path !== "string")
      throw new TypeError("Invalid Lua function entry");
    functions[entry.name] = createLuaFileHandler(entry.path);
  }
  return functions;
}

async function runServer(isDev) {
  const config = await loadUserConfig();
  let tls;
  if (config.listen?.tls !== undefined && config.listen.tls !== false) {
    const tlsConfig = config.listen.tls;
    if (!tlsConfig || typeof tlsConfig !== "object" || typeof tlsConfig.keyFile !== "string" || typeof tlsConfig.certFile !== "string")
      throw new TypeError("listen.tls must define keyFile and certFile paths");
    const minVersion = tlsConfig.minVersion || "TLSv1.2";
    if (!new Set(["TLSv1.2", "TLSv1.3"]).has(minVersion)) throw new TypeError("listen.tls.minVersion must be TLSv1.2 or TLSv1.3");
    tls = {
      key: await readFile(resolve(process.cwd(), tlsConfig.keyFile)),
      cert: await readFile(resolve(process.cwd(), tlsConfig.certFile)),
      minVersion,
    };
  }
  const htmlErrors = { ...(await loadHtmlErrors()), ...(config.errorPages || {}) };
  const shield = await createConfiguredShield(config, {
    htmlErrors,
    functions: configuredFunctions(config),
    onEvent: (ev) => {
      const ts = new Date().toISOString();
      console.log(`[EdgeAegis ${ts}] ${ev.type} ip=${ev.ip} path=${ev.path} detail=${ev.ruleId || ev.reason || ev.errorName || ""}`);
    }
  });

  const port = Number(process.env.PORT || config.listen?.port || 8787);
  const host = process.env.HOST || config.listen?.host || (isDev ? "127.0.0.1" : "0.0.0.0");
  const httpPorts = config.listen?.httpPorts || [port];
  const httpsPorts = config.listen?.httpsPorts || [];
  if (!Array.isArray(httpPorts) || !Array.isArray(httpsPorts) || httpPorts.length + httpsPorts.length > 32 ||
      [...httpPorts, ...httpsPorts].some((value) => !Number.isSafeInteger(value) || value < 1 || value > 65535) ||
      new Set([...httpPorts, ...httpsPorts]).size !== httpPorts.length + httpsPorts.length)
    throw new TypeError("listen.httpPorts and listen.httpsPorts must be arrays of unique valid ports");
  if (httpsPorts.length && !tls) throw new TypeError("listen.httpsPorts requires listen.tls keyFile and certFile");
  const listeners = [];
  try {
    for (const [scheme, ports] of [["http", httpPorts], ["https", httpsPorts]]) {
      for (const listenPort of ports) {
        const instance = await startNodeServer(shield, {
          host,
          port: listenPort,
          requestTimeoutMs: config.listen?.requestTimeoutMs,
          trustedProxyCidrs: config.listen?.trustedProxyCidrs || config.trustedProxyCidrs || [],
          webSocketProxies: config.webSocketProxies || [],
          httpRedirectHosts: scheme === "http" ? (config.httpRedirectHosts || []) : [],
          ...(scheme === "https" ? { tls } : {}),
        });
        listeners.push({ scheme, ...instance });
      }
    }
  } catch (error) {
    await Promise.all(listeners.map(({ close }) => close()));
    throw error;
  }
  console.log(`EdgeAegis (${isDev ? "dev" : "prod"}) 已启动 -> ${listeners.map(({ scheme, port: listenPort }) => `${scheme}:${listenPort}`).join(", ")}`);

  let stopping = false;
  const shutdown = async () => {
    if (stopping) return;
    stopping = true;
    console.log("\n正在优雅关闭 EdgeAegis...");
    await Promise.all(listeners.map(({ close }) => close()));
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

async function runBuild(platform = "cloudflare") {
  if (!supportedClientIpPlatforms.includes(platform))
    throw new Error(`Unsupported platform "${platform}". Choose: ${supportedClientIpPlatforms.join(", ")}`);
  const config = await loadUserConfig();
  const outDir = resolve(process.cwd(), "dist", platform);
  await mkdir(outDir, { recursive: true });
  const htmlErrors = { ...(await loadHtmlErrors()), ...(config.errorPages || {}) };
  const { buildErrorPages } = await import("../tools/build-error-pages.mjs");
  const generatedPages = await buildErrorPages(resolve(outDir, "errors"), htmlErrors);
  const adapter = platform;
  const outFile = resolve(outDir, "worker.js");
  const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const adapterPath = relative(outDir, resolve(packageRoot, "src", "adapters", `${adapter}.js`)).replaceAll("\\", "/");
  const adapterSpecifier = adapterPath.startsWith(".") ? adapterPath : `./${adapterPath}`;
  const entry = `export { default } from "${adapterSpecifier}";\n`;
  await writeFile(outFile, entry, "utf8");
  console.log(`构建完成：dist/${platform}/worker.js；静态错误页 ${generatedPages.map(({ page }) => page).join(", ")}`);
}

async function runBench() {
  const config = await loadUserConfig();
  const shield = await createConfiguredShield(
    { ...config, rateLimit: { enabled: false } },
    { functions: { health: healthFn } }
  );

  const total = 10000;
  const normalReq = new Request("http://localhost/health");
  const attackReq = new Request("http://localhost/api/users?id=1%27%20OR%201=1--");

  const t0 = performance.now();
  for (let i = 0; i < total; i++) {
    await shield.handle(normalReq, { clientIp: "198.51.100.1" });
  }
  const t1 = performance.now();

  const t2 = performance.now();
  let blocked = 0;
  for (let i = 0; i < total; i++) {
    const res = await shield.handle(attackReq, { clientIp: "198.51.100.2" });
    if (res.status === 403) blocked++;
  }
  const t3 = performance.now();

  const memMb = (process.memoryUsage().rss / 1024 / 1024).toFixed(2);
  console.log("=== EdgeAegis WAF 本地基准 ===");
  console.log(`正常放行 ${total} 次请求: ${(t1 - t0).toFixed(2)} ms (单次 ${((t1 - t0) / total).toFixed(4)} ms)`);
  console.log(`SQLi 拦截 ${total} 次请求: ${(t3 - t2).toFixed(2)} ms (单次 ${((t3 - t2) / total).toFixed(4)} ms, 拦截率 ${blocked}/${total})`);
  console.log(`当前进程总 RSS 内存占用: ${memMb} MB`);
}

async function runDoctor() {
  const supported = isSupportedNodeVersion(process.versions.node);
  console.log(`Node.js 版本: ${process.version} (${supported ? "OK" : "需要 >=20.19.0"})`);
  try {
    const cfg = await loadUserConfig();
    const { createRouter } = await import("./router.js");
    createRouter(cfg.routes || []);
    if (cfg.listen?.tls) {
      await readFile(resolve(process.cwd(), cfg.listen.tls.keyFile));
      await readFile(resolve(process.cwd(), cfg.listen.tls.certFile));
    }
    for (const entry of cfg.luaFunctions || []) await access(entry.path);
    console.log(`配置校验: OK (已加载 ${cfg.routes?.length || 0} 条路由，WAF=${cfg.waf?.enabled !== false ? "开启" : "关闭"})`);
  } catch (err) {
    console.error("配置校验失败:", err.message);
    process.exit(1);
  }
}

switch (command) {
  case "dev":
    await runServer(true);
    break;
  case "start":
    await runServer(false);
    break;
  case "build":
    await runBuild(arg1 || "cloudflare");
    break;
  case "doctor":
    await runDoctor();
    break;
  case "bench":
    await runBench();
    break;
  case "init":
    console.log("使用 Nginx 风格的 .config 文件配置监听、路由、WAF、限流和内部 Lua 函数；通过 EDGEAEGIS_CONFIG 指定配置文件。");
    break;
  default:
    console.log(`EdgeAegis — 轻量边缘 WAF 与反向代理

常用命令:
  edgeaegis start            启动服务
  edgeaegis doctor           检查运行环境与配置文件
  edgeaegis build <platform> 生成边缘部署入口 (${supportedClientIpPlatforms.join("/")})
  edgeaegis bench            运行请求内存与 CPU 基准

通过 EDGEAEGIS_CONFIG=/path/to/service.config 指定 Nginx 风格配置文件。`);
}
