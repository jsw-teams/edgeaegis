#!/usr/bin/env node
/**
 * EdgeAegis 零依赖小白极简 CLI
 * 命令：init | dev | start | build [platform] | doctor | bench
 */
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { createShield } from "./shield.js";
import { startNodeServer } from "./server.js";
import healthFn from "../functions/health.js";

const [, , command = "help", arg1] = process.argv;

async function loadUserConfig() {
  const cfgPath = resolve(process.cwd(), "aegis.config.js");
  const mod = await import(pathToFileURL(cfgPath).href);
  return mod.default || mod;
}

async function loadHtml403() {
  try {
    return await readFile(resolve(process.cwd(), "respond/403.html"), "utf8");
  } catch {
    return undefined;
  }
}

async function runServer(isDev) {
  const config = await loadUserConfig();
  const html403 = await loadHtml403();
  const shield = createShield(config, {
    html403,
    functions: { health: healthFn },
    onEvent: (ev) => {
      const ts = new Date().toISOString();
      console.log(`[EdgeAegis ${ts}] ${ev.type} ip=${ev.ip} path=${ev.path} rule=${ev.ruleId || ev.reason}`);
    }
  });

  const port = Number(process.env.PORT || config.listen?.port || 8787);
  const host = process.env.HOST || config.listen?.host || (isDev ? "127.0.0.1" : "0.0.0.0");
  const instance = await startNodeServer(shield, { host, port });
  console.log(`EdgeAegis v2 (${isDev ? "dev" : "prod"}) 已启动 -> http://${instance.host}:${instance.port}`);
  console.log(`健康检查端点 -> http://${instance.host}:${instance.port}/health`);

  const shutdown = async () => {
    console.log("\n正在优雅关闭 EdgeAegis...");
    await instance.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

async function runBuild(platform = "cloudflare") {
  const outDir = resolve(process.cwd(), "dist", platform);
  await mkdir(outDir, { recursive: true });
  const entry = `import config from "../../aegis.config.js";
import health from "../../functions/health.js";
import { createShield } from "../../src/shield.js";

const shield = createShield(config, { functions: { health } });

export default {
  async fetch(request, env, ctx) {
    return shield.handle(request, { env, ctx });
  }
};
`;
  const outFile = resolve(outDir, "worker.js");
  await writeFile(outFile, entry, "utf8");
  console.log(`构建完成（零依赖无需打包，耗时 < 10ms）：dist/${platform}/worker.js`);
}

async function runBench() {
  const config = await loadUserConfig();
  const shield = createShield(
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
  console.log("=== EdgeAegis v2 零依赖性能自测 ===");
  console.log(`正常放行 ${total} 次请求: ${(t1 - t0).toFixed(2)} ms (单次 ${((t1 - t0) / total).toFixed(4)} ms)`);
  console.log(`SQLi 拦截 ${total} 次请求: ${(t3 - t2).toFixed(2)} ms (单次 ${((t3 - t2) / total).toFixed(4)} ms, 拦截率 ${blocked}/${total})`);
  console.log(`当前进程总 RSS 内存占用: ${memMb} MB`);
}

async function runDoctor() {
  const major = Number(process.versions.node.split(".")[0]);
  console.log(`Node.js 版本: ${process.version} (${major >= 18 ? "OK" : "需要 >=18.18"})`);
  try {
    const cfg = await loadUserConfig();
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
    console.log("当前目录已包含 aegis.config.js，直接修改其中的 routes 即可运行 npm run dev。");
    break;
  default:
    console.log(`EdgeAegis v2 — 零依赖边缘 WAF 与高并发反向代理

常用命令:
  npm run dev               启动本地开发防护服务 (127.0.0.1:8787)
  npm run start             启动生产环境高并发服务 (0.0.0.0:8787)
  npm run build [platform]  生成边缘部署入口 (cloudflare/vercel/netlify/edgeone/esa)
  npm run doctor            检查运行环境与配置文件
  npm run bench             运行 10,000 次请求内存与 CPU 基准测试
  npm test                  运行完整单元测试与并发压力测试`);
}
