# EdgeAegis v2 多云平台部署与高并发调优指南

由于 EdgeAegis v2 采用**零依赖纯 ESM** 架构，所有主流边缘云平台均无需执行繁重的 `npm install` 和 TypeScript 编译，可在数秒内完成上线。

## 1. Cloudflare Workers（推荐，免费版即支持高并发）

`wrangler.jsonc` 已默认指向 `src/adapters/cloudflare.js`：

```bash
# 直接部署（无需 build）
npx wrangler deploy
```

**Cloudflare 内存与 CPU 最佳实践**：
- `shield` 实例定义在模块顶层（冷启动仅初始化 1 次，热请求 0ms 初始化开销）。
- 免费版单次请求 CPU 上限 10ms，EdgeAegis v2 正常放行单次耗时约 `0.02–0.05ms`，留出超过 99% 的安全余量。

## 2. Vercel Edge Functions

`vercel.json` 已将全站流量路由至 `src/adapters/vercel.js`（已声明 `export const runtime = "edge"`）：

```bash
npx vercel --prod
```

## 3. Netlify Edge Functions

项目自带 `netlify.toml`，将 `src/adapters/netlify.js` 复制或链接至 `netlify/edge-functions/edgeaegis.js` 后直接推送 Git 即可自动部署。

## 4. 腾讯云 EdgeOne / 阿里云 ESA

直接将 `src/adapters/generic-edge.js` 作为边缘函数入口提交部署即可，自动识别 `eo-connecting-ip` 与 `ali-real-client-ip`。

## 5. 自有 VPS / Docker 高并发生产部署

### Docker 一键运行
```bash
docker build -t edgeaegis:v2 .
docker run -d --name edgeaegis -p 8787:8787 --restart unless-stopped edgeaegis:v2
```

### 高并发调优建议（Nginx / Caddy 前置 TLS）
1. 在 VPS 上保持 EdgeAegis 监听 `127.0.0.1:8787`，前方由 Caddy 或 Nginx 终结 HTTPS / HTTP3，并透传 `X-Real-IP`。
2. 根据机器核数，可通过 PM2 cluster 模式或 systemd 启动多个进程（每进程常驻内存仅约 25–40MB）。
3. 高并发场景可在 `aegis.config.js` 中将 `limits.maxConcurrentRequests` 调至 `1024`~`2048`，并将 `rateLimit.maxTrackedIps` 调至 `50000`（约占 8MB 内存）。
