# EdgeAegis v2 — 零依赖边缘 WAF 与高并发反向代理

EdgeAegis v2 是针对云平台（Cloudflare Workers、Vercel Edge、Netlify Edge、腾讯云 EdgeOne、阿里云 ESA）及 VPS 重构的**纯原生 ESM、零外部依赖、超低内存与单次 CPU 开销**的轻量级边缘防火墙与反向代理框架。

无需 TypeScript 编译、无需 WASM 加载、无需安装任何 `npm` 依赖包，小白只需修改一个 `aegis.config.js` 文件即可在 3 分钟内上线生产级 Web 安全防护。

## 重构优化对比（原版 v1 vs 零依赖 v2）

| 指标 | 原版 EdgeAegis | 重构版 EdgeAegis v2 | 优化效果 |
| --- | --- | --- | --- |
| 运行时依赖 | 6 个 npm 包 + 7 个开发依赖 | **0 个依赖** (`dependencies: {}`) | 彻底跳过 `npm install` |
| 仓库与代码体积 | ~3.9 MB（含 1MB JSON + 864KB WASM + 1.1MB 录屏） | **< 50 KB 纯 ESM 源码** | 体积缩减 **98%+** |
| 构建部署步骤 | `npm install` → `tsc` → `esbuild` 打包 | **零编译直接运行 / 秒级导出** | 构建时间从数十秒降至 **< 10ms** |
| 冷启动内存 / CPU | 加载 2 个 WASM + 解析 1MB 规则集 | 纯 JS 预编译正则 + O(1) 有界 LRU | 轻松满足 Cloudflare 免费版 10ms CPU 限制 |
| 高并发防 OOM | 无界状态集合 + 默认 64 并发 | **固定容量 LRU + 512 并发背压 + 上游熔断器** | 抗随机 IP DDoS 不爆内存 |
| 小白配置复杂度 | 分散在 6 个配置文件（YAML/SecLang/Secret） | **单文件 `aegis.config.js`** | 3 分钟零门槛上手 |

## 3 分钟快速上手

要求：Node.js 18.18+（无需运行 `npm install`）。

```bash
# 1. 检查环境与配置
npm run doctor

# 2. 启动本地开发防护服务（默认监听 http://127.0.0.1:8787）
npm run dev

# 3. 另开终端测试健康检查与 WAF 拦截
curl http://127.0.0.1:8787/health
curl -i "http://127.0.0.1:8787/api/items?id=1%20UNION%20SELECT%201,2"
```

## 常用命令速查

| 命令 | 说明 |
| --- | --- |
| `npm run dev` | 本地开发模式启动（监听 `127.0.0.1:8787`） |
| `npm run start` | 生产模式启动（监听 `0.0.0.0:8787`，支持优雅停机） |
| `npm run build` | 生成 Cloudflare Workers 等平台的极速部署入口 |
| `npm run doctor` | 检查 Node 版本与 `aegis.config.js` 合法性 |
| `npm run bench` | 运行 10,000 次请求本地 CPU 耗时与 RSS 内存自测 |
| `npm test` | 运行内置 `node:test` 全套单元测试与并发压测 |

## 核心特性

1. **两阶段零回溯 WAF 引擎 (`src/waf.js`)**：启动期一次编译全部正则；请求期先走高频字符快筛（Fast Prefilter），95%+ 正常流量直接短路跳过正则，单次正常请求 CPU 耗时低于 `0.05ms`。内置 SQLi、XSS、目录穿越、命令注入、SSRF、敏感文件探测（`.env`/`.git`）、恶意扫描器拦截，并支持 3 行代码写自定义规则。
2. **有界 O(1) LRU 限流与自动封禁 (`src/lru.js`)**：令牌桶算法平滑限流 + 连续攻击自动临时封禁。底层采用固定容量 `BoundedLRU`（默认 10,000 IP），即使遭遇随机源 IP 洪泛攻击，内存占用也恒定在 2MB 以内。
3. **高并发反向代理与熔断 (`src/proxy.js`)**：流式透传上游响应（零内存缓冲拷贝）、自动剥离 Hop-by-hop 头、单上游连续失败自动熔断 15 秒并快速失败（503），防止慢上游拖垮整个边缘实例。
4. **全平台一套代码运行 (`src/adapters/`)**：基于 Web Standard Fetch API，一套 `src/shield.js` 同时无缝运行在 Cloudflare Workers、Vercel Edge、Netlify Edge、腾讯云 EdgeOne、阿里云 ESA 与 Node.js VPS。

## 教学与进阶文档

- [小白从 0 到 1 保姆级教学文档](docs/TUTORIAL.md)：手把手教你配置源站、写自定义规则、配置白名单与自定义 403 页面。
- [多云平台零构建部署与高并发调优指南](docs/DEPLOYMENT.md)：Cloudflare / Vercel / Netlify / EdgeOne / ESA / Docker VPS 一键上线与参数调优。

## 许可证

Apache-2.0
