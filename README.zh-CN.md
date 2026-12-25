# EdgeAegis

**简体中文** | [English](README.md)

EdgeAegis 是零运行时第三方依赖的跨平台 Fetch API 应用防火墙与反向代理。所有生产适配器均运行完整的自主 SecLang / OWASP CRS 规则集，并内置 PCRE2 与 libinjection WebAssembly 引擎。

## 环境要求

- Node.js 20.19 及以上（完整 SecLang/CRS 引擎与 Node 服务端）。
- Node.js 22.12 及以上（Wrangler 构建）。
- 运行时零第三方依赖（通过 `npm run audit:runtime` 强制校验）。

## 六大自研核心机制

1. **跨请求行为关联引擎（`src/adaptive-risk.js`）**
   - 支持 IPv4、IPv6（默认 `/64` 前缀归一化）以及可选会话绑定（`ip|s:<session>`），减少 NAT/共享出口连坐误伤。
   - 维护有界标准化路径模板（折叠数字 ID 与 UUID）、路径切换序列、敏感探测路径、请求间隔变异系数（识别低慢速周期探测）与 UA 跳变特征。
   - 采用有界 LRU + TTL + 指数半衰期衰减，并提供可选跨节点增量同步接口 `exportDelta()` / `mergeRemoteState()`。
   - 正常业务路径多样性本身不会单独触发挑战或封禁。

2. **自适应风险评分与决策引擎（`src/adaptive-risk.js`，集成于 `src/shield.js`）**
   - 多维加权融合攻击类别、严重度、置信度与跨类别升级加成，内置去重冷却与有界正常流量恢复（防正常流量投毒洗白）。
   - 支持每路由风险基线（`routeBaselines`）与多级模式：`off`、`observe`、`block`（兼容旧版阈值阻断）及 `enforce`（`observe` / `rate_limit` / `challenge` / `block` / `temp_ban`）。
   - 支持策略版本化（`updatePolicy()`）、误报反馈有界自调优（`recordFalsePositive()`）、快速回滚（`rollbackPolicy()`）与可解释结构化事件。
   - 修复了 `src/shield.js` 中 `finalizeResponse` 的缺少花括号问题：上游 `5xx` 或响应体超限不再错误累加 `adaptiveRisk` 惩罚。

3. **主动安全挑战与请求真实性验证（`src/challenge.js`）**
   - 基于 Web Crypto HMAC-SHA256 生成短时签名挑战 token，支持 nonce 防重放、密钥轮换（`activeKeyId` + `keys`）及会话/用途/范围绑定。
   - 区分浏览器挑战流与 API 客户端签名流（`x-edgeaegis-ts`、`x-edgeaegis-nonce`、`x-edgeaegis-sig`）。
   - 提供 `nonJsPolicy`（`allow_observe`、`fallback_rate_limit`、`block`）与 `allowMachineClients` 配置。
   - 挑战通过仅适度缓解风险分并刷新 TTL，**绝不跳过完整 OWASP CRS 检测**。
   - 浏览器挑战还必须提交 SHA-256 工作量证明（`browserWorkBits` 为 12–24，默认 12）。仅回传签名 Token 不能通过：客户端需同时传入 `x-edgeaegis-challenge` 和 `x-edgeaegis-proof`，使 `SHA256(token:proof)` 满足前导零位要求。此方式提高自动化成本，**不等于证明真人身份**。跨节点防重放存储必须实现原子 `replayStore.consumeIfAbsent(nonce, expiresAt)`。

4. **CVE 虚拟补丁与自动规则更新（`src/virtual-patch.js`、`tools/sync-cve-patches.mjs`）**
   - 明确将虚拟补丁定位为临时缓解层（`temporaryMitigation: true`）。
   - 支持 `user` 与 `upstream` 优先级、`observe` / `canary` / `enforce` 模式、过期时间、路由/方法限定、完整 CRUD（`upsertPatch`、`removePatch`、`setPatchEnabled`）与回滚。
   - 未验证候选规则（`verified !== true`）严禁进入生产拦截。
   - 每日检查上游 CRS 发布；通过逐文件哈希、完整规则语义、正则和 ESA 包验证后创建可审阅的更新 PR。

5. **分布式共享安全情报网络（`src/shared-intel.js`、`src/intel-server.js`）**
   - 上传、订阅与自动应用三者独立显式开启（默认全部关闭 / opt-in）。
   - `sanitizeIntelSignal()` 严格剔除完整请求体、Cookie、`Authorization`、Token、密钥与 PII。
   - 支持节点 HMAC-SHA256 鉴权、来源声誉、多源交叉验证（`minSourcesForBlock`）、过期/吊销与优雅离线降级。
   - 附带可自托管的零依赖 Node.js 情报交换服务（`src/intel-server.js`）。

6. **自主 SecLang 执行引擎与打包优化（`scr/seclang/`、`tools/build-esa.mjs`）**
   - 完整保留 SecLang 语义（chain、TX、变量集、转换链、异常评分、排除、请求与响应阶段）。
   - 所有已注册路由的请求体均进入完整 CRS。超过共享缓冲预算的请求按流分块读取，并串行占用一个大请求缓冲槽；检查完成后原样交给同运行时函数或代理。路由最大体积仍限制单次请求，CRS 请求体解析上限为 16 MiB。
   - 标准 CRS 不在响应规则中引用请求体时，业务处理完上传后立即清空请求体引用并归还共享缓冲额度和大请求槽；自定义响应规则实际引用请求体时才延长保留期。
   - 反代只缓存源站明确允许 `public` 的小型文本/JSON GET 响应，最多 128 项 / 256 KiB、每项 8 KiB、最长 30 秒；带 Cookie、Authorization、Vary 或条件请求一律绕过。缓存命中仍完整经过 CRS 请求与响应检查，可减少回源请求计费，但不会减少平台对入口请求的计费。
   - 修复 `src/shield.js` 在自定义规则未针对 `headers` 时仍无谓拼接全部请求头字符串的问题。
   - `tools/build-esa.mjs` 输出结构化包体积、WASM 模块尺寸及 4 MB 软限制 / 5 MB 平台硬限制余量。

## 部署方式

EdgeAegis 使用统一的发布流程和共享防火墙运行时。先验证，再推送主分支：

```sh
npm test
git push origin HEAD:main
```

推送 `main` 后，发布工作流会验证受支持的 Node 版本，并将新版本发布到 npm。应用仓库随后更新共享包版本、运行自身检查，再通过仓库已连接的 GitHub 部署工作流推送 `main`。Cloudflare、ESA、EdgeOne、Vercel、Netlify 和 Node 部署共享同一运行时、CRS 规则包、L0/L1/L2 模块及策略配置；宿主入口只提供可信请求元数据与运行上下文。

首次连接托管平台及可信客户端 IP 来源见[部署文档](docs/DEPLOYMENT.md)。

## 常用命令

| 命令 | 用途 |
| --- | --- |
| `npm run audit:runtime` | 校验零运行时第三方依赖 |
| `npm run test:security` | 校验自适应风险、挑战、虚拟补丁、共享情报及 shield 集成 |
| `npm run test:body-stream` | 校验大请求分块读取、完整检查、原字节回放和串行内存槽 |
| `npm run test:ip-groups` | 校验 CIDR IP 组匹配 |
| `npm run test` | 执行依赖审计、CRS 编译及全量测试 |
| `npm run rules:sync` | 拉取、校验、编译最新 OWASP CRS 规则并重新生成共享匹配计划 |
| `npm run cve:sync` | 执行 CVE 虚拟补丁调研同步（支持 `--dry-run` 与 `--offline`） |

## 文档

- [构建与部署文档](docs/DEPLOYMENT.md)
- [配置与首个请求教程](docs/TUTORIAL.md)

## 许可协议

Apache-2.0
