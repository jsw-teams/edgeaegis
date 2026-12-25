# EdgeAegis 配置与首次运行

本教程介绍统一的轻量 CRS 特征防火墙、跨平台反向代理和 L2 自适应学习设置。云平台适配器使用同一套特征选取内核；本地和 Node 工具保留完整 SecLang/CRS 引擎。

## 第一步：理解 EdgeAegis 的工作原理

可以把 EdgeAegis 想象成你网站门口的一位**极速保安**：

```
用户浏览器 / 攻击者
        │
        ▼
  [ EdgeAegis 共享防火墙 ]
    1. 并发背压、Host 和请求大小边界检查
    2. IP/CIDR 与令牌桶限流
    3. CRS 特征候选提取与高置信请求检查
    4. 回源或业务函数处理
    5. 安全响应头
        │  正常流量放行
        ▼
  你的源站服务器 / API / 内置业务函数
```

## 第二步：5 分钟修改 `aegis.config.js`

打开项目根目录的 `aegis.config.js`，你只需要关注最核心的 3 块配置：

### 1. 配置你要保护的源站路由 (`routes`)

```js
routes: [
  // 内置健康检查（直接由 EdgeAegis 响应，不回源）
  { pattern: "/health", target: "function:health", methods: ["GET"] },

  // 将 /api/ 开头的请求转发到你的后端 API
  {
    pattern: "/api/*",
    target: "https://api.your-domain.com",
    methods: ["GET", "POST", "PUT", "DELETE"],
    stripPrefix: false // 设为 true 则转发时自动去掉 /api 前缀
  },

  // 其余所有请求转发到你的前端或主站
  {
    pattern: "/*",
    target: "https://origin.your-domain.com"
  }
]
```

> **提示**：路由匹配规则为「精确匹配最优先 → 最长前缀其次」。也可以写 `api.yourdomain.com/v1/*` 限制特定域名。

### 2. 配置限流与自动封禁 (`rateLimit`)

```js
rateLimit: {
  enabled: true,
  maxTrackedIps: 10000, // 最多记录 1 万个 IP，保护内存不溢出
  burst: 120,           // 允许瞬间突发 120 次请求
  refillPerSec: 20,     // 每秒恢复 20 次配额
  banSeconds: 300,      // 超限或攻击达到阈值后封禁 5 分钟
  attackThreshold: 3    // 60 秒内触发 3 次 WAF 拦截即拉黑
}
```

### 3. 配置完整防火墙和自定义规则 (`waf`)

如果某个接口需要上传富文本（容易误触发 XSS），可以把它放进白名单或将模式切为 `"monitor"`（观察模式，仅打印日志不拦截）：

```js
waf: {
  enabled: true,
  mode: "block",
  engine: "crs",
  crs: { maxResponseBytes: 1024 * 1024 },
  allowPaths: ["/health", "/api/editor/save"],
  allowIps: ["1.2.3.4"], // 你的办公室固定 IP
  customRules: [
    {
      id: "block-admin-path",
      target: "path", // 可选: "path" | "query" | "body" | "ua" | "headers"
      pattern: /^\/wp-admin/i,
      message: "本站非 WordPress，禁止扫描后台"
    }
  ]
}
```

## 第三步：编辑静态错误页

编辑 `respond/403.html`、`respond/404.html` 和 `respond/5xx.html`。这些是完整 HTML 文件，大小上限为 256 KiB。可使用 `{{status}}`、`{{ruleId}}`、`{{errorCode}}` 占位符；运行时插入值会先转义。

- 带 `Accept: text/html` 的浏览器请求会收到静态 HTML 页。
- API 请求会收到 JSON 错误，不会把 HTML 发给客户端程序。
- 所有页都设置 `no-store`、CSP、`nosniff` 和 `noindex` 响应头。
- `npm run build` 会在 `dist/<platform>/errors/` 生成独立静态页面。

## 第四步：配置反向代理和 L2 自动学习

`proxy` 中的超时、头、缓冲和回源重试是全局默认值；每条路由可以用 `proxy` 覆盖。字段按 NGINX `proxy_*` 语义命名，例如：

```js
proxy: {
  connectTimeoutMs: 5000,
  sendTimeoutMs: 10000,
  readTimeoutMs: 30000,
  requestBuffering: "on",
  responseBuffering: "off",
  forwardHeaders: true,
  nextUpstream: { tries: 2, statuses: [502, 503, 504] }
}
```

`adaptiveProtection` 默认自动按 60 分钟建立每路由基线，计算请求速率中位数/MAD 异常阈值，并按成功客户端速率 P95 生成令牌桶；路由 ID 自动生成，无需手工添加或切换模式。训练达到默认的 10 分钟、100 个正常请求和 10 个客户端后，L0 自动执行学习出的限流，且已确认的本地特征检查先运行。经配置的上游 WAF API 接收聚合报告并可返回有界、短期的 L0 策略；所有部署共用同一算法和执行路径。完整算法、策略字段及反代映射见 [自适应防护说明](ADAPTIVE-PROTECTION.md)。

云端适配器不会在 isolate 中加载整张 CRS 规则图。URI 与请求头做低成本筛选；SQLi/XSS 候选再交给 libinjection 深检。正文按流读取，深检最多 64 Ki 字符，轻量签名最多 128 KiB，超出预算的数据继续进入业务函数；二进制或编码正文跳过文本扫描。这个档位是部分 CRS 覆盖，不是完整 CRS 规则或响应阶段检查。平台 CPU 必须在目标运行时压测确认，不能用本地 Node/Windows 结果替代。

## 第五步：运行平台共享特征适配器

在 `aegis.config.js` 的 `waf` 中配置：

```js
waf: {
  enabled: true,
  mode: "block",
  engine: "crs",
  crs: { maxResponseBytes: 1024 * 1024 }
}
```

使用 `npm run build:cloudflare`、`npm run build:netlify`、`npm run build:vercel`、`npm run build:esa` 或 `npm run build:edgeone` 生成对应平台入口。各云平台入口加载同一个特征引擎；完整 CRS 更新仍通过 `npm run rules:sync` 验证，特征检查会核实 942100 和 941100 的 libinjection 定义。

## 第六步：添加自己的同运行时业务函数

如果你想直接在边缘节点写一个极速接口（无需后端服务器）：

1. 在 `functions/` 目录新建 `hello.js`：
   ```js
   export default async function hello(request, ctx) {
     return Response.json({ message: "Hello from Edge!", ip: ctx.clientIp });
   }
   ```
2. 在 `functions/index.js` 静态导出它，例如 `export { default as hello } from "./hello.js";`。五个平台共用这一个编译期函数表，路由可以按函数名动态分发；请求内容不会被当作 JavaScript 或模块路径执行。
3. 在 `aegis.config.js` 的 `routes` 中添加 `{ pattern: "/hello", target: "function:hello" }`。函数默认拿不到云平台环境变量；需要的资源要显式授权，例如 `{ pattern: "/query", target: "function:dquery", methods: ["POST"], maxBodyBytes: 65536, functionBindings: ["DB"], functionCapabilities: ["waitUntil"] }`。

这采用 OpenResty 的“部署可信脚本、编译后缓存、请求阶段调用”思路，不提供请求级 `eval` 或任意代码加载。`functions/dquery.js` 若由业务仓库提供，可按相同方式静态注册；本仓库目前没有 dquery 的业务实现。

## 第七步：本地压测与上线前自检

```bash
npm run doctor   # 校验配置是否合法
npm test         # 审计依赖、校验完整规则包并验证轻量 CRS 特征引擎
npm run bench    # 实测 10,000 次请求的 CPU 耗时与内存占用
npm run build:crs:cloudflare # 检查完整 CRS Worker bundle
```
