# EdgeAegis 配置与首次运行

本教程介绍轻量 WAF 的基本设置、静态错误页和可选的完整 OWASP CRS。Node.js 18.18+ 可运行轻量模式；启用 SecLang/CRS 需要 Node.js 20.19+。

## 第一步：理解 EdgeAegis 的工作原理

可以把 EdgeAegis 想象成你网站门口的一位**极速保安**：

```
用户浏览器 / 攻击者
        │
        ▼
  [ EdgeAegis 边缘节点 ]
    1. 并发背压保护（防止瞬间流量打死进程）
    2. IP 令牌桶限流（刷接口太快直接返回 429）
    3. 轻量 WAF 扫描（SQL 注入 / XSS / .env 探测直接返回 403）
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

### 3. 开启/关闭防护规则与自定义规则 (`waf`)

如果某个接口需要上传富文本（容易误触发 XSS），可以把它放进白名单或将模式切为 `"monitor"`（观察模式，仅打印日志不拦截）：

```js
waf: {
  enabled: true,
  mode: "block", // 先观察几天可改为 "monitor"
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

## 第四步：启用完整 OWASP CRS（可选）

在 `aegis.config.js` 的 `waf` 中配置：

```js
waf: {
  enabled: true,
  mode: "block",
  engine: "crs",
  crs: { maxResponseBytes: 1024 * 1024 }
}
```

Node/VPS 启动时会加载仓库中的完整 SecLang 规则及 WASM 检测后端。Cloudflare 项目改用 `wrangler-crs.jsonc` 构建。手动更新规则使用 `npm run rules:sync`；下载、校验或严格编译失败时，不会替换当前规则 bundle。

## 第五步：添加自己的同运行时业务函数

如果你想直接在边缘节点写一个极速接口（无需后端服务器）：

1. 在 `functions/` 目录新建 `hello.js`：
   ```js
   export default async function hello(request, ctx) {
     return Response.json({ message: "Hello from Edge!", ip: ctx.clientIp });
   }
   ```
2. 在 `src/cli.js` 或云平台适配器 `src/adapters/cloudflare.js` 的 `functions` 对象中注册 `hello`。
3. 在 `aegis.config.js` 的 `routes` 中添加 `{ pattern: "/hello", target: "function:hello" }` 即可！

## 第六步：本地压测与上线前自检

```bash
npm run doctor   # 校验配置是否合法
npm test         # 审计运行时依赖、构建 CRS 规则包并校验完整规则库
npm run bench    # 实测 10,000 次请求的 CPU 耗时与内存占用
npm run build:crs:cloudflare # 检查完整 CRS Worker bundle
```
