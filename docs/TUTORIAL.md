# EdgeAegis v2 小白从 0 到 1 保姆级教学文档

本教程面向零安全运维基础的开发者，带你用最简单的方式保护你的网站或 API。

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

## 第三步：自定义 403 拦截页面

直接编辑 `respond/403.html`，支持使用 `{{ruleId}}` 占位符显示命中的规则编号。
- 如果请求头带 `Accept: text/html`（浏览器访问），自动返回精美的 HTML 页面；
- 如果是 API 请求（如 `curl` / `fetch`），自动返回标准 JSON：`{"error":"waf_blocked","rule":"waf-sqli"}`。

## 第四步：添加自己的同运行时业务函数

如果你想直接在边缘节点写一个极速接口（无需后端服务器）：

1. 在 `functions/` 目录新建 `hello.js`：
   ```js
   export default async function hello(request, ctx) {
     return Response.json({ message: "Hello from Edge!", ip: ctx.clientIp });
   }
   ```
2. 在 `src/cli.js` 或云平台适配器 `src/adapters/cloudflare.js` 的 `functions` 对象中注册 `hello`。
3. 在 `aegis.config.js` 的 `routes` 中添加 `{ pattern: "/hello", target: "function:hello" }` 即可！

## 第五步：本地压测与上线前自检

```bash
npm run doctor   # 校验配置是否合法
npm test         # 运行自动化安全与并发测试
npm run bench    # 实测 10,000 次请求的 CPU 耗时与内存占用
```
