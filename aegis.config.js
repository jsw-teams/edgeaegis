/**
 * EdgeAegis 极简主配置文件（小白一处搞定所有配置）
 * 修改后重启服务或重新部署即可生效，无需任何编译步骤。
 */
export default {
  // 服务基本标识
  service: "edgeaegis",

  // 本地 / VPS 监听设置（云平台 Edge 模式会自动忽略）
  listen: {
    host: "127.0.0.1",
    port: 8787
  },

  // 允许访问的公网域名（留空数组 [] 表示接受任意 Host，生产环境建议填写具体域名）
  publicHosts: [],

  // 高并发与内存保护边界
  limits: {
    maxBodyBytes: 1024 * 1024,       // 声明长度及 WAF 检查的请求体上限 1MB
    maxBufferedBodyBytes: 16 * 1024 * 1024, // 每实例共享的请求和 CRS 响应检查缓冲预算
    maxUrlLength: 2048,              // URL 最大长度
    maxHeadersCount: 64,             // 标准化后的请求头名称数量上限
    maxConcurrentRequests: 128,      // 单实例最大并发请求数（超限返回 503 背压保护）
    upstreamTimeoutMs: 10000         // 上游回源超时 10 秒
  },

  // 高频限流与自动临时封禁（LRU 跟踪条目有明确上限；实际内存随数据量变化）
  rateLimit: {
    enabled: true,
    maxTrackedIps: 10000,            // 最多跟踪 1 万个活跃 IP（超出自动淘汰最久未活跃项）
    burst: 120,                      // 突发令牌数
    refillPerSec: 20,                // 每秒恢复令牌数
    banSeconds: 300,                 // 触发确认攻击后的初始封禁时长（秒）
    maxBanSeconds: 3600,             // 连续违规采用阶梯封禁，上限 1 小时
    rateLimitBanThreshold: 5,         // 连续 5 次令牌耗尽才封禁，单次返回短时 429
    attackThreshold: 3,               // 60 秒内命中 3 次 WAF 拦截即自动临时封禁
    maxBannedIps: 10000
  },

  circuitBreaker: {
    failureThreshold: 5,
    openDurationMs: 15000,
    halfOpenMaxProbes: 1,
    failureStatuses: [502, 503, 504]
  },

  // 免费边缘函数可直接使用的 CIDR 组，无需付费平台 IP Group API 或运行时远程查询。
  // block 组先于限流和 WAF 执行；allow 组仅跳过限流。拒绝始终优先于放行。
  ipGroups: [],

  // 所有生产适配器都必须加载完整 SecLang/OWASP CRS 检查器。
  waf: {
    enabled: true,
    mode: "block",                   // "block"（拦截并返回403）| "monitor"（仅记录放行）
    engine: "crs",
    crs: { maxResponseBytes: 1024 * 1024, responseTooLarge: "reject" },
    inspectBody: true,
    // 规则完整运行在允许的请求体内；超过 maxBodyBytes 的请求直接返回 413。
    allowPaths: [],
    allowIps: [],
    // 自定义扩展规则（小白也能 3 行写规则）
    customRules: [
      // 示例：{ id: "custom-admin", target: "path", pattern: /^\/secret-admin/i, message: "禁止访问后台" }
    ]
  },

  // 路由与上游配置（精确匹配优先，其次最长前缀匹配，支持末尾 *）
  routes: [
    {
      pattern: "/health",
      target: "function:health",     // 指向内置业务函数
      methods: ["GET", "HEAD"]
    },
    {
      pattern: "/*",
      target: "https://httpbin.org", // 替换为你的源站地址，例如 https://api.yourdomain.com
      methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
      preserveHost: false,
      stripPrefix: false
    }
  ],

  // 安全响应头（自动附加到所有返回给浏览器的响应）
  securityHeaders: {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin"
  },

  // 可选静态错误页字符串，供无法直接导入 respond/*.html 的平台适配器使用。
  // errorPages: { "403": "<!doctype html><html>...</html>", "404": "...", "5xx": "..." }
};
