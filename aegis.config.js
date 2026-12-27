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
    maxBodyBytes: 1024 * 1024,       // 默认请求体上限 1MB；路由可提高到完整 CRS 支持的 16MB
    maxBufferedBodyBytes: 16 * 1024 * 1024, // 每实例共享缓冲预算；更大的单次请求串行分块读入
    maxUrlLength: 2048,              // URL 最大长度
    maxHeadersCount: 64,             // 标准化后的请求头名称数量上限
    maxConcurrentRequests: 128,      // 单实例正在执行的请求上限
    maxQueuedRequests: 128,          // bounded shared queue split into three fair lanes
    maxQueuedPerClient: 16,          // prevent one trusted source from occupying the whole queue
    maxQueueWaitMs: 25,               // keep burst smoothing below one request timeout window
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
    failureStatuses: [502, 503, 504, 598, 599]
  },

  // Fetch 反代对应 NGINX proxy_* 设置。上游响应默认流式透传；CRS 响应体
  // 检查仍按 waf.crs.maxResponseBytes 有界读取，超限时失败关闭。
  proxy: {
    connectTimeoutMs: 10000,
    sendTimeoutMs: 10000,
    readTimeoutMs: 30000,
    // Large or otherwise unbuffered bodies are streamed to the upstream with
    // back pressure; the shared WAF still inspects requests before proxying.
    requestBuffering: "off",
    responseBuffering: "off",
    maxConcurrentPerOrigin: 16,
    maxQueuedPerOrigin: 32,
    upstreamQueueWaitMs: 25,
    maxResponseBufferBytes: 1024 * 1024,
    forwardHeaders: true,
    requestHeaders: {},
    removeRequestHeaders: [],
    responseHeaders: {},
    hideResponseHeaders: [],
    redirect: "off",
    nextUpstream: {
      tries: 3,
      statuses: [],
      retryNonIdempotent: false
    }
  },

  // 免费边缘函数可直接使用的 CIDR 组，无需付费平台 IP Group API 或运行时远程查询。
  // block 组先于限流和 WAF 执行；allow 组仅跳过限流。拒绝始终优先于放行。
  ipGroups: [],

  // L2 默认开启；路由会自动获得稳定 ID，成功请求用于学习速率基线和客户端突发分布。
  adaptiveProtection: {
    windowMs: 5 * 60 * 1000,
    baselineWindowMs: 60 * 60 * 1000,
    minTrainingMinutes: 10,
    maxRoutes: 256,
    maxClients: 1024,
    minAccepted: 100,
    minConfirmed: 5,
    minClients: 10,
    minAnomalyRpm: 30
  },

  // 共享的上游 WAF 控制 API。L0 确认临时封禁后异步发送 IP 与 TTL；
  // L2 只发送去标识化聚合证据，API 可回传有版本和短 TTL 的 L0 策略。
  // 所有消息经有界、合并的实例队列发送；token 只从云平台密钥读取。
  upstreamWafApi: {
    endpoint: "",
    tokenBinding: "EDGEAEGIS_UPSTREAM_WAF_TOKEN",
    service: "edgeaegis",
    timeoutMs: 1500,
    ipBlockTtlSeconds: 300,
    acceptPolicies: true
  },

  // 所有平台使用相同完整 SecLang/OWASP CRS 引擎；大正文使用有界流式检测路径。
  waf: {
    enabled: true,
    mode: "block",                   // "block"（拦截并返回403）| "monitor"（仅记录放行）
    engine: "crs",
    crs: {
      maxResponseBytes: 1024 * 1024,
      responseTooLarge: "reject",
      maxRequestBodyBytes: 16 * 1024 * 1024,
    },
    inspectBody: true,
    // 路由可配置不同 maxBodyBytes；完整 CRS 支持的请求体上限为 16 MiB。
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
      adaptiveId: "api",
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
