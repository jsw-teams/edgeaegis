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
    banSeconds: 300,                 // 触发限流或多次攻击后的封禁时长（秒）
    attackThreshold: 3               // 60 秒内命中 3 次 WAF 拦截即自动临时封禁
  },

  // 免费边缘函数可直接使用的 CIDR 组，无需付费平台 IP Group API 或运行时远程查询。
  // block 组先于限流和 WAF 执行；allow 组绕过限流与 WAF。拒绝始终优先于放行。
  ipGroups: [],

  // 同一请求只运行所选规则引擎；轻量规则适合 10ms CPU 免费 Worker 预算。
  waf: {
    enabled: true,
    mode: "block",                   // "block"（拦截并返回403）| "monitor"（仅记录放行）
    // 可选：设为 "crs" 启用完整 SecLang/OWASP CRS（需安装依赖并构建 native 引擎）
    // engine: "crs",
    // crs: { maxResponseBytes: 1024 * 1024 },
    inspectBody: true,               // 是否检测 JSON/表单请求体
    maxInspectBodyBytes: 65536,      // 仅扫描前 64KB 请求体，避免大文本拖慢 CPU
    rules: {
      sqli: true,                    // SQL 注入防护
      xss: true,                     // XSS 跨站脚本防护
      pathTraversal: true,           // 目录穿越 (../) 防护
      cmdInjection: true,            // 系统命令注入防护
      ssrf: true,                    // 内网地址/云元数据 SSRF 防护
      sensitiveFiles: true,          // .env / .git / wp-config 等敏感探测拦截
      badBots: true                  // 常见恶意扫描器 UA 拦截
    },
    // 白名单路径（命中直接 Fast-Path 放行，跳过 WAF 扫描）
    allowPaths: ["/health", "/robots.txt", "/favicon.ico"],
    // 白名单 IP（支持精确 IP）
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
