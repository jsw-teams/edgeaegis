/**
 * 零依赖、无 WASM 预编译轻量 WAF 引擎
 *
 * 性能优化设计：
 * 1. 启动期一次编译所有规则正则，请求期零正则编译开销。
 * 2. 两阶段检测（Fast Prefilter -> Regex）：
 *    对常规输入先做特征预筛，必要时再执行相应类别的正则规则。
 * 3. 零回溯 ReDoS 安全正则：避免嵌套量词，所有正则均线性时间收敛。
 */

// 危险字符快速预筛（若纯字母数字和常见路径符，直接跳过大部分检测）
const SUSPICIOUS_PATH_RE = /(?:\.\.|%2e|%2f|%5c|%00|\.(?:env|git|svn|bak|sql|ini|htaccess)|wp-config|etc\/passwd)/i;
const SUSPICIOUS_INPUT_RE = /['"<>;=`$\\\r\n]|(?:union|select|insert|update|delete|drop|script|on[a-z]+|eval|exec|169\.254\.|127\.0\.0\.1|localhost|https?:\/\/|\/\/)/i;
const URL_CANDIDATE_RE = /(?:https?:)?\/\/[^\s<>"'`]{1,2048}/gi;

import { parseCidr, parseIp, isIpInCidr } from "./ip-address.js";

const PRIVATE_NETWORKS = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
  "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "::/128", "::1/128",
  "fc00::/7", "fe80::/10"
].map(parseCidr);

const BUILTIN_RULES = [
  {
    id: "waf-path-traversal",
    group: "pathTraversal",
    targets: ["path", "query"],
    pattern: /(?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e(?:%2f|%5c|\/|\\)|\/etc\/(?:passwd|shadow|hosts)|\\windows\\system32/i,
    message: "Path traversal attempt detected"
  },
  {
    id: "waf-sensitive-files",
    group: "sensitiveFiles",
    targets: ["path"],
    pattern: /(?:^|\/)(?:\.env(?:\.|$)|\.git(?:\/|$)|\.svn(?:\/|$)|\.htaccess|wp-config\.php|phpinfo\.php|composer\.(?:json|lock)|id_rsa$)/i,
    message: "Sensitive file probe blocked"
  },
  {
    id: "waf-sqli",
    group: "sqli",
    targets: ["query", "body"],
    pattern: /(?:\bunion\s+(?:all\s+)?select\b|\bselect\s+[\w*,()\s]{1,60}\bfrom\b|\b(?:insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+(?:table|database))\b|(?:['"`]\s*)?(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?)|['"`]\s*(?:or|and)\s+['"`][^'"`]{1,16}['"`]\s*=\s*['"`][^'"`]{1,16}(?:['"`]|$|[&;\s])|(?:['"`]\s*|\(\s*|\b\d+\s+)(?:or|and)\s+\(?\s*true\b|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\binformation_schema\b)/i,
    message: "SQL injection pattern detected"
  },
  {
    id: "waf-xss",
    group: "xss",
    targets: ["query", "body"],
    pattern: /<\s*script\b|javascript\s*:|vbscript\s*:|<[^>]{0,256}\bon[a-z]{2,24}\s*=|(?:^|[?&;=\s"'`])on[a-z]{2,24}\s*=\s*(?:(?:javascript|vbscript)\s*:|[a-z_$][\w$]*\s*\()|<\s*(?:iframe|object|embed|svg)\b[^>]*?(?:src|on[a-z]{2,24}\s*=)/i,
    message: "Cross-site scripting (XSS) pattern detected"
  },
  {
    id: "waf-cmd-injection",
    group: "cmdInjection",
    targets: ["query", "body"],
    pattern: /(?:[;\r\n|`]\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|python|perl|php)\b|\$\(\s*(?:cat|id|whoami|curl|wget|sh|bash)\b|\b(?:bash|sh)\s+-c\s+|\b(?:curl|wget)\s+https?:\/\/)/i,
    message: "OS command injection pattern detected"
  },
  {
    id: "waf-ssrf",
    group: "ssrf",
    targets: ["query", "body"],
    pattern: /(?:https?:)?\/\//i,
    message: "SSRF / internal metadata target blocked"
  },
  {
    id: "waf-bad-bots",
    group: "badBots",
    targets: ["ua"],
    pattern: /\b(?:sqlmap|nikto|nessus|masscan|nmap|acunetix|dirbuster|gobuster|wpscan|zgrab|nuclei)\b/i,
    message: "Known security scanner user-agent blocked"
  }
];

function decodeHtmlEntities(input) {
  const named = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", colon: ":", tab: "\t", newline: "\n" };
  return input.replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|([a-z]{2,10}));/gi, (entity, decimal, hex, name) => {
    if (decimal || hex) {
      const point = Number.parseInt(decimal || hex, decimal ? 10 : 16);
      try { return point > 0 && point <= 0x10ffff ? String.fromCodePoint(point) : entity; } catch { return entity; }
    }
    return named[name.toLowerCase()] ?? entity;
  });
}

function normalizeInput(input) {
  if (!input) return "";
  let value = String(input);
  for (let pass = 0; pass < 3; pass++) {
    let next = value;
    if (next.includes("%")) {
      try { next = decodeURIComponent(next.replace(/\+/g, " ").replace(/%(?![0-9a-f]{2})/gi, "%25")); }
      catch { next = next.replace(/%([0-9a-f]{2})/gi, (_, byte) => String.fromCharCode(Number.parseInt(byte, 16))); }
    }
    next = decodeHtmlEntities(next);
    if (next === value) break;
    value = next;
  }
  return value
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\u0000/g, "");
}

function isPrivateAddress(hostname) {
  const value = hostname.startsWith("[") && hostname.endsWith("]")
    ? hostname.slice(1, -1)
    : hostname;
  let address;
  try { address = parseIp(value); } catch { return false; }
  if (address.isIPv4MappedAddress()) address = address.toIPv4Address();
  return PRIVATE_NETWORKS.some(([network, prefix]) => isIpInCidr(address, network, prefix));
}

function containsUnsafeUrl(input) {
  URL_CANDIDATE_RE.lastIndex = 0;
  for (const match of input.matchAll(URL_CANDIDATE_RE)) {
    const candidate = match[0].startsWith("//") ? `http:${match[0]}` : match[0];
    let url;
    try { url = new URL(candidate); } catch { continue; }
    const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
    if (hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local") ||
        hostname.endsWith(".internal") || hostname === "metadata.google.internal") return true;
    if (isPrivateAddress(hostname)) return true;
  }
  return false;
}

function ruleMatches(rule, input) {
  if (rule.id === "waf-ssrf") return containsUnsafeUrl(input);
  rule.pattern.lastIndex = 0;
  if (rule.id === "waf-xss") {
    const compactProtocol = input.replace(/[\x00-\x20]/g, "");
    if (/(?:javascript|vbscript):/i.test(compactProtocol)) return true;
  }
  return rule.pattern.test(input);
}

export function createWafEngine(wafConfig = {}) {
  const enabled = wafConfig.enabled !== false;
  const mode = wafConfig.mode === "monitor" ? "monitor" : "block";
  const ruleSwitches = wafConfig.rules || {};
  const allowPaths = new Set(wafConfig.allowPaths || []);
  const allowIps = new Set(wafConfig.allowIps || []);

  // 启动期按目标分类预分组，避免请求期遍历无关规则
  const pathRules = [];
  const queryRules = [];
  const bodyRules = [];
  const uaRules = [];
  const headerRules = [];
  const customRules = Array.isArray(wafConfig.customRules) ? wafConfig.customRules : [];
  const inspectCustomPath = customRules.some((rule) => rule?.target === "path");
  const inspectCustomQuery = customRules.some((rule) => rule?.target === "query");
  const inspectCustomBody = customRules.some((rule) => rule?.target === "body");

  if (wafConfig.includeBuiltinRules !== false) {
    for (const rule of BUILTIN_RULES) {
      if (ruleSwitches[rule.group] === false) continue;
      if (rule.targets.includes("path")) pathRules.push(rule);
      if (rule.targets.includes("query")) queryRules.push(rule);
      if (rule.targets.includes("body")) bodyRules.push(rule);
      if (rule.targets.includes("ua")) uaRules.push(rule);
    }
  }

  for (const custom of customRules) {
    if (!custom || !custom.id || !(custom.pattern instanceof RegExp)) continue;
    const entry = {
      id: String(custom.id),
      group: "custom",
      pattern: custom.pattern,
      message: custom.message || "Blocked by custom rule"
    };
    const target = custom.target || "path";
    if (target === "path") pathRules.push(entry);
    else if (target === "query") queryRules.push(entry);
    else if (target === "body") bodyRules.push(entry);
    else if (target === "ua") uaRules.push(entry);
    else if (target === "headers") headerRules.push(entry);
  }

  return {
    enabled,
    mode,
    inspectBody: wafConfig.inspectBody !== false,
    maxInspectBodyBytes: Math.min(262144, Math.max(1024, wafConfig.maxInspectBodyBytes ?? 65536)),
    inspectHeaders: headerRules.length > 0,

    isAllowlisted(pathname, clientIp) {
      return allowPaths.has(pathname) || (clientIp ? allowIps.has(clientIp) : false);
    },

    inspect({ pathname, search, userAgent, bodyText, headers }) {
      if (!enabled) return null;

      // 1. User-Agent 检测（极短字符串，直接匹配）
      if (userAgent && uaRules.length) {
        for (let i = 0; i < uaRules.length; i++) {
          if (ruleMatches(uaRules[i], userAgent)) {
            return { matched: true, rule: uaRules[i], target: "ua" };
          }
        }
      }

      // 2. Custom header rules are small, explicit checks over the request headers.
      if (headers && headerRules.length) {
        for (let i = 0; i < headerRules.length; i++) {
          if (headerRules[i].pattern.test(headers)) {
            return { matched: true, rule: headerRules[i], target: "headers" };
          }
        }
      }

      // 3. Path 检测（Fast Prefilter 短路）
      if (pathname && pathRules.length) {
        const decodedPath = normalizeInput(pathname);
        if (SUSPICIOUS_PATH_RE.test(pathname) || SUSPICIOUS_PATH_RE.test(decodedPath) || inspectCustomPath) {
          for (let i = 0; i < pathRules.length; i++) {
            if (ruleMatches(pathRules[i], pathname) || ruleMatches(pathRules[i], decodedPath)) {
              return { matched: true, rule: pathRules[i], target: "path" };
            }
          }
        }
      }

      // 4. Query 检测（Fast Prefilter 短路；自定义查询规则始终执行）
      if (search && search.length > 1 && queryRules.length) {
        const decodedQuery = normalizeInput(search);
        if (SUSPICIOUS_INPUT_RE.test(decodedQuery) || SUSPICIOUS_PATH_RE.test(decodedQuery) || inspectCustomQuery) {
          for (let i = 0; i < queryRules.length; i++) {
            if (ruleMatches(queryRules[i], decodedQuery)) {
              return { matched: true, rule: queryRules[i], target: "query" };
            }
          }
        }
      }

      // 5. Body 检测（仅对文本/JSON/表单且限制长度）
      if (bodyText && bodyRules.length) {
        const normalizedBody = normalizeInput(bodyText);
        if (SUSPICIOUS_INPUT_RE.test(normalizedBody) || SUSPICIOUS_PATH_RE.test(normalizedBody) || inspectCustomBody) {
          for (let i = 0; i < bodyRules.length; i++) {
            if (ruleMatches(bodyRules[i], normalizedBody)) {
              return { matched: true, rule: bodyRules[i], target: "body" };
            }
          }
        }
      }

      return null;
    }
  };
}
