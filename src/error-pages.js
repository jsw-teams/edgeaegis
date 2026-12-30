export const DEFAULT_ERROR_PAGES = Object.freeze({
  "4xx": `<!doctype html><html lang="{{locale}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>EdgeAegis HTTP {{status}}</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#fafaf9;color:#27272a;font:16px/1.6 system-ui,sans-serif}.card{max-width:34rem;padding:28px;border:1px solid #e4e4e7;border-radius:12px;background:#fff}h1{margin:0 0 10px;font-size:1.35rem}p{margin:0;color:#52525b}</style></head><body><main class="card"><h1>{{heading}}</h1><p>{{message}}</p><p>HTTP {{status}}</p></main></body></html>`,
  "403": `<!doctype html><html lang="{{locale}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>EdgeAegis HTTP {{status}}</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#fafaf9;color:#27272a;font:16px/1.6 system-ui,sans-serif}.card{max-width:34rem;padding:28px;border:1px solid #e4e4e7;border-radius:12px;background:#fff}h1{margin:0 0 10px;font-size:1.35rem}p{margin:0;color:#52525b}.meta{margin-top:16px;font:12px/1.5 ui-monospace,monospace;color:#52525b}</style></head><body><main class="card"><h1>{{heading}}</h1><p>{{message}}</p><p class="meta">HTTP {{status}} {{ruleLabel}} {{ruleId}}</p></main></body></html>`,
  "404": `<!doctype html><html lang="{{locale}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>EdgeAegis HTTP 404</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#fafaf9;color:#27272a;font:16px/1.6 system-ui,sans-serif}.card{max-width:34rem;padding:28px;border:1px solid #e4e4e7;border-radius:12px;background:#fff}h1{margin:0 0 10px;font-size:1.35rem}p{margin:0 0 18px;color:#52525b}a{color:#294c3b}</style></head><body><main class="card"><h1>{{heading}}</h1><p>{{message}}</p><a href="/">{{action}}</a></main></body></html>`,
  "5xx": `<!doctype html><html lang="{{locale}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>EdgeAegis HTTP {{status}}</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#fafaf9;color:#27272a;font:16px/1.6 system-ui,sans-serif}.card{max-width:34rem;padding:28px;border:1px solid #e4e4e7;border-radius:12px;background:#fff}h1{margin:0 0 10px;font-size:1.35rem}p{margin:0;color:#52525b}.meta{margin-top:16px;font:12px/1.5 ui-monospace,monospace;color:#52525b}</style></head><body><main class="card"><h1>{{heading}}</h1><p>{{message}}</p><p class="meta">HTTP {{status}} {{errorLabel}} {{errorCode}}</p></main></body></html>`,
});

export const ERROR_MESSAGES = Object.freeze({
  en: Object.freeze({
    errorLabel: "Error",
    ruleLabel: "Rule",
    "4xx": { heading: "Request could not be processed", message: "Check the request and try again." },
    "403": { heading: "Request blocked by the security policy", message: "This request could not be completed." },
    "404": { heading: "Page not found", message: "The link may have changed or the address may be incorrect.", action: "Return to home" },
    "5xx": { heading: "Service temporarily unavailable", message: "Please try again later." },
  }),
  "zh-CN": Object.freeze({
    errorLabel: "错误",
    ruleLabel: "规则编号",
    "4xx": { heading: "请求无法处理", message: "请检查请求内容后重试。" },
    "403": { heading: "请求已被安全策略拦截", message: "此请求无法继续处理。" },
    "404": { heading: "找不到这个页面", message: "链接可能已更改或输入有误。", action: "返回首页" },
    "5xx": { heading: "服务暂时无法完成此请求", message: "请稍后重试。" },
  }),
  "zh-TW": Object.freeze({
    errorLabel: "錯誤",
    ruleLabel: "規則編號",
    "4xx": { heading: "無法處理此要求", message: "請檢查要求內容後再試一次。" },
    "403": { heading: "要求已遭安全政策封鎖", message: "目前無法繼續處理此要求。" },
    "404": { heading: "找不到此頁面", message: "連結可能已變更或網址輸入有誤。", action: "返回首頁" },
    "5xx": { heading: "服務暫時無法完成此要求", message: "請稍後再試。" },
  }),
  ja: Object.freeze({
    errorLabel: "エラー",
    ruleLabel: "ルール",
    "4xx": { heading: "リクエストを処理できません", message: "内容を確認して、もう一度お試しください。" },
    "403": { heading: "セキュリティポリシーによりブロックされました", message: "このリクエストを完了できません。" },
    "404": { heading: "ページが見つかりません", message: "リンクが変更されたか、URLに誤りがあります。", action: "ホームに戻る" },
    "5xx": { heading: "サービスを一時的に利用できません", message: "しばらくしてからもう一度お試しください。" },
  }),
  ko: Object.freeze({
    errorLabel: "오류",
    ruleLabel: "규칙",
    "4xx": { heading: "요청을 처리할 수 없습니다", message: "요청 내용을 확인한 후 다시 시도해 주세요." },
    "403": { heading: "보안 정책에 의해 요청이 차단되었습니다", message: "이 요청을 완료할 수 없습니다." },
    "404": { heading: "페이지를 찾을 수 없습니다", message: "링크가 변경되었거나 주소가 잘못되었을 수 있습니다.", action: "홈으로 돌아가기" },
    "5xx": { heading: "서비스를 일시적으로 사용할 수 없습니다", message: "잠시 후 다시 시도해 주세요." },
  }),
});

export const ERROR_CSP = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; script-src 'sha256-fxCESEQrGFVFR5y6oHrDbvcz6TEL+KJel1H4DyODI4Q='; style-src 'unsafe-inline'";

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]);
}

export function validateErrorPage(html, name = "error") {
  if (
    typeof html !== "string" ||
    new TextEncoder().encode(html).byteLength > 262144 ||
    !/<html\b/i.test(html)
  )
    throw new Error(`Static ${name} error page must be complete HTML under 256 KiB`);
  return html;
}

export function wantsHtml(request) {
  const accept = request.headers.get("accept") ?? "";
  if (accept.length > 8192) return false;
  let html = 0;
  let json = 0;
  for (const item of accept.split(",").slice(0, 64)) {
    const [type, ...parameters] = item.trim().toLowerCase().split(";");
    const parameter = parameters.find((entry) => entry.trim().startsWith("q="));
    const quality = parameter ? Number(parameter.trim().slice(2)) : 1;
    if (!Number.isFinite(quality) || quality < 0 || quality > 1) continue;
    if (type === "text/html" || type === "application/xhtml+xml") html = Math.max(html, quality);
    if (type === "application/json" || type === "application/*" || type === "*/*")
      json = Math.max(json, quality);
  }
  return html > 0 && html >= json;
}

export function selectErrorLocale(acceptLanguage = "") {
  if (typeof acceptLanguage !== "string" || acceptLanguage.length > 8192) return "en";
  const supported = [];
  for (const [index, part] of acceptLanguage.split(",").slice(0, 64).entries()) {
    const [rawTag, ...parameters] = part.trim().toLowerCase().split(";");
    if (!rawTag || rawTag === "*") continue;
    const qualityParameter = parameters.find((value) => /^\s*q=/i.test(value));
    const quality = qualityParameter ? Number(qualityParameter.trim().slice(2)) : 1;
    if (!Number.isFinite(quality) || quality <= 0 || quality > 1) continue;

    const tag = rawTag.replaceAll("_", "-");
    let locale;
    if (tag === "en" || tag.startsWith("en-")) locale = "en";
    else if (/^zh-(?:tw|hk|mo|hant)(?:-|$)/.test(tag)) locale = "zh-TW";
    else if (tag === "zh" || /^zh-(?:cn|sg|hans)(?:-|$)/.test(tag)) locale = "zh-CN";
    else if (tag === "ja" || tag.startsWith("ja-")) locale = "ja";
    else if (tag === "ko" || tag.startsWith("ko-")) locale = "ko";
    if (locale) supported.push({ locale, quality, index });
  }
  supported.sort((left, right) => right.quality - left.quality || left.index - right.index);
  return supported[0]?.locale ?? "en";
}

function pageKey(status) {
  if (status === 403 || status === 404) return String(status);
  return status >= 500 ? "5xx" : "4xx";
}

export function renderErrorPageHtml(status, errorCode, ruleId, htmlErrors = {}, locale = "en") {
  if (!Number.isInteger(status) || status < 400 || status > 599)
    throw new RangeError("Error page status must be in the 400–599 range");
  const key = pageKey(status);
  const resolvedLocale = Object.hasOwn(ERROR_MESSAGES, locale) ? locale : "en";
  const messages = ERROR_MESSAGES[resolvedLocale];
  const copy = messages[key];
  const html = htmlErrors[String(status)] ?? htmlErrors[key] ?? DEFAULT_ERROR_PAGES[key];
  validateErrorPage(html, key);
  return html.replace(/\{\{(status|errorCode|ruleId|locale|heading|message|action|errorLabel|ruleLabel)\}\}/g, (_match, name) => {
    const value = name === "status" ? status
      : name === "errorCode" ? errorCode
      : name === "ruleId" ? ruleId ?? ""
      : name === "locale" ? resolvedLocale
      : name === "heading" ? copy.heading
      : name === "message" ? copy.message
      : name === "action" ? copy.action ?? ""
      : name === "errorLabel" ? messages.errorLabel
      : messages.ruleLabel;
    return escapeHtml(value);
  });
}

/** Return a static, cache-disabled HTML page for browsers and JSON for API clients. */
export function createErrorPageResponse(request, status, errorCode, ruleId, htmlErrors = {}) {
  if (!Number.isInteger(status) || status < 400 || status > 599)
    throw new RangeError("Error page status must be in the 400–599 range");
  if (!wantsHtml(request)) {
    return new Response(request.method === "HEAD" ? null : JSON.stringify({
      error: errorCode,
      ...(ruleId ? { rule: ruleId } : {}),
    }), {
      status,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "x-robots-tag": "noindex, nofollow",
        vary: "Accept",
      },
    });
  }

  const locale = selectErrorLocale(request.headers.get("accept-language") ?? "");
  const page = renderErrorPageHtml(status, errorCode, ruleId, htmlErrors, locale);
  return new Response(request.method === "HEAD" ? null : page, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": ERROR_CSP,
      "x-content-type-options": "nosniff",
      "x-robots-tag": "noindex, nofollow",
      "referrer-policy": "no-referrer",
      vary: "Accept, Accept-Language",
    },
  });
}
