export const DEFAULT_ERROR_PAGES = Object.freeze({
  "4xx": `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HTTP {{status}} · EdgeAegis</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#fafaf9;color:#27272a;font:16px/1.6 system-ui,sans-serif}.card{max-width:34rem;padding:28px;border:1px solid #e4e4e7;border-radius:12px;background:#fff}h1{margin:0 0 10px;font-size:1.35rem}p{margin:0;color:#52525b}</style></head><body><main class="card"><h1>请求无法处理</h1><p>请检查请求内容后重试。</p><p>HTTP {{status}}</p></main></body></html>`,
  "403": `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HTTP {{status}} · EdgeAegis</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#fafaf9;color:#27272a;font:16px/1.6 system-ui,sans-serif}.card{max-width:34rem;padding:28px;border:1px solid #e4e4e7;border-radius:12px;background:#fff}h1{margin:0 0 10px;font-size:1.35rem}p{margin:0;color:#52525b}.meta{margin-top:16px;font:12px/1.5 ui-monospace,monospace;color:#52525b}</style></head><body><main class="card"><h1>请求已被安全策略拦截</h1><p>此请求无法继续处理。</p><p class="meta">HTTP {{status}} · {{ruleId}}</p></main></body></html>`,
  "404": `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HTTP 404 · EdgeAegis</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#fafaf9;color:#27272a;font:16px/1.6 system-ui,sans-serif}.card{max-width:34rem;padding:28px;border:1px solid #e4e4e7;border-radius:12px;background:#fff}h1{margin:0 0 10px;font-size:1.35rem}p{margin:0 0 18px;color:#52525b}a{color:#294c3b}</style></head><body><main class="card"><h1>找不到这个页面</h1><p>链接可能已更改或输入有误。</p><a href="/">返回首页</a></main></body></html>`,
  "5xx": `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HTTP {{status}} · EdgeAegis</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#fafaf9;color:#27272a;font:16px/1.6 system-ui,sans-serif}.card{max-width:34rem;padding:28px;border:1px solid #e4e4e7;border-radius:12px;background:#fff}h1{margin:0 0 10px;font-size:1.35rem}p{margin:0;color:#52525b}.meta{margin-top:16px;font:12px/1.5 ui-monospace,monospace;color:#52525b}</style></head><body><main class="card"><h1>服务暂时无法完成此请求</h1><p>请稍后重试。</p><p class="meta">HTTP {{status}} · {{errorCode}}</p></main></body></html>`,
});

const ERROR_CSP = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; style-src 'unsafe-inline'";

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

function pageKey(status) {
  if (status === 403 || status === 404) return String(status);
  return status >= 500 ? "5xx" : "4xx";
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

  const key = pageKey(status);
  const html = htmlErrors[String(status)] ?? htmlErrors[key] ?? DEFAULT_ERROR_PAGES[key];
  validateErrorPage(html, key);

  const page = html.replace(/\{\{(status|errorCode|ruleId)\}\}/g, (_match, name) =>
    escapeHtml(name === "status" ? status : name === "errorCode" ? errorCode : ruleId ?? ""),
  );
  return new Response(request.method === "HEAD" ? null : page, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": ERROR_CSP,
      "x-content-type-options": "nosniff",
      "x-robots-tag": "noindex, nofollow",
      "referrer-policy": "no-referrer",
      vary: "Accept",
    },
  });
}
