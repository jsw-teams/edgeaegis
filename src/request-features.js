const ENCODER = new TextEncoder();
const DEEP_WINDOW_CHARS = 16 * 1024;
const DEEP_OVERLAP_CHARS = 4 * 1024;
const DEFAULT_DEEP_SCAN_CHARS = 64 * 1024;
const DEFAULT_LEXICAL_SCAN_BYTES = 128 * 1024;
const FEATURE_HINT_PATTERN = /(?:<\?php|<\?=|\binformation_schema\b|\bbenchmark\s*\(|\bsleep\s*\(|\b(?:union|select|insert|update|delete|drop)\b|<|\b(?:javascript|vbscript)\s*:|\bon[a-z]{2,24}\s*=|\.\.|\/etc\/|\.env\b|\.git\b|\.svn\b|php:\/\/|file:\/\/|\$\(|`|\bcurl\b|\bwget\b|\bpython\b|\bperl\b|\bpowershell\b|\bbash\b|\bsh\s+-c\b|\bcmd(?:\.exe)?\b|\bnc\b|169\.254\.169\.254|127\.0\.0\.1|metadata\.google\.internal|\blocalhost\b|::1|:\/\/|\b(?:assert|system|passthru|shell_exec)\s*\(|\$\{\s*jndi|\b(?:ognl|classloader)\b|runtime\.getruntime\s*\(|__proto__|constructor\.constructor|child_process|process\.mainmodule|\brequire\s*\()/gi;
const CONFIRMED_SIGNATURES = Object.freeze([
  ["edge-partial-sqli-union-select", "sqli", "942100", /(?:^|[?&=\s"'(])(?:\d{1,10}|['"])\s*union(?:\s+all)?\s+select\b[\s\S]{0,128}\bfrom\s+[a-z_$][\w$]*\b/i],
  ["edge-partial-protocol-nul", "protocol", undefined, /\u0000/],
  ["edge-partial-lfi-path", "lfi", "930110", /\.\.(?:\/|\\)/i],
  ["edge-partial-restricted-file", "lfi", "930120", /\/etc\/(?:passwd|shadow)(?:[\/?#\s]|$)/i],
  ["edge-partial-sensitive-file", "lfi", undefined, /(?:^|\/)\.(?:env|git|svn)(?:[\/?#\s]|$)/i],
  ["edge-partial-rce-command", "rce", undefined, /(?:\$\(\s*(?:curl|wget|bash|sh|python|perl|nc)\b|`(?:curl|wget|bash|sh|python|perl|nc)\b[^`]*`|(?:^|[;|&\r\n])\s*(?:curl|wget|bash|sh|powershell|cmd(?:\.exe)?|nc)\b|\b(?:bash|sh)\s+-c\b)/i],
  ["edge-partial-ssrf-metadata", "ssrf", "934110", /(?:^|[?&\s"'{}])(?:url|uri|endpoint|target|redirect|callback|webhook|fetch|dest|destination)\s*["']?\s*[:=]\s*["']?(?:https?:\/\/)?(?:169\.254\.169\.254|metadata\.google\.internal)(?:[\/:?#\s"'&}]|$)/i],
  ["edge-partial-ssrf-loopback", "ssrf", undefined, /(?:^|[?&\s"'{}])(?:url|uri|endpoint|target|redirect|callback|webhook|fetch|dest|destination)\s*["']?\s*[:=]\s*["']?(?:https?:\/\/)?(?:127\.0\.0\.1|localhost|\[?::1\]?)(?:[\/:?#\s"'&}]|$)/i],
  ["edge-partial-php-wrapper", "php", undefined, /(?:<\?(?:php|=)|\bphp:\/\/(?:input|filter))/i],
  ["edge-partial-java-jndi", "java", "944150", /\$\{\s*jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop|http)s?:/i],
  ["edge-partial-node-exec", "node", undefined, /(?:child_process\.(?:exec|spawn|execsync|spawnsync)|process\.mainmodule\.require\s*\(\s*["']child_process["']\s*\))/i],
]);

function decodeVisibleEncodings(value) {
  let result = value;
  if (result.includes("%")) {
    for (let pass = 0; pass < 2; pass++) {
      const decoded = result.replace(/%([0-9a-f]{2})/gi, (_, byte) => String.fromCharCode(Number.parseInt(byte, 16)));
      if (decoded === result) break;
      result = decoded;
    }
  }
  if (result.includes("&")) {
    result = result.replace(/&(?:lt|#0*60|#x0*3c);/gi, "<")
      .replace(/&(?:gt|#0*62|#x0*3e);/gi, ">")
      .replace(/&(?:colon|#0*58|#x0*3a);/gi, ":");
  }
  return result.toLowerCase();
}

function collectLexicalFamilies(raw, families) {
  const value = decodeVisibleEncodings(raw);
  const candidates = new Set();
  FEATURE_HINT_PATTERN.lastIndex = 0;
  let match;
  let matches = 0;
  while ((match = FEATURE_HINT_PATTERN.exec(value)) && matches++ < 64) {
    const token = match[0];
    if (/^(?:union|select|insert|update|delete|drop|information_schema|benchmark|sleep)/.test(token)) candidates.add("sqli");
    else if (token === "<" || /^(?:javascript|vbscript|on[a-z])/.test(token)) candidates.add("xss");
    else if (/^(?:\.\.|\/etc\/|\.env|\.git|\.svn|php:\/\/|file:\/\/)/.test(token)) {
      candidates.add("lfi");
      if (token === "php://") candidates.add("php");
    }
    else if (/^(?:\$\(|`|curl|wget|python|perl|powershell|bash|sh\s+-c|cmd|nc)/.test(token)) candidates.add("rce");
    else if (/^(?:169\.254\.169\.254|127\.0\.0\.1|metadata\.google\.internal|localhost|::1)/.test(token)) candidates.add("ssrf");
    else if (token === "://") candidates.add("rfi");
    else if (/^(?:<\?php|<\?=|assert|system|passthru|shell_exec)/.test(token)) candidates.add("php");
    else if (/^(?:\$\{\s*jndi|ognl|classloader|runtime)/.test(token)) candidates.add("java");
    else if (/^(?:__proto__|constructor|child_process|process\.mainmodule|require)/.test(token)) candidates.add("node");
  }
  FEATURE_HINT_PATTERN.lastIndex = 0;
  if (value.includes("\u0000")) candidates.add("protocol");
  for (const family of candidates) families.add(family);
  return { value, candidates };
}

/**
 * Incremental, bounded request feature extraction. Lexical indicators are
 * gathered over the complete stream; expensive libinjection checks are capped
 * to bounded overlapping windows. Only feature names and byte counts survive.
 */
export function createRequestFeatureScanner({
  inspectInjectionText = () => ({}),
  maxDeepScanChars = DEFAULT_DEEP_SCAN_CHARS,
  maxLexicalScanBytes = DEFAULT_LEXICAL_SCAN_BYTES,
  stopOnHit = false,
} = {}) {
  const decoder = new TextDecoder("utf-8");
  const families = new Set(["protocol", "generic"]);
  const hits = [];
  const writeResult = { hits };
  const hitIds = new Set();
  let totalBytes = 0;
  let lexicalScanBytes = 0;
  let totalChars = 0;
  let deepScanChars = 0;
  let detectorFailures = 0;
  let carry = "";
  let deepBuffer = "";
  let finished = false;
  let binary = false;
  let prefix;
  let prefixSize = 0;
  let dnsBody = false;

  function inspectDeepWindow(text) {
    if (!text) return;
    try {
      const decoded = decodeVisibleEncodings(text);
      const maybeSql = /(?:\b(?:union|select|insert|update|delete|drop|sleep|benchmark|information_schema|or|and)\b|['"`;]|--|\/\*|\b\d+\s*=\s*\d+)/i.test(decoded);
      const maybeXss = /(?:<|javascript|vbscript|\bon[a-z]{2,24}\s*=)/i.test(decoded);
      if (!maybeSql && !maybeXss) return;
      const result = inspectInjectionText(decoded, { sqli: maybeSql, xss: maybeXss }) || {};
      if (result.sqli?.matched) {
        families.add("sqli");
        if (!hitIds.has("stream-libinjection-sqli")) {
          hitIds.add("stream-libinjection-sqli");
          hits.push({ id: "stream-libinjection-sqli", family: "sqli", crsRuleId: "942100", fingerprint: String(result.sqli.fingerprint || "").slice(0, 8) });
        }
      }
      if (result.xss === true) {
        families.add("xss");
        if (!hitIds.has("stream-libinjection-xss")) {
          hitIds.add("stream-libinjection-xss");
          hits.push({ id: "stream-libinjection-xss", family: "xss", crsRuleId: "941100" });
        }
      }
    } catch {
      // A detector instance failure is recorded as reduced coverage by the caller;
      // it must not crash the business handler or the shared edge entry.
      detectorFailures += 1;
    }
  }

  function addText(text) {
    if (!text) return;
    totalChars += text.length;
    for (let offset = 0; offset < text.length; offset += DEEP_WINDOW_CHARS) {
      const part = text.slice(offset, offset + DEEP_WINDOW_CHARS);
      const combined = carry + part;
      const { value: decoded, candidates } = collectLexicalFamilies(combined, families);
      for (const [id, family, crsRuleId, signature] of CONFIRMED_SIGNATURES) {
        if (!candidates.has(family) || (binary && family === "protocol")) continue;
        if (hitIds.has(id) || !signature.test(decoded)) continue;
        hitIds.add(id);
        families.add(family);
        hits.push({ id, family, ...(crsRuleId ? { crsRuleId } : {}), detector: "high-confidence-signature" });
      }
      if (stopOnHit && hits.length) return;
      carry = combined.slice(-DEEP_OVERLAP_CHARS);
      if (binary) continue;
      if (deepScanChars >= maxDeepScanChars) {
        deepBuffer = (deepBuffer + part).slice(-DEEP_WINDOW_CHARS);
        continue;
      }
      deepBuffer += part;
      while (deepBuffer.length >= DEEP_WINDOW_CHARS && deepScanChars + DEEP_WINDOW_CHARS <= maxDeepScanChars) {
        inspectDeepWindow(deepBuffer.slice(0, DEEP_WINDOW_CHARS));
        deepScanChars += DEEP_WINDOW_CHARS;
        if (stopOnHit && hits.length) return;
        deepBuffer = deepBuffer.slice(DEEP_WINDOW_CHARS - DEEP_OVERLAP_CHARS);
      }
      if (deepScanChars >= maxDeepScanChars) deepBuffer = deepBuffer.slice(-DEEP_WINDOW_CHARS);
    }
  }

  function write(chunk) {
    if (finished) throw new Error("request feature scanner is already finished");
    const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    totalBytes += bytes.byteLength;
    if (prefix) {
      const take = Math.min(prefix.length - prefixSize, bytes.length);
      prefix.set(bytes.subarray(0, take), prefixSize);
      prefixSize += take;
      if (prefixSize < prefix.length) return writeResult;
      binary = isBinaryPrefix(prefix, dnsBody);
      scan(prefix);
      prefix = undefined;
      scan(bytes.subarray(take));
    } else scan(bytes);
    return writeResult;
  }

  function scan(bytes) {
    const remaining = Math.max(0, maxLexicalScanBytes - lexicalScanBytes);
    const scanned = bytes.subarray(0, remaining);
    if (scanned.byteLength) {
      lexicalScanBytes += scanned.byteLength;
      addText(decoder.decode(scanned, { stream: true }));
    }
  }

  function finish() {
    if (!finished) {
      if (prefixSize && prefix) {
        if (dnsBody && prefixSize >= 8) binary = isBinaryPrefix(prefix.subarray(0, prefixSize), true);
        scan(prefix.subarray(0, prefixSize));
      }
      addText(decoder.decode());
      if (deepBuffer.length && totalChars <= maxDeepScanChars && !(stopOnHit && hits.length)) {
        const finalWindow = deepBuffer.slice(-DEEP_WINDOW_CHARS);
        inspectDeepWindow(finalWindow);
        deepScanChars += finalWindow.length;
      }
      finished = true;
    }
    return snapshot();
  }

  function addFamily(family) {
    if (typeof family === "string" && /^[a-z][a-z0-9-]{0,31}$/.test(family)) {
      families.add(family);
    }
  }

  function beginBody(isDns = false) {
    dnsBody = isDns;
    prefix = new Uint8Array(12);
    prefixSize = 0;
  }

  function snapshot() {
    return Object.freeze({
      bytes: totalBytes,
      lexicalScanBytes,
      lexicalScanComplete: lexicalScanBytes === totalBytes && totalBytes <= maxLexicalScanBytes,
      chars: totalChars,
      deepScanChars,
      completeDeepScan: finished && lexicalScanBytes === totalBytes && totalChars <= maxDeepScanChars && detectorFailures === 0 &&
        !families.has("binary-content") && !families.has("encoded-content"),
      detectorFailures,
      families: Object.freeze([...families]),
      hits: Object.freeze(hits.map((hit) => Object.freeze({ ...hit }))),
      finished,
    });
  }

  return Object.freeze({ write, finish, snapshot, addFamily, beginBody });
}

function isBinaryPrefix(bytes, dnsBody) {
  if (bytes[0] === 0x1f && bytes[1] === 0x8b && bytes[2] === 8 && !(bytes[3] & 0xe0)) return true;
  if ((bytes[0] & 0x0f) === 8 && (bytes[0] >>> 4) <= 7 && (((bytes[0] << 8) | bytes[1]) % 31) === 0) return true;
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
      bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a) return true;
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return true;
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38 &&
      (bytes[4] === 0x37 || bytes[4] === 0x39) && bytes[5] === 0x61) return true;
  if (bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 3 && bytes[3] === 4) return true;
  if (bytes[0] === 0 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d) return true;
  if (bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46 && bytes[4] === 0x2d) return true;
  if (bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) return true;
  if (dnsBody && bytes.length >= 8) {
    const flags = (bytes[2] << 8) | bytes[3];
    const questions = (bytes[4] << 8) | bytes[5];
    const answers = (bytes[6] << 8) | bytes[7];
    return (flags & 0xf800) === 0 && questions === 1 && answers === 0;
  }
  return false;
}

export function createRequestFeatureScannerForRequest(request, options = {}) {
  const scanner = createRequestFeatureScanner(options);
  const url = new URL(request.url);
  let requestMetadata = `${url.pathname}\n${url.search}\n`;
  for (const [name, value] of request.headers) requestMetadata += `${name}: ${value}\n`;
  scanner.write(ENCODER.encode(requestMetadata));
  const userAgent = (request.headers.get("user-agent") || "").toLowerCase();
  if (/\b(?:sqlmap|nikto|nessus|masscan|nmap|acunetix|dirbuster|gobuster|wpscan|zgrab|nuclei)\b/.test(userAgent))
    scanner.addFamily?.("scanner");
  if (request.headers.has("cookie") || request.headers.has("authorization")) scanner.addFamily?.("session");
  const contentType = (request.headers.get("content-type") || "").toLowerCase();
  const contentEncoding = (request.headers.get("content-encoding") || "identity").toLowerCase();
  const binaryHint = /^(?:application\/(?:octet-stream|pdf|zip|gzip|x-gzip|wasm|dns-message|x-dns-message)|image\/|video\/|audio\/)/.test(contentType);
  if (binaryHint)
    scanner.addFamily?.("binary-content");
  if (contentEncoding && contentEncoding !== "identity") scanner.addFamily?.("encoded-content");
  if (contentEncoding !== "identity" || binaryHint)
    scanner.beginBody(/^application\/(?:x-)?dns-message(?:;|$)/.test(contentType));
  return scanner;
}

export function requestFeatureFamilies(request, bodyBytes, inspectInjectionText, stopOnHit = false) {
  const scanner = createRequestFeatureScannerForRequest(request, { inspectInjectionText, stopOnHit });
  if (bodyBytes?.byteLength) scanner.write(bodyBytes);
  const result = scanner.finish();
  return result;
}
