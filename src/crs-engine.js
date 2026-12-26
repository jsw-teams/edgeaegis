import { compileSecLang, executeSecLang as executeSecLangWithDiagnostics } from "../scr/seclang/index.js";
import { parseSecLangSyntax } from "../scr/seclang/syntax.js";
import { createInjectionDetectorsSync } from "../scr/seclang/libinjection.js";
import { createPCRE2BackendSync } from "../scr/seclang/pcre2.js";
import { literalPrefilterBundleDigest, literalPrefilterMatcherPlan } from "../scr/seclang/prefilter-plans.js";
import { findLastCrsSetupInsertionIndex } from "./crs-ast.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const NON_BYTE_CHARACTER = /[^\x00-\xff]/;
const BINARY_RESPONSE_TYPE = /^(?:image|video|audio|font)\//i;
const BINARY_APPLICATION_TYPES = new Set([
  "application/octet-stream", "application/pdf", "application/zip", "application/gzip",
  "application/x-gzip", "application/x-7z-compressed", "application/x-rar-compressed",
  "application/wasm", "application/dns-message", "application/vnd.ms-fontobject",
  "application/ogg", "application/mp4", "application/protobuf", "application/x-protobuf",
  "application/x-tar", "application/epub+zip"
]);
const REQUEST_BODY_SELECTORS = new Set([
  "ARGS", "ARGS_NAMES", "ARGS_GET", "ARGS_GET_NAMES", "ARGS_POST", "ARGS_POST_NAMES",
  "ARGS_COMBINED_SIZE", "FILES", "FILES_NAMES", "FILES_COMBINED_SIZE",
  "INBOUND_DATA_ERROR", "MULTIPART_PART_HEADERS", "MULTIPART_STRICT_ERROR",
  "REQBODY_ERROR", "REQBODY_ERROR_MSG", "REQBODY_PROCESSOR", "REQBODY_PROCESSOR_ERROR",
  "REQBODY_PROCESSOR_ERROR_MSG", "REQUEST_BODY", "REQUEST_BODY_LENGTH", "XML",
]);
const REQUEST_BODY_MACRO = /%\{\s*(?:ARGS(?:_?[A-Z_]+)?|FILES(?:_?[A-Z_]+)?|INBOUND_DATA_ERROR|MULTIPART_(?:PART_HEADERS|STRICT_ERROR)|REQBODY_[A-Z_]+|REQUEST_BODY(?:_LENGTH)?|XML)(?::|\s|\})/i;

function phaseNeedsRequestBody(program, bundle) {
  const statements = new Map((bundle.ast ?? []).map((statement) => [
    `${statement.file}:${statement.line}`,
    statement,
  ]));
  for (const phase of [3, 4, 5]) {
    for (const root of program.phaseExecutionPlans.get(phase)?.rules ?? []) {
      for (let rule = root; rule; rule = rule.next) {
        if (rule.selectors?.some((selector) => REQUEST_BODY_SELECTORS.has(selector.name))) return true;
        const statement = statements.get(`${rule.file}:${rule.line}`);
        if (statement?.args?.some((argument) => REQUEST_BODY_MACRO.test(argument))) return true;
        const hasBodyMacro = (value) => {
          const text = typeof value === "string"
            ? value
            : value instanceof Uint8Array ? decoder.decode(value) : "";
          return REQUEST_BODY_MACRO.test(text);
        };
        if (hasBodyMacro(rule.operator?.operand) ||
            hasBodyMacro(rule.actions.message) || hasBodyMacro(rule.actions.logdata) ||
            rule.actions.changes?.some((change) => hasBodyMacro(change.name) || hasBodyMacro(change.value)) ||
            rule.actions.initializers?.some((initializer) => hasBodyMacro(initializer.key))) return true;
      }
    }
  }
  return false;
}

function releaseRequestBodyContext(input, transaction) {
  // Request and response rules share the transaction. Once the request phases
  // have completed, the built-in CRS response phases need only TX state. Drop
  // buffered upload bytes and parsed ARGS/FILES so in-flight uploads do not
  // remain pinned for the lifetime of the upstream response.
  delete input.bodyBytes;
  delete input.bodyText;
  transaction.body = undefined;
  transaction.bodyParseError = undefined;
  transaction.bodyErrorMessage = undefined;
  transaction.postArgsNames = undefined;
  transaction.argsEntries = undefined;
  transaction.argsNames = undefined;
}

function executeSecLang(program, request, options = {}) {
  return executeSecLangWithDiagnostics(program, request, {
    ...options,
    captureDiagnostics: false,
  });
}

function isBinaryResponse(response) {
  const contentType = (response.headers.get("content-type") || "").split(";", 1)[0].trim().toLowerCase();
  return BINARY_RESPONSE_TYPE.test(contentType) || BINARY_APPLICATION_TYPES.has(contentType) ||
    (contentType.startsWith("application/vnd.") && !contentType.endsWith("+json") && !contentType.endsWith("+xml"));
}

async function validateBundle(bundle) {
  if (
    bundle?.version !== 1 ||
    bundle?.format !== "seclang-source-bundle" ||
    typeof bundle.source !== "string" ||
    !bundle.files ||
    typeof bundle.files !== "object" ||
    Array.isArray(bundle.files)
  )
    throw new Error("Invalid SecLang source bundle");

  const entries = Object.entries(bundle.files);
  if (entries.length > 4096) throw new Error("SecLang bundle file count exceeds limit");
  let size = 0;
  size += encoder.encode(bundle.source).byteLength;
  for (const [path, text] of entries) {
    if (typeof text !== "string" || path.startsWith("/") || path.split("/").includes(".."))
      throw new Error("Invalid SecLang bundle file");
    size += encoder.encode(text).byteLength;
    if (size > 16 * 1024 * 1024) throw new Error("SecLang bundle exceeds 16 MiB");
  }

  if (bundle.ast !== undefined && (!Array.isArray(bundle.ast) || bundle.ast.length > 100000 ||
      bundle.ast.some((stmt) => !stmt || typeof stmt.directive !== "string" ||
        !Array.isArray(stmt.args) || stmt.args.some((arg) => typeof arg !== "string") ||
        !Number.isSafeInteger(stmt.line) || stmt.line < 1 || typeof stmt.file !== "string"))) {
    throw new Error("Invalid precompiled SecLang AST");
  }

  if (bundle.integrity !== undefined) {
    if (bundle.integrity?.algorithm !== "sha256" || !/^[a-f0-9]{64}$/.test(bundle.integrity.digest || ""))
      throw new Error("Invalid SecLang bundle integrity metadata");
    const payload = JSON.stringify({
      version: bundle.version,
      format: bundle.format,
      source: bundle.source,
      files: bundle.files,
      upstreams: bundle.upstreams ?? [],
      ...(bundle.ast === undefined ? {} : { ast: bundle.ast }),
    });
    const digest = await globalThis.crypto.subtle.digest("SHA-256", encoder.encode(payload));
    const actual = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
    if (actual !== bundle.integrity.digest) throw new Error("SecLang bundle integrity mismatch");
    return;
  }

  for (const upstream of bundle.upstreams ?? []) {
    for (const file of upstream.files ?? []) {
      const text = bundle.files[file.path];
      if (typeof text !== "string") throw new Error(`Missing bundled rule file: ${file.path}`);
      const digest = await globalThis.crypto.subtle.digest("SHA-256", encoder.encode(text));
      const hex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
      if (hex !== file.sha256) throw new Error(`SecLang bundle integrity mismatch: ${file.path}`);
    }
  }
}

function ruleHit(result, target) {
  if (!result.blocked) return null;
  const ruleId = result.lastMatchedId ?? result.matched?.at(-1);
  return {
    rule: {
      id: ruleId ? `seclang-${ruleId}` : "seclang-block",
      message: target === "response"
        ? "Response blocked by native SecLang rule"
        : "Request blocked by native SecLang rule",
    },
    target,
    status: result.status,
    matched: result.matched,
  };
}

function crsRuleFamily(ruleId) {
  const prefix = String(ruleId).slice(0, 3);
  return ({
    "911": "protocol",
    "912": "protocol",
    "913": "scanner",
    "920": "protocol",
    "921": "protocol",
    "930": "lfi",
    "931": "rfi",
    "932": "rce",
    "933": "php",
    "934": "node",
    "941": "xss",
    "942": "sqli",
    "943": "session",
    "944": "java",
    "949": "generic",
  })[prefix];
}

function toByteString(value) {
  if (!NON_BYTE_CHARACTER.test(value)) return value;
  const bytes = encoder.encode(value);
  let byteString = "";
  for (let offset = 0; offset < bytes.length; offset += 8192)
    byteString += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  return byteString;
}

async function readBoundedResponse(response, maxBytes, tryReserveBuffer, releaseBuffer, overflowPolicy) {
  if (!response.body) return { kind: "ok", bytes: new Uint8Array(), release: () => {} };
  const length = Number(response.headers.get("content-length"));
  if (Number.isFinite(length) && length > maxBytes && overflowPolicy !== "truncate") return { kind: "too_large" };

  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  let reservation = 0;
  let retained = false;
  let truncated = false;
  const release = () => {
    if (reservation > 0) {
      releaseBuffer(reservation);
      reservation = 0;
    }
  };
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      let chunk = value;
      if (size + value.byteLength > maxBytes) {
        if (overflowPolicy !== "truncate") {
          void reader.cancel().catch(() => {});
          return { kind: "too_large" };
        }
        chunk = value.subarray(0, Math.max(0, maxBytes - size));
        truncated = true;
        void reader.cancel().catch(() => {});
      }
      // Include buffered chunks, the contiguous copy and the unread tee branch.
      const extra = chunk.byteLength * 3;
      if (!tryReserveBuffer(extra)) {
        void reader.cancel().catch(() => {});
        return { kind: "buffer_capacity" };
      }
      reservation += extra;
      size += chunk.byteLength;
      if (chunk.byteLength) chunks.push(chunk);
      if (chunk !== value) break;
    }

    const body = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.byteLength;
    }
    // The source chunks are no longer retained after this helper returns.
    releaseBuffer(size);
    reservation -= size;
    retained = true;
    return { kind: "ok", bytes: body, release, truncated };
  } finally {
    reader.releaseLock();
    if (!retained) release();
  }
}

/** Build a reusable native SecLang/OWASP CRS inspector from verified rules and WASM modules. */
export async function createCrsWaf(
  bundle,
  {
    pcre2Module,
    injectionModule,
    maxResponseBytes = 1024 * 1024,
    responseTooLarge = "reject",
    maxRequestBodyBytes = 16 * 1024 * 1024,
    allowedRequestContentTypes = [],
    bundleVerifiedAtBuild = false,
  } = {},
) {
  if (!bundleVerifiedAtBuild) await validateBundle(bundle);
  if (!pcre2Module || !injectionModule)
    throw new Error("PCRE2 and libinjection WebAssembly modules are required for CRS mode");
  const [compiledPcre2Module, compiledInjectionModule] = await Promise.all([
    pcre2Module instanceof WebAssembly.Module ? pcre2Module : WebAssembly.compile(pcre2Module),
    injectionModule instanceof WebAssembly.Module ? injectionModule : WebAssembly.compile(injectionModule),
  ]);
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1024 || maxResponseBytes > 16 * 1024 * 1024)
    throw new RangeError("maxResponseBytes must be between 1 KiB and 16 MiB");
  if (responseTooLarge !== "reject" && responseTooLarge !== "truncate")
    throw new TypeError('responseTooLarge must be "reject" or "truncate"');
  if (!Number.isSafeInteger(maxRequestBodyBytes) || maxRequestBodyBytes < 0 || maxRequestBodyBytes > 16 * 1024 * 1024)
    throw new RangeError("maxRequestBodyBytes must be an integer from 0 to 16777216");
  if (!Array.isArray(allowedRequestContentTypes) || allowedRequestContentTypes.length > 32 ||
      allowedRequestContentTypes.some((type) => typeof type !== "string" ||
        !/^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/i.test(type)))
    throw new TypeError("allowedRequestContentTypes must contain up to 32 valid MIME types");

  // The matcher tables are large. Keep them out of static-route module loading,
  // then load the verified plan only when the CRS inspector is actually built.
  const requiredLiteralMatcherPlan = bundle.integrity?.digest === literalPrefilterBundleDigest
    ? literalPrefilterMatcherPlan
    : undefined;

  let source = bundle.source;
  let precompiledStatements = bundle.ast;
  if (allowedRequestContentTypes.length) {
    const setupInclude = "Include owasp-crs/setup.conf";
    const setupEnd = source.indexOf("\n", source.indexOf(setupInclude));
    const initialization = bundle.files["owasp-crs/rules/REQUEST-901-INITIALIZATION.conf"] || "";
    const allowed = /setvar:'tx\.allowed_request_content_type=([^']+)'/.exec(initialization)?.[1];
    if (!source.includes(setupInclude) || setupEnd < 0 || !allowed)
      throw new Error("The verified CRS bundle has no request content-type policy to extend");
    const values = new Set(allowed.match(/[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+/gi) || []);
    const additions = allowedRequestContentTypes.map((type) => type.toLowerCase()).filter((type) => !values.has(type));
    if (additions.length) {
      const policy = allowed + additions.map((type) => ` |${type}|`).join("");
      const extension = `SecAction "id:99000001,phase:1,pass,nolog,setvar:'tx.allowed_request_content_type=${policy}'"\n`;
      source = source.slice(0, setupEnd + 1) + extension + source.slice(setupEnd + 1);
      if (precompiledStatements) {
        const statements = parseSecLangSyntax(extension).map((statement) => ({
          ...statement,
          file: "main.conf",
          line: source.slice(0, setupEnd + 1).split("\n").length,
        }));
        const index = findLastCrsSetupInsertionIndex(precompiledStatements);
        precompiledStatements = [
          ...precompiledStatements.slice(0, index),
          ...statements,
          ...precompiledStatements.slice(index),
        ];
      }
    }
  }

  let regexBackend;
  const lazyRegexBackend = {
    compile(pattern, options) {
      regexBackend ??= createPCRE2BackendSync(compiledPcre2Module);
      return regexBackend.compile(pattern, options);
    },
    reset() {
      regexBackend?.reset?.();
    },
  };
  let detectors;
  const lazyDetectors = {
    sqli(value) {
      detectors ??= createInjectionDetectorsSync(compiledInjectionModule);
      return detectors.sqli(value);
    },
    xss(value) {
      detectors ??= createInjectionDetectorsSync(compiledInjectionModule);
      return detectors.xss(value);
    },
    reset() {
      detectors?.reset?.();
    },
  };
  const program = compileSecLang(source, {
    strict: true,
    // Keep the verified CRS rule graph available, but defer PCRE2 and native
    // prefilter construction until request features select and execute a rule.
    // This preserves exact CRS matches without charging every cold isolate for
    // patterns that never apply to its traffic.
    lazyRegex: true,
    lazyFastRegex: true,
    files: bundle.files,
    ...(precompiledStatements ? { precompiledStatements } : {}),
    ...(requiredLiteralMatcherPlan ? { requiredLiteralMatcherPlan } : {}),
    requestBodyLimit: maxRequestBodyBytes,
    regexBackend: lazyRegexBackend,
    detectors: lazyDetectors,
  });
  const contexts = new WeakMap();
  // The compiled phase index is already built during SecLang compilation.
  // Check the relevant phase buckets directly rather than scanning every rule.
  const hasExecutablePhase = (phase) => (program.phaseInstructions.get(phase) || []).some(
    (rule) => rule.type !== "marker" && rule.actions.phase === phase,
  );
  const inspectsResponseHeaders = hasExecutablePhase(3);
  const inspectsResponseBody = hasExecutablePhase(4);
  const responseRequiresRequestBody = phaseNeedsRequestBody(program, bundle);

  const inspector = {
    inspectHeaders({ request, clientIp, inspectBody = true }) {
      if (!(request instanceof Request)) throw new TypeError("CRS inspection requires a Request");
      let headers = request.headers;
      if (!headers.has("host")) {
        headers = new Headers(headers);
        headers.set("host", new URL(request.url).host);
      }
      const input = {
        url: request.url,
        method: request.method,
        headers,
        bodyText: "",
        protocol: "HTTP/1.1",
        remoteAddr: clientIp,
      };
      const result = executeSecLang(program, input, {
        phases: [1], requestBodyAccess: inspectBody, captureDiagnostics: false,
      });
      if (!result.blocked) contexts.set(request, { input, transaction: result.transaction, requestPhase: 1 });
      return ruleHit(result, "request");
    },
    inspect({ request, bodyBytes, bodyText, clientIp, inspectBody = true, ruleFamilies }) {
      if (!(request instanceof Request)) throw new TypeError("CRS inspection requires a Request");
      const selectedFamilies = Array.isArray(ruleFamilies) ? new Set(ruleFamilies) : undefined;
      const prior = contexts.get(request);
      const input = prior?.input ?? (() => {
        let headers = request.headers;
        if (!headers.has("host")) {
          headers = new Headers(headers);
          headers.set("host", new URL(request.url).host);
        }
        return {
          url: request.url,
          method: request.method,
          headers,
          bodyText: "",
          protocol: "HTTP/1.1",
          remoteAddr: clientIp,
        };
      })();
      if (bodyText !== undefined) input.bodyText = bodyText;
      if (bodyBytes !== undefined) input.bodyBytes = bodyBytes;
      if (prior) contexts.delete(request);
      const result = executeSecLang(program, input, {
        ...(prior?.requestPhase === 1
          ? { phases: [2], transaction: prior.transaction }
          : {}),
        ...(selectedFamilies ? {
          shouldSkip: (ruleId) => {
            const family = crsRuleFamily(ruleId);
            return family !== undefined && !selectedFamilies.has(family);
          },
        } : {}),
        requestBodyAccess: inspectBody,
        captureDiagnostics: false,
      });
      if (!result.blocked) {
        const hasBufferedRequestBody = (input.bodyBytes?.byteLength ?? 0) > 0 || input.bodyText.length > 0;
        if (!responseRequiresRequestBody && hasBufferedRequestBody)
          releaseRequestBodyContext(input, result.transaction);
        contexts.set(request, { input, transaction: result.transaction });
      }
      return ruleHit(result, "request");
    },
    inspectInjectionText(text, { sqli = true, xss = true } = {}) {
      if (typeof text !== "string" || !text) return { sqli: { matched: false, fingerprint: "" }, xss: false };
      const byteText = toByteString(text);
      return {
        sqli: sqli ? lazyDetectors.sqli(byteText) : { matched: false, fingerprint: "" },
        xss: xss ? lazyDetectors.xss(byteText) : false,
      };
    },
    async inspectResponse({ request, response, tryReserveBuffer = () => true, releaseBuffer = () => {} }) {
      const context = contexts.get(request);
      contexts.delete(request);
      if (!context || (!inspectsResponseHeaders && !inspectsResponseBody)) return null;

      const input = {
        ...context.input,
        responseStatus: response.status,
        responseHeaders: response.headers,
      };
      if (inspectsResponseHeaders) {
        const result = executeSecLang(program, input, {
          phases: [3],
          transaction: context.transaction,
          captureDiagnostics: false,
        });
        if (result.blocked) {
          executeSecLang(program, input, {
            phases: [5], transaction: context.transaction, captureDiagnostics: false,
          });
          return ruleHit(result, "response");
        }
      }

      if (response.status === 101) {
        executeSecLang(program, input, {
          phases: [5], transaction: context.transaction, captureDiagnostics: false,
        });
        return null;
      }

      if (!inspectsResponseBody) {
        executeSecLang(program, input, {
          phases: [5], transaction: context.transaction, captureDiagnostics: false,
        });
        return null;
      }

      // Media and binary responses pass through without teeing or buffering.
      if (isBinaryResponse(response)) {
        executeSecLang(program, input, {
          phases: [5], transaction: context.transaction, captureDiagnostics: false,
        });
        return null;
      }

      try {
        const buffered = await readBoundedResponse(
          response.clone(),
          maxResponseBytes,
          tryReserveBuffer,
          releaseBuffer,
          responseTooLarge,
        );
        if (buffered.kind === "buffer_capacity") return { error: "response_buffer_capacity" };
        if (buffered.kind === "too_large") {
          return {
            rule: {
              id: "seclang-response-size-limit",
              message: "Response exceeded the configured inspection limit",
            },
            target: "response",
            status: 502,
          };
        }
        try {
          const result = executeSecLang(program, { ...input, responseBodyBytes: buffered.bytes }, {
            phases: [4, 5],
            transaction: context.transaction,
          captureDiagnostics: false,
          });
          return ruleHit(result, "response");
        } finally {
          buffered.release();
        }
      } catch {
        return {
          rule: { id: "seclang-response-inspection-failed", message: "Response inspection failed" },
          target: "response",
          status: 502,
        };
      }
    },
    dispose() {
      program.dispose();
    },
    stats: {
      get sourceRules() { return program.sourceRules; },
      get executableRules() { return program.supportedRules; },
      responseRequiresRequestBody,
      inspectionTier: "complete-crs",
      requestPhases: Object.freeze([1, 2]),
      responsePhases: Object.freeze([3, 4, 5]),
    },
  };
  return inspector;
}
