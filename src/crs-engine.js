import { compileSecLang, executeSecLang } from "../tools/.build/scr/seclang/index.js";
import { createInjectionDetectors } from "../tools/.build/scr/seclang/libinjection.js";
import { createPCRE2Backend } from "../tools/.build/scr/seclang/pcre2.js";

const encoder = new TextEncoder();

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
  for (const [path, text] of entries) {
    if (typeof text !== "string" || path.startsWith("/") || path.split("/").includes(".."))
      throw new Error("Invalid SecLang bundle file");
    size += encoder.encode(text).byteLength;
    if (size > 16 * 1024 * 1024) throw new Error("SecLang bundle exceeds 16 MiB");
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
  const ruleId = result.matched.at(-1);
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

async function readBoundedResponse(response, maxBytes, tryReserveBuffer, releaseBuffer) {
  if (!response.body) return { kind: "ok", bytes: new Uint8Array(), release: () => {} };
  const length = Number(response.headers.get("content-length"));
  if (Number.isFinite(length) && length > maxBytes) return { kind: "too_large" };

  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  let reservation = 0;
  let retained = false;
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
      if (size + value.byteLength > maxBytes) {
        void reader.cancel().catch(() => {});
        return { kind: "too_large" };
      }
      // Include buffered chunks, the contiguous copy and the unread tee branch.
      const extra = value.byteLength * 3;
      if (!tryReserveBuffer(extra)) {
        void reader.cancel().catch(() => {});
        return { kind: "buffer_capacity" };
      }
      reservation += extra;
      size += value.byteLength;
      chunks.push(value);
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
    return { kind: "ok", bytes: body, release };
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
    allowedRequestContentTypes = [],
  } = {},
) {
  await validateBundle(bundle);
  if (!pcre2Module || !injectionModule)
    throw new Error("PCRE2 and libinjection WebAssembly modules are required for CRS mode");
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1024 || maxResponseBytes > 16 * 1024 * 1024)
    throw new RangeError("maxResponseBytes must be between 1 KiB and 16 MiB");
  if (!Array.isArray(allowedRequestContentTypes) || allowedRequestContentTypes.length > 32 ||
      allowedRequestContentTypes.some((type) => typeof type !== "string" ||
        !/^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/i.test(type)))
    throw new TypeError("allowedRequestContentTypes must contain up to 32 valid MIME types");

  let source = bundle.source;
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
    }
  }

  const [regexBackend, detectors] = await Promise.all([
    createPCRE2Backend(pcre2Module),
    createInjectionDetectors(injectionModule),
  ]);
  const program = compileSecLang(source, {
    strict: true,
    files: bundle.files,
    regexBackend,
    detectors,
  });
  const contexts = new WeakMap();
  const inspectsResponseHeaders = program.instructions.some(
    (rule) => "actions" in rule && rule.actions.phase === 3,
  );
  const inspectsResponseBody = program.instructions.some(
    (rule) => "actions" in rule && rule.actions.phase === 4,
  );

  return {
    inspect({ request, bodyBytes, bodyText, clientIp }) {
      if (!(request instanceof Request)) throw new TypeError("CRS inspection requires a Request");
      const headers = new Headers(request.headers);
      if (!headers.has("host")) headers.set("host", new URL(request.url).host);
      const input = {
        url: request.url,
        method: request.method,
        headers,
        bodyText: bodyText ?? "",
        ...(bodyBytes ? { bodyBytes } : {}),
        protocol: "HTTP/1.1",
        remoteAddr: clientIp,
      };
      const result = executeSecLang(program, input);
      if (!result.blocked) contexts.set(request, { input, transaction: result.transaction });
      return ruleHit(result, "request");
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
        });
        if (result.blocked) {
          executeSecLang(program, input, { phases: [5], transaction: context.transaction });
          return ruleHit(result, "response");
        }
      }

      if (response.status === 101) {
        executeSecLang(program, input, { phases: [5], transaction: context.transaction });
        return null;
      }

      if (!inspectsResponseBody) {
        executeSecLang(program, input, { phases: [5], transaction: context.transaction });
        return null;
      }

      try {
        const buffered = await readBoundedResponse(
          response.clone(),
          maxResponseBytes,
          tryReserveBuffer,
          releaseBuffer,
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
    },
  };
}
