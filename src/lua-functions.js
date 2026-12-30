import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { executeLua } from "./lua-runtime.js";

const MAX_REQUEST_BYTES = 16 * 1024 * 1024;

export function createLuaFileHandler(filePath, { timeoutMs = 100, maxRequestBytes = MAX_REQUEST_BYTES } = {}) {
  if (typeof filePath !== "string" || !filePath.endsWith(".lua") || /[\r\n]/.test(filePath))
    throw new TypeError("Lua function path must end with .lua");
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 5000)
    throw new RangeError("Lua timeout is invalid");
  if (!Number.isSafeInteger(maxRequestBytes) || maxRequestBytes < 1 || maxRequestBytes > MAX_REQUEST_BYTES)
    throw new RangeError("Lua request limit is invalid");

  let sourcePromise;
  return async (request) => {
    try {
      const body = Buffer.from(await request.arrayBuffer());
      if (body.byteLength > maxRequestBytes)
        return new Response(null, { status: 413, headers: { "cache-control": "no-store" } });
      sourcePromise ??= readFile(resolve(filePath), "utf8");
      return executeLua(await sourcePromise, request, body, { timeoutMs });
    } catch {
      return new Response('{"error":"internal_function_failed"}', {
        status: 500,
        headers: { "cache-control": "no-store", "content-type": "application/json; charset=utf-8" },
      });
    }
  };
}