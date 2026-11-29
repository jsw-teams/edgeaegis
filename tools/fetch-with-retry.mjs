const RETRYABLE_STATUS = new Set([408, 425, 429, 500, 502, 503, 504]);

class HttpStatusError extends Error {
  constructor(status, retryable, retryAfter) {
    super(`Upstream source request failed: HTTP ${status}`);
    this.name = "HttpStatusError";
    this.status = status;
    this.retryable = retryable;
    this.retryAfter = retryAfter;
  }
}

class ResponseLimitError extends Error {
  constructor() {
    super("Upstream response exceeds configured byte limit");
    this.name = "ResponseLimitError";
    this.retryable = false;
  }
}

function retryAfterMs(value, now) {
  if (!value) return undefined;
  const seconds = Number(value);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.ceil(seconds * 1000);
  const at = Date.parse(value);
  return Number.isFinite(at) ? Math.max(0, at - now()) : undefined;
}

function isRetryableNetworkError(error) {
  if (error?.retryable === true) return true;
  if (error?.retryable === false) return false;
  if (error?.name === "AbortError" || error?.name === "TimeoutError") return true;
  let cause = error;
  for (let depth = 0; cause && depth < 5; depth++, cause = cause.cause) {
    if (typeof cause.code === "string" && /^(?:UND_ERR_|ECONN|ETIMEDOUT|EPIPE|EHOST|ENET)/.test(cause.code))
      return true;
  }
  return error instanceof TypeError && /fetch failed|socket|network|connection|terminated/i.test(error.message);
}

async function readBounded(body, maxBytes) {
  if (!body) return Buffer.alloc(0);
  const reader = body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new ResponseLimitError();
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, size);
}

/** Fetch a bounded body with retries for transient GitHub/socket errors only. */
export async function fetchBytesWithRetry(input, {
  headers = {},
  maxBytes = 2 * 1024 * 1024,
  attempts = 4,
  timeoutMs = 30_000,
  baseDelayMs = 250,
  maxDelayMs = 3_000,
  fetchImpl = globalThis.fetch,
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  random = Math.random,
  now = Date.now,
  onRetry = () => {},
} = {}) {
  if (typeof fetchImpl !== "function") throw new TypeError("fetch implementation is required");
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) throw new RangeError("maxBytes must be positive");
  if (!Number.isSafeInteger(attempts) || attempts < 1 || attempts > 8)
    throw new RangeError("attempts must be between 1 and 8");
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) throw new RangeError("timeoutMs must be positive");
  if (!Number.isSafeInteger(baseDelayMs) || baseDelayMs < 0) throw new RangeError("baseDelayMs must be non-negative");
  if (!Number.isSafeInteger(maxDelayMs) || maxDelayMs < baseDelayMs)
    throw new RangeError("maxDelayMs must be at least baseDelayMs");

  let lastError;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      const response = await fetchImpl(input, {
        redirect: "error",
        headers,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok) {
        const rateLimited = response.status === 403 &&
          (response.headers.get("x-ratelimit-remaining") === "0" || response.headers.has("retry-after"));
        const retryable = RETRYABLE_STATUS.has(response.status) || rateLimited;
        const error = new HttpStatusError(
          response.status,
          retryable,
          retryAfterMs(response.headers.get("retry-after"), now),
        );
        await response.body?.cancel().catch(() => {});
        if (!retryable) throw error;
        lastError = error;
      } else {
        return await readBounded(response.body, maxBytes);
      }
    } catch (error) {
      if (error?.retryable === false) throw error;
      if (!isRetryableNetworkError(error)) throw error;
      lastError = error;
    }

    if (attempt === attempts) break;
    const backoff = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
    const jitter = Math.floor(random() * Math.max(1, Math.min(250, backoff || 1)));
    const hinted = lastError instanceof HttpStatusError ? lastError.retryAfter : undefined;
    const delayMs = Math.min(maxDelayMs, Math.max(backoff + jitter, hinted ?? 0));
    onRetry({ attempt, nextAttempt: attempt + 1, delayMs, error: lastError });
    await sleep(delayMs);
  }

  throw new Error(`Upstream source request failed after ${attempts} attempts`, { cause: lastError });
}
