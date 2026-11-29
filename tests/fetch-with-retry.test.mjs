import test from "node:test";
import assert from "node:assert/strict";
import { fetchBytesWithRetry } from "../tools/fetch-with-retry.mjs";

test("retries a transient Undici socket close and returns a bounded response body", async () => {
  let calls = 0;
  const delays = [];
  const bytes = await fetchBytesWithRetry("https://api.github.com/example", {
    fetchImpl: async () => {
      calls++;
      if (calls === 1)
        throw new TypeError("fetch failed", { cause: { code: "UND_ERR_SOCKET" } });
      return new Response("source rules");
    },
    sleep: async (ms) => delays.push(ms),
    random: () => 0,
  });

  assert.equal(bytes.toString("utf8"), "source rules");
  assert.equal(calls, 2);
  assert.deepEqual(delays, [250]);
});

test("retries transient HTTP statuses and honors a bounded Retry-After", async () => {
  let calls = 0;
  const delays = [];
  const bytes = await fetchBytesWithRetry("https://api.github.com/example", {
    maxDelayMs: 500,
    fetchImpl: async () => {
      calls++;
      return calls === 1
        ? new Response("busy", { status: 503, headers: { "retry-after": "10" } })
        : new Response("ok");
    },
    sleep: async (ms) => delays.push(ms),
    random: () => 0,
  });

  assert.equal(bytes.toString("utf8"), "ok");
  assert.equal(calls, 2);
  assert.deepEqual(delays, [500]);
});

test("does not retry a permanent 404 response", async () => {
  let calls = 0;
  await assert.rejects(
    fetchBytesWithRetry("https://api.github.com/missing", {
      fetchImpl: async () => {
        calls++;
        return new Response("missing", { status: 404 });
      },
      sleep: async () => assert.fail("permanent HTTP errors must not be retried"),
    }),
    /HTTP 404/,
  );
  assert.equal(calls, 1);
});

test("fails clearly after the retry limit and preserves the last cause", async () => {
  let calls = 0;
  await assert.rejects(
    fetchBytesWithRetry("https://raw.githubusercontent.com/example/file", {
      attempts: 3,
      fetchImpl: async () => {
        calls++;
        throw new TypeError("fetch failed", { cause: { code: "UND_ERR_SOCKET" } });
      },
      sleep: async () => {},
      random: () => 0,
    }),
    (error) => {
      assert.match(error.message, /after 3 attempts/);
      assert.equal(error.cause?.cause?.code, "UND_ERR_SOCKET");
      return true;
    },
  );
  assert.equal(calls, 3);
});

test("aborts each network attempt at the timeout and reports exhaustion", async () => {
  let calls = 0;
  await assert.rejects(
    fetchBytesWithRetry("https://api.github.com/slow", {
      attempts: 2,
      timeoutMs: 5,
      fetchImpl: async (_input, { signal }) => {
        calls++;
        const keepEventLoopAlive = setTimeout(() => {}, 25);
        return new Promise((_resolve, reject) => {
          signal.addEventListener("abort", () => {
            clearTimeout(keepEventLoopAlive);
            reject(signal.reason);
          }, { once: true });
        });
      },
      sleep: async () => {},
      random: () => 0,
    }),
    /after 2 attempts/,
  );
  assert.equal(calls, 2);
});

test("does not retry a programming TypeError as a network failure", async () => {
  let calls = 0;
  await assert.rejects(
    fetchBytesWithRetry("https://api.github.com/example", {
      fetchImpl: async () => {
        calls++;
        throw new TypeError("invalid request headers");
      },
      sleep: async () => assert.fail("non-network type errors must not be retried"),
    }),
    /invalid request headers/,
  );
  assert.equal(calls, 1);
});

test("does not retry a response body that exceeds the configured limit", async () => {
  let calls = 0;
  await assert.rejects(
    fetchBytesWithRetry("https://api.github.com/large", {
      maxBytes: 4,
      fetchImpl: async () => {
        calls++;
        return new Response("this is too large");
      },
      sleep: async () => assert.fail("an oversized response must not be retried"),
    }),
    /exceeds configured byte limit/,
  );
  assert.equal(calls, 1);
});

test("retries a socket error while streaming an otherwise successful response", async () => {
  let calls = 0;
  const bytes = await fetchBytesWithRetry("https://api.github.com/example", {
    fetchImpl: async () => {
      calls++;
      if (calls === 1) {
        return new Response(new ReadableStream({
          pull(controller) {
            controller.error(new TypeError("socket closed while reading"));
          },
        }));
      }
      return new Response("recovered");
    },
    sleep: async () => {},
    random: () => 0,
  });
  assert.equal(bytes.toString("utf8"), "recovered");
  assert.equal(calls, 2);
});
