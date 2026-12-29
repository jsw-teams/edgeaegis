# EdgeAegis Build and Deployment

[English README](../README.md) | [简体中文 README](../README.zh-CN.md)

Cloudflare, ESA, EdgeOne, Vercel, Netlify, and Node.js share the complete SecLang/OWASP CRS engine and pinned rule bundle. Requests execute phases 1/2 and inspected responses execute phases 3/4/5. Literal prefilters skip only rules that cannot match their required input. Large request bodies use bounded streaming detection while preserving the original stream; small supported request bodies go through the complete CRS body rules. Runtime third-party dependencies are forbidden (`npm run audit:runtime`).

## Requirements

- Node.js 20.19+ for the full SecLang/CRS engine and Node server.
- Node.js 22.12+ for Cloudflare Wrangler builds.

## Node.js TLS and WebSocket ingress

The Node server can bind HTTP and HTTPS listeners from one config and proxy an exact WebSocket path after the normal EdgeAegis request checks. For Cloudflare's default proxy ports, configure `httpPorts` as `80, 8080, 8880, 2052, 2082, 2086, 2095` and `httpsPorts` as `443, 2053, 2083, 2087, 2096, 8443`. HTTPS listeners require `listen.tls.keyFile` and `listen.tls.certFile`.

```js
listen: {
  host: "0.0.0.0",
  httpPorts: [80, 8080, 8880, 2052, 2082, 2086, 2095],
  httpsPorts: [443, 2053, 2083, 2087, 2096, 8443],
  tls: { keyFile: "/etc/ssl/site/privkey.pem", certFile: "/etc/ssl/site/fullchain.pem" }
},
routes: [
  { pattern: "api.example.com/socket", target: "function:health", methods: ["GET"], adaptiveId: false }
],
webSocketProxies: [
  { host: "api.example.com", path: "/socket", target: "http://127.0.0.1:10001/ws" }
]
```

The WebSocket target is fixed in config; EdgeAegis checks the HTTP upgrade through the shield before opening the tunnel. It computes the client-facing `Sec-WebSocket-Accept` from the request key, so the upstream only needs to return a valid `101` upgrade. Keep application listeners bound to loopback and expose the EdgeAegis listener. When Cloudflare proxying is enabled, use Cloudflare's current origin IP ranges in `trustedProxyCidrs` and the host firewall.

## Local verification

```sh
npm install
npm run audit:runtime
npm run test:ip-groups
npm run test:security
npm test
```

## Unified release and deployment

Use one release sequence for the shared runtime and CRS bundle:

```sh
npm test
git push origin HEAD:main
```

The repository's `main` workflow validates the release and publishes the package to npm. App repositories then update the same package version, run their repository checks, and push `main` through the connected GitHub deployment workflow. This is the deployment command for both app repositories; their GitHub connection selects the configured host. The firewall engine, CRS, L1/L2 protocol, and policy are shared rather than forked per host.

Each host still requires a one-time runtime entry and trusted client-IP source because its request context differs. These small ingress bindings call the same EdgeAegis runtime and cannot select a different rule set:

| Host runtime | Trusted client-IP source |
| --- | --- |
| Cloudflare Workers | `cf-connecting-ip` |
| Aliyun ESA Pages | Managed `ali-real-client-ip` header |
| Tencent EdgeOne | `eo-connecting-ip` |
| Vercel | `x-vercel-forwarded-for` |
| Netlify Edge | `x-nf-client-connection-ip` |
| Node.js / VPS / Docker | Explicit trusted proxy CIDRs |

## Aliyun ESA Pages notes

- Root `esa.jsonc` configures:
  - `entry`: `./dist/esa/worker.js`
  - `installCommand`: `npm install`
  - `buildCommand`: `npm run build:esa`
- Enable **Managed Conversion** for `ali-real-client-ip` in the ESA console so client IP identification works accurately.
- Do **not** route static assets outside the firewall function if WAF protection is required.
- `npm run build:esa` enforces a 4 MB soft budget against the 5 MB Edge Routine limit and prints WASM module sizes and remaining headroom.

### ESA origin pressure and cache safety

EdgeAegis applies a bounded upstream bulkhead in each running instance. The defaults are 16 active upstream streams per origin, 32 queued requests, and a 25 ms queue wait. If every configured upstream is full, it returns `503` with `Retry-After: 1` instead of adding more work. Set `maxConcurrentPerOrigin`, `maxQueuedPerOrigin`, or `upstreamQueueWaitMs` in the global `proxy` config; a route's `proxy` values can tighten them. Routes sharing an origin share one gate, which keeps the most restrictive values seen by that instance. These limits are local to one runtime instance; they do not coordinate 1,000+ ESA nodes or establish a fleet-wide cap. Tune them to the measured capacity of the 14 origin ERs and the actual request mix. `getStats().proxy.upstreamCapacity` reports active, queued, and rejected requests, and `upstreamErErrors` counts ER 598/599 responses.

Unbuffered request bodies now stream to the origin with backpressure by default. The shared WAF inspection still runs before proxying; large-body feature inspection remains bounded. Responses remain streamed by default. Buffering can still be enabled per proxy route when a backend requires it.

The proxy strips incoming `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, supported platform client IP headers and `X-EdgeAegis-Request-Id`. With `forwardHeaders` enabled it builds forwarding headers from the request URL and the adapter's verified client IP. Disabling the option still strips the incoming values.

The local cache separates routes, upstreams and full public URLs. It copies at most 8 KiB while forwarding a candidate and stores it only after the full response arrives. A `MISS` therefore does not guarantee storage. Successful writes invalidate the URL across that route's replicas, including outstanding fills. Requests with `Authorization`, `Cookie`, `X-API-Key` or `Upgrade` bypass this cache. For applications with other custom credentials, return `Cache-Control: private, no-store` on personalized responses.

Treat ESA's ER statuses separately: ESA documents [598](https://help.aliyun.com/zh/edge-security-acceleration/dcdn/user-guide/http-status-codes) as ER rate limiting or overload (including too many concurrent requests), and 599 as an uncaught request-context or initialization exception. EdgeAegis opens the origin circuit for either status and converts it to a no-store `503`; `x-edgeaegis-upstream-status` retains the ER status for diagnosis. It does not retry these statuses by default, since retrying an overloaded ER can add load. Configure an explicit safe-method failover only if the 14 targets are equivalent and your observations support it.

For streamed responses, EdgeAegis holds the per-origin slot until the body finishes or is cancelled, and records a circuit-breaker failure when the stream ends unexpectedly. If the upstream fails after response bytes have already been sent, HTTP cannot replace that partial response with a new `503`; investigate truncation and platform ER logs as well.

For load reduction across ESA POPs, use [ESA's edge cache](https://help.aliyun.com/en/edge-security-acceleration/esa/user-guide/get-started-with-cache) for large static assets and explicitly public, read-only endpoints. This is the layer that can serve a cache hit without an origin fetch. Use cache rules based on request features such as method and path, preserve query parameters that affect content, and exclude credentials, session cookies, personalized responses, and `Set-Cookie` responses. Keep the required ESA/EdgeAegis security checks in the request path; confirm ESA's security and cache ordering for the site before enabling a rule that could serve a cache hit without running the required WAF. EdgeAegis's own small cache only stores responses that are `public`, text or JSON, at most 8 KiB, and returned to an unauthenticated, cookie-free, non-conditional GET. It is isolate-local and is not a substitute for POP caching.

If stale content is acceptable for a resource, ESA supports [stale-while-revalidate and stale-if-error](https://help.aliyun.com/en/edge-security-acceleration/esa/user-guide/default-cache-rule); apply these only to public content with a clear freshness policy. Preserve the query string in the cache key unless parameters are known to be irrelevant. Cache purges across many paths and ESA development mode can sharply increase origin traffic, so avoid using them during a load event. Inspect `x-site-cache-status` / ESA cache analysis, origin ER concurrency, and 598/599 counts together to confirm that hits are reducing origin fetches without changing security behavior.

The design follows established proxy patterns: [OpenResty's concurrency limiter](https://github.com/openresty/lua-resty-limit-traffic) bounds backend requests, while [Cloudflare Pingora's pooling guide](https://github.com/cloudflare/pingora/blob/main/docs/user_guide/pooling.md) describes the benefit of reusing upstream connections. In ESA, POP caching is the cross-node mechanism; the EdgeAegis bulkhead is a local overload guard.

## Rule and CVE sync

- OWASP CRS sync: `npm run rules:sync` (manual). `.github/workflows/update-crs.yml` checks upstream releases daily and opens or refreshes a pull request only after per-file hashes, complete rule execution, regex behavior, and the ESA bundle pass validation. The generated literal matcher plan is committed with the same bundle so all hosts use the same compiled rules.
- CVE virtual patch research sync: `npm run cve:sync -- --dry-run` (unverified candidates stay `pending_research` and are never auto-enabled for blocking).

## Shared intelligence service (optional)

Self-host the zero-dependency exchange server with `src/intel-server.js` and configure `sharedIntel` in `aegis.config.js` with separate opt-in flags (`uploadEnabled`, `subscribeEnabled`, `autoApplyMode`). Both signal uploads and feed reads require signed requests from configured nodes; the server replaces submitted `sourceId` values with the authenticated node identity.

When using `high_confidence_block` with subscriptions, set a **separate**, secret `feedSigningSecret` (at least 32 characters) on both the client and exchange server. Signed feeds are verified before ingestion. Do not enable network-wide blocking without trusted node credentials and monitoring.

## Browser challenges

Set `challenge.enabled: true` only with a configured HMAC key (`challenge.keys`) and a deliberate client integration. A 403 challenge response returns `x-edgeaegis-challenge-token`, `x-edgeaegis-challenge-expires` and `x-edgeaegis-challenge-bits`. The client finds a bounded alphanumeric proof value such that `SHA256(token + ':' + proof)` has at least the advertised number of leading zero bits, and retries using `x-edgeaegis-challenge` (token) and `x-edgeaegis-proof` (solution). A token echoed without proof is rejected. The challenge is optional computational friction, not a CAPTCHA or proof of a human. Local replay protection is per running instance; use an atomic distributed `consumeIfAbsent` store when cross-node one-time verification is required.
