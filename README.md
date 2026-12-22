# EdgeAegis

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/jsw-teams/edgeaegis)

EdgeAegis is a Fetch API firewall and reverse proxy for edge workers and Node.js. Production adapters use the complete SecLang/OWASP CRS ruleset with the PCRE2 and libinjection engines.

## Requirements

- Node.js 20.19 or newer for the complete SecLang/CRS engine and Node server.
- Node.js 22.12 or newer to build the Cloudflare worker with Wrangler.

The published runtime has no third-party package dependencies. The listed development tools are used only for source compilation, tests, and provider build checks; they are not imported by the deployed request handlers.

Install development tools once to run the full source and provider checks:

```sh
npm install
npm run doctor
npm run dev
```

The server listens on `127.0.0.1:8787` by default. Run `npm test` to audit runtime dependencies, build the verified CRS bundle, and validate the complete CRS corpus.

## Complete rules and CPU use

The standard Cloudflare Worker adapter loads the complete checked-in SecLang/OWASP CRS bundle. It runs inbound request and outbound response phases on every request; it does not switch to a reduced ruleset to lower CPU. The module initializes the compiled matcher once per isolate, and the request path reuses that instance. Response-size, input-size, and shared-buffer limits bound memory and regex work without removing rules; oversized or unreadable inspected responses fail closed.

The Node/VPS server and CLI default configuration also load the complete CRS engine through the local Node WebAssembly runtime:

```js
waf: {
  enabled: true,
  mode: "block",
  engine: "crs",
  crs: {
    maxResponseBytes: 1024 * 1024
  }
}
```

The CRS engine uses a checked-in source bundle and PCRE2/libinjection WASM modules. It validates the integrity of bundled upstream files and enforces a response inspection limit.

If an API intentionally accepts a MIME type outside the CRS defaults, append only that type with `waf.crs.allowedRequestContentTypes`. The engine adds it to CRS's existing protocol policy before request rules run, so the upstream content-type rule remains active. For example, a DNS-over-HTTPS endpoint can allow `application/dns-message` without skipping CRS inspection.

```js
waf: {
  engine: "crs",
  crs: {
    allowedRequestContentTypes: ["application/dns-message"],
  },
}
```

```sh
npm run build:crs:cloudflare
npm run deploy
```

The Cloudflare deploy button and `wrangler.jsonc` both select this full-rules adapter. All 706 CRS source rules remain loaded. The adapter does not reduce body coverage or use L2 throttling as a substitute for CRS inspection.

Netlify Edge uses a generated self-contained Deno-compatible bundle. `npm run build:netlify` embeds the checked-in Wasm bytes into that bundle; Deno compiles each module once at isolate startup. This avoids a runtime asset request and avoids Deno's experimental raw-byte import requirement. Netlify documents Deno as its Edge runtime and recommends bundled ESM for generated integrations.

### Platform execution profiles

| Platform | Shared firewall adapter | Current execution constraint to plan for |
| --- | --- | --- |
| Cloudflare Workers Free | Fetch/V8 | 10 ms CPU per request. The complete CRS path is retained; the repository benchmark measures Node locally and does not certify Worker CPU. |
| Netlify Edge | Fetch/Deno | 50 ms CPU per request. Runtime bindings are read from `Netlify.env`. |
| Vercel | Node.js Function | Node Functions on Fluid compute default to 300 s function duration; inspect active CPU metrics separately. |
| Alibaba ESA Pages | Fetch/V8 Edge Function | 100 ms CPU per request. |
| Tencent EdgeOne Pages | Fetch/V8 Edge Function | 200 ms CPU slice per invocation. |

Provider entries select a runtime-compatible full CRS loader and translate IP, environment, and request context. Firewall order, learning, automatic L0 rate enforcement, and proxy handling live in shared modules. Cloudflare Free's 10 ms limit remains a constraint to solve through execution-path optimization; requests continue through the complete CRS path without a platform-specific body cap.

## L2 adaptive learning and L0 enforcement

L2 is enabled by default. Routes receive a stable generated ID automatically, so no environment variable or per-route learning setup is needed. L2 learns one-minute route traffic samples over a bounded baseline, uses median/MAD for volume spikes, and derives per-client rate limits from peak-rate P95. After at least 10 minutes, 100 accepted requests, and 10 clients, L0 automatically enforces the learned route token bucket after full inbound CRS inspection. Complete response CRS inspection still runs before the response is returned.

L2 reports anomaly evidence and applied rate settings in platform function logs. Client IPs stay only in a bounded instance-local memory map and never enter the report. Training is per isolate and is not presented as a global baseline. Set `EDGEAEGIS_L2_MODE=observe` to temporarily keep learning and reports while disabling automatic learned limits; set it to `off` to disable L2. A versioned short-lived `EDGEAEGIS_L2_POLICY` can explicitly override route limits. See [L0/L1/L2 learning and policy format](docs/ADAPTIVE-PROTECTION.md).

Refresh the source bundle manually with:

```sh
npm run rules:sync
```

This resolves the current upstream release, verifies every downloaded Git blob, strictly compiles every source rule, checks representative inbound and outbound attacks, differentially checks regex prefilters against PCRE2, and requires a 10 KiB form-request p95 under 10 ms before atomically replacing the checked-in bundle. The command builds the verifier from current source first, so synchronization cannot use a stale local engine. Transient network errors receive a bounded retry with a timeout and backoff. A failed fetch or validation leaves the last verified bundle in place.

Rule synchronization is manual. Run the commands above after an upstream release and review the generated bundle; eligible changes pushed to `main` are verified and published by `.github/workflows/publish.yml` using npm trusted publishing. There is no scheduled rule-sync workflow.

## Static error pages

Edit the complete HTML files in `respond/`:

- `403.html` for WAF denials.
- `404.html` for missing routes.
- `5xx.html` for origin, worker, and internal server failures.

Each source must be a complete HTML document smaller than 256 KiB. The only runtime template values are `{{status}}`, `{{ruleId}}`, and `{{errorCode}}`; inserted values are HTML-escaped. Pages are served with a restrictive Content Security Policy and `no-store` headers. Browser requests that accept HTML receive the page; API clients receive JSON. `HEAD` responses keep the status and headers but have no body.

`npm run build` emits standalone `dist/<platform>/errors/403.html`, `404.html`, and `5xx.html` files and embeds the same page source in the generated worker. The Cloudflare adapters import the `respond/*.html` files with Wrangler's `Text` rule. For other adapters, an optional `errorPages` object in `aegis.config.js` can provide trusted inline HTML pages.

## Routes and configuration

`aegis.config.js` is the main configuration. It defines route targets, allowed hosts, request limits, rate limits, complete WAF rules, adaptive learning, proxy behavior, and response headers. A route can forward to an origin or invoke a registered function such as the built-in `/health` handler. Functions are statically registered in `functions/index.js`, then dynamically selected by route name. Each route grants only the environment bindings it lists in `functionBindings`; `waitUntil` is an explicit `functionCapabilities` capability. Request data never becomes executable source. The NGINX-aligned proxy settings include separate connect/send/read timeouts, request/response buffering, forwarding headers, response-header edits, redirects, upstream failover, and retry rules. Streaming responses have an idle timeout; in-memory buffering has an explicit byte limit.

L2 reports can connect to an operator-owned WAF control API through `upstreamWafApi.endpoint`. Reports are sent asynchronously with the `EDGEAEGIS_UPSTREAM_WAF_TOKEN` secret binding; the API may return a short-lived versioned route token-bucket policy for L0. The connector sends aggregate evidence only and never adds network work to the current request's decision. See [the L0/L1/L2 API contract](docs/ADAPTIVE-PROTECTION.md#上游-waf-api-联动).

Business-specific rules can be added to `waf.customRules`; they run alongside the complete CRS checks:

```js
customRules: [
  { id: "private-path", target: "path", pattern: /^\/private/i, message: "Restricted path" }
]
```

The default guardrails are a 2 KiB URL limit, 64 normalized header names, 1 MiB for declared and CRS-inspected request bodies, 128 active requests, and a shared 16 MiB per-instance request/response inspection buffer. Oversized requests return 413/431; active-request or buffer pressure returns 503 with `Retry-After`. The byte budget covers EdgeAegis's application inspection copies, not the platform's network buffers, base runtime memory, or compiled CRS WebAssembly memory. If `waf.inspectBody` is disabled, the request body streams without buffering; when a request has no declared `Content-Length`, that streaming path is bounded by the hosting runtime rather than `maxBodyBytes`.

The Cloudflare Worker runs complete CRS inspection over the bounded request body (1 MiB by default) and inspects responses up to `waf.crs.maxResponseBytes` (1 MiB by default). Request and response inspection share `limits.maxBufferedBodyBytes`; response inspection reserves three times each chunk size for the stream tee, accumulated chunks, and contiguous inspection copy. PCRE2 applies a 100,000-match limit, depth limit of 1,000, and 64 MiB WebAssembly memory limit. These bounds constrain input size and pathological matching while keeping the full rules active. They do not provide a strict per-request CPU deadline, so inspect the target account's deployed Worker CPU metrics after rollout.

### IP groups for free edge functions

Use `ipGroups` for reusable IPv4 and IPv6 CIDR blocks without depending on paid provider-side IP Group APIs or runtime network lookups:

```js
ipGroups: [
  { id: "known-abuse", action: "block", cidrs: ["198.51.100.0/24", "2001:db8:dead::/48"] },
  { id: "trusted-office", action: "allow", cidrs: ["203.0.113.8/32"] }
]
```

These documentation ranges are examples only. Replace them with reviewed addresses before using the rules. EdgeAegis compiles lists into IPv4/IPv6 prefix tries at startup, allows up to 32 groups and 512 CIDRs, and matches in at most 32 or 128 bit steps. Block groups run before local rate limiting and WAF inspection; block always wins over overlapping allow groups. Allow groups exempt matching clients from local rate limiting. With the complete CRS engine enabled, neither IP nor path allowlists bypass CRS inspection. Invalid CIDRs and duplicate same-action prefixes fail during startup instead of silently weakening the policy.

Adapters use provider-specific client-IP headers and do not fall back to arbitrary `X-Real-IP` or `X-Forwarded-For` values. Cloudflare uses `CF-Connecting-IP`; Tencent EdgeOne uses `EO-Connecting-IP`; ESA uses `ali-real-client-ip`. ESA adds that header through Managed Conversion, which must be enabled for the site. See the [ESA Managed Conversion guide](https://help.aliyun.com/zh/edge-security-acceleration/esa/user-guide/managed-conversion).

Tencent documents managed IP groups as Standard and Enterprise plan features, while the free EO package provides basic WAF and DDoS protection. EdgeAegis's local matcher provides the same CIDR-based block/allow checks inside an EdgeAegis function on the free plan without invoking a paid IP-group service. See [EO IP Groups](https://edgeone.ai/document/57246) and the [EO Free Plan](https://cloud.tencent.com/document/product/1552/118985).

## Commands

| Command | Purpose |
| --- | --- |
| `npm run dev` | Start the local server on loopback. |
| `npm run start` | Start the Node server for production use. |
| `npm run build [platform]` | Generate a platform worker and static error pages. |
| `npm run build:cloudflare` | Build the Cloudflare full-CRS Worker entry. |
| `npm run build:netlify` | Build the self-contained Netlify Edge bundle. |
| `npm run build:vercel` | Build the Vercel Node.js Function entry. |
| `npm run build:esa` | Build the Alibaba ESA Fetch API function entry. |
| `npm run build:edgeone` | Build the Tencent EdgeOne Fetch API function entry. |
| `npm run doctor` | Load the config and report the runtime version. |
| `npm run bench` | Run the built-in lightweight WAF benchmark. |
| `npm test` | Audit runtime dependencies, build the CRS bundle, and validate the complete CRS corpus. |
| `npm run build:crs:cloudflare` | Dry-run the CRS Cloudflare worker bundle. |
| `npm run deploy` | Compile full CRS assets and deploy the Cloudflare Worker. |
| `npm run rules:sync` | Fetch, verify, and compile the latest registered rules. |

## Development docs

- [Configuration and first request](docs/TUTORIAL.md)
- [Build and deploy](docs/DEPLOYMENT.md)
- [Adaptive protection and proxy configuration](docs/ADAPTIVE-PROTECTION.md)

## License

Apache-2.0
