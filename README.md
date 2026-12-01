# EdgeAegis

EdgeAegis is a small Fetch API firewall and reverse proxy for edge workers and Node.js. Its default WAF stays lightweight; sites that need the full OWASP Core Rule Set can opt into the native SecLang engine.

## Requirements

- Node.js 18.18 or newer for the lightweight Node server and CLI.
- Node.js 20.19 or newer for the optional SecLang/CRS engine.
- Node.js 22.12 or newer to build the Cloudflare worker with Wrangler.

Install project dependencies once:

```sh
npm install
npm run doctor
npm run dev
```

The server listens on `127.0.0.1:8787` by default. Run `npm test` for the local functional suite and platform build checks.

## Lightweight WAF and full CRS

The default lightweight engine in `src/waf.js` includes bounded, configurable checks for common SQL injection, XSS, path traversal, command injection, SSRF, sensitive-file probes, and scanner user agents. It does not load the CRS bundle, WASM files, or CRS-only packages into the Worker bundle. Requests run exactly one selected rule engine: lightweight by default, or full CRS when explicitly selected.

The Cloudflare free Workers CPU limit is 10 ms per request. Keep the lightweight engine for that target; the full CRS engine is a separate profile and must be measured on the actual deployed Worker before enabling it on a free plan. The API integration adds a Cloudflare WAF rule after repeated confirmed blocks, so later requests from that source can be rejected at the edge before reaching the Worker.

To enable the full OWASP CRS for Node/VPS, set `waf.engine` in `aegis.config.js`:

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

The CRS engine uses a checked-in source bundle and PCRE2/libinjection WASM modules. It evaluates inbound and outbound CRS phases, validates the integrity of bundled upstream files, and enforces a response inspection limit. Oversized or unreadable responses fail closed with a 502. The lightweight rules remain available as a secondary check.

For Cloudflare, use `wrangler-crs.jsonc` as the worker configuration. The normal `wrangler.jsonc` continues to build the lightweight adapter.

```sh
npm run build:crs:cloudflare
npx wrangler deploy --config wrangler-crs.jsonc
```

Refresh the source bundle manually with:

```sh
npm run rules:sync
```

This resolves the current upstream release, verifies every downloaded Git blob, compiles every source rule in strict mode, and checks representative inbound and outbound attacks before atomically replacing the checked-in bundle. Transient network errors receive a bounded retry with a timeout and backoff. A failed fetch or validation leaves the last verified bundle in place.

The GitHub Actions workflow repeats the full CRS, real `workerd` runtime, and Cloudflare build checks on pushes and pull requests. On `main`, it checks for upstream releases every six hours and commits only a bundle that passed those checks.

## Static error pages

Edit the complete HTML files in `respond/`:

- `403.html` for WAF denials.
- `404.html` for missing routes.
- `5xx.html` for origin, worker, and internal server failures.

Each source must be a complete HTML document smaller than 256 KiB. The only runtime template values are `{{status}}`, `{{ruleId}}`, and `{{errorCode}}`; inserted values are HTML-escaped. Pages are served with a restrictive Content Security Policy and `no-store` headers. Browser requests that accept HTML receive the page; API clients receive JSON. `HEAD` responses keep the status and headers but have no body.

`npm run build` emits standalone `dist/<platform>/errors/403.html`, `404.html`, and `5xx.html` files and embeds the same page source in the generated worker. The Cloudflare adapters import the `respond/*.html` files with Wrangler's `Text` rule. For other adapters, an optional `errorPages` object in `aegis.config.js` can provide trusted inline HTML pages.

## Routes and configuration

`aegis.config.js` is the main configuration. It defines route targets, allowed hosts, request limits, rate limits, WAF rules, and response headers. A route can forward to an origin or invoke a registered function such as the built-in `/health` handler. The proxy streams origin responses and converts origin errors into the configured static 5xx page for browser requests.

Custom lightweight WAF rules can be added to `waf.customRules`:

```js
customRules: [
  { id: "private-path", target: "path", pattern: /^\/private/i, message: "Restricted path" }
]
```

The default guardrails are a 2 KiB URL limit, 64 normalized header names, 1 MiB for declared and WAF-inspected request bodies, 128 active requests, and a shared 16 MiB per-instance request/CRS response inspection buffer. Oversized requests return 413/431; active-request or buffer pressure returns 503 with `Retry-After`. The byte budget covers EdgeAegis's application inspection copies, not the platform's network buffers, base runtime memory, or compiled CRS WebAssembly memory. Routes with `inspectBody: false` stream their request body without buffering; when a request has no declared `Content-Length`, that streaming path is bounded by the hosting runtime rather than `maxBodyBytes`.

The lightweight engine scans up to 64 KiB of a request body by default (configurable up to 256 KiB), while it buffers at most `limits.maxBodyBytes`. Full CRS mode inspects the complete buffered request body, defaulting to 1 MiB, and caps each response at `waf.crs.maxResponseBytes` (default 1 MiB). Request and CRS response inspection share `limits.maxBufferedBodyBytes`; response inspection reserves three times each chunk size for the stream tee, accumulated chunks, and contiguous inspection copy. PCRE2 applies a 100,000-match limit, depth limit of 1,000, and 64 MiB WebAssembly memory limit. These resource caps bound inputs and regex work, but do not provide a strict per-request CPU-time deadline; verify full CRS against the target provider's CPU quota.

### IP groups for free edge functions

Use `ipGroups` for reusable IPv4 and IPv6 CIDR blocks without depending on paid provider-side IP Group APIs or runtime network lookups:

```js
ipGroups: [
  { id: "known-abuse", action: "block", cidrs: ["198.51.100.0/24", "2001:db8:dead::/48"] },
  { id: "trusted-office", action: "allow", cidrs: ["203.0.113.8/32"] }
]
```

These documentation ranges are examples only. Replace them with reviewed addresses before using the rules. EdgeAegis compiles lists into IPv4/IPv6 prefix tries at startup, allows up to 32 groups and 512 CIDRs, and matches in at most 32 or 128 bit steps. Block groups run before local rate limiting and WAF inspection; block always wins over overlapping allow groups. Allow groups bypass both, like `waf.allowIps`. Invalid CIDRs and duplicate same-action prefixes fail during startup instead of silently weakening the policy.

Adapters use provider-specific client-IP headers and do not fall back to arbitrary `X-Real-IP` or `X-Forwarded-For` values. Cloudflare uses `CF-Connecting-IP`; Tencent EdgeOne uses `EO-Connecting-IP`; ESA uses `ali-real-client-ip`. ESA adds that header through Managed Conversion, which must be enabled for the site. See the [ESA Managed Conversion guide](https://help.aliyun.com/zh/edge-security-acceleration/esa/user-guide/managed-conversion).

Tencent documents managed IP groups as Standard and Enterprise plan features, while the free EO package provides basic WAF and DDoS protection. EdgeAegis's local matcher provides the same CIDR-based block/allow checks inside an EdgeAegis function on the free plan without invoking a paid IP-group service. See [EO IP Groups](https://edgeone.ai/document/57246) and the [EO Free Plan](https://cloud.tencent.com/document/product/1552/118985).

## Commands

| Command | Purpose |
| --- | --- |
| `npm run dev` | Start the local server on loopback. |
| `npm run start` | Start the Node server for production use. |
| `npm run build [platform]` | Generate a platform worker and static error pages. |
| `npm run build:cloudflare` | Build the Cloudflare lightweight Worker entry. |
| `npm run build:esa` | Build the Alibaba ESA Fetch API function entry. |
| `npm run build:edgeone` | Build the Tencent EdgeOne Fetch API function entry. |
| `npm run doctor` | Load the config and report the runtime version. |
| `npm run bench` | Run the built-in lightweight WAF benchmark. |
| `npm test` | Run lightweight, SecLang, CRS integration, real `workerd`, and bundle checks. |
| `npm run build:crs:cloudflare` | Dry-run the CRS Cloudflare worker bundle. |
| `npm run rules:sync` | Fetch, verify, and compile the latest registered rules. |

## Development docs

- [Configuration and first request](docs/TUTORIAL.md)
- [Build and deploy](docs/DEPLOYMENT.md)

## License

Apache-2.0
