# EdgeAegis build and deployment

EdgeAegis provides a lightweight Fetch API shield by default. The full native SecLang/OWASP CRS engine is an explicit option because it includes a verified rules bundle and WASM backends.

## Local build

Use Node.js 18.18 or newer for the lightweight server. The CRS engine needs Node.js 20.19 or newer; building a Cloudflare worker with Wrangler needs Node.js 22.12 or newer.

```sh
npm install
npm run doctor
npm test
npm run build cloudflare
```

The platform build writes a worker entry under `dist/<platform>/` and standalone `errors/403.html`, `errors/404.html`, and `errors/5xx.html` pages. The generated worker embeds the trusted page source, so error handling stays self-contained at runtime.

Cloudflare, ESA, and EdgeOne builds share the lightweight WAF and compile `ipGroups` into the function bundle. Use the matching target so the adapter reads the platform's trusted client-IP header:

```sh
npm run build:cloudflare
npm run build:esa
npm run build:edgeone
```

The entry points are `dist/cloudflare/worker.js`, `dist/esa/worker.js`, and `dist/edgeone/worker.js`. ESA must have the `ali-real-client-ip` Managed Conversion request header enabled; without a trusted platform address, IP-group checks cannot identify the visitor. Do not substitute arbitrary `X-Real-IP` or `X-Forwarded-For` headers.

## Cloudflare Workers

The normal configuration uses the lightweight adapter and text modules for the editable `respond/*.html` files:

```sh
npx wrangler deploy --config wrangler.jsonc
```

To use full CRS inspection, build and deploy the CRS-specific adapter:

```sh
npm run build:crs:cloudflare
npx wrangler deploy --config wrangler-crs.jsonc
```

The CRS adapter compiles the bundled SecLang rules, PCRE2, and libinjection modules during worker build. Response body inspection is bounded per response by `waf.crs.maxResponseBytes` and shares the `limits.maxBufferedBodyBytes` per-instance budget with request inspection. If aggregate buffers are full, the request receives a retryable 503 instead of buffering past the configured cap.

## Node.js and VPS

```sh
HOST=127.0.0.1 PORT=8787 npm run start
```

The Node CLI reads static pages from `respond/` at startup. Set `waf.engine: "crs"` in `aegis.config.js` to load the full rule bundle. Keep TLS termination and verified client-IP forwarding at a trusted reverse proxy; do not trust arbitrary client-supplied IP headers.

## Vercel, Netlify, EdgeOne, and ESA

Use the adapter and deployment configuration already configured for the target project. The common lightweight shield runs on all adapters. To customize error HTML directly in those adapters, set trusted complete HTML strings in `aegis.config.js`:

```js
errorPages: {
  "403": "<!doctype html><html lang=\"zh-CN\"><body><h1>访问受限</h1></body></html>",
  "404": "<!doctype html><html lang=\"zh-CN\"><body><h1>页面不存在</h1></body></html>",
  "5xx": "<!doctype html><html lang=\"zh-CN\"><body><h1>服务暂不可用</h1></body></html>"
}
```

Edit `respond/` and use the generated worker build when the deployment flow bundles local static files. All configured error pages are checked as complete HTML smaller than 256 KiB. API clients continue to receive JSON.

For Cloudflare Workers Free, ESA Free, and EdgeOne Free functions, keep the lightweight engine and bounded local IP groups. Do not enable the CRS/WASM profile on these small CPU budgets without a separate measurement on the provider runtime. EdgeAegis does not require the premium native IP-group feature for its own checks.

## Rule updates

The upstream registry is `rules/seclang-upstreams.json`. A manual update is:

```sh
npm run rules:sync
npm test
npm run build:crs:cloudflare
```

Rule synchronization is manual; there is no scheduled workflow that changes the bundle. `npm run rules:sync` rebuilds the local verifier before fetching upstream rules, then retries transient failures with a timeout and bounded backoff, verifies Git blob and SHA-256 checksums, compiles every source SecLang statement in strict mode, checks common inbound and outbound attacks, differentially checks regex prefilters against PCRE2, and requires a 10 KiB form-request p95 below 10 ms before replacing the bundle. The remaining commands run the full test suite and a Cloudflare dry run. When a release change is pushed to `main`, `publish.yml` runs the verification and publishes the package through npm trusted publishing.
