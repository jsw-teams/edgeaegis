# Build and deploy

The platform handlers use the complete SecLang/OWASP CRS engine and the same shared firewall runtime. The platform adapters only supply a runtime-compatible CRS loader, trusted client IP, environment bindings, and request context.

## Platform profiles

| Platform | Runtime entry | Execution notes |
| --- | --- | --- |
| Cloudflare Workers Free | `src/adapters/cloudflare.js` | Full CRS runs in the Worker isolate under the [10 ms CPU limit](https://developers.cloudflare.com/workers/platform/limits/). The adapter does not add a smaller body limit or relax CRS coverage. |
| Netlify Edge | `src/adapters/netlify.js` | Deno Edge Function with a [50 ms CPU allowance](https://docs.netlify.com/build/edge-functions/limits/) per request. Set environment variables in Netlify's Functions scope; the adapter reads them from [`Netlify.env`](https://docs.netlify.com/build/edge-functions/api/#netlifyenv). |
| Vercel | `src/adapters/vercel.js` | Node.js Function using the Node CRS loader. Vercel Node Functions on Fluid compute have a [300 second default duration](https://vercel.com/docs/functions/configuring-functions/duration); monitor active CPU separately from I/O duration. |
| Alibaba ESA Pages | `src/adapters/esa.js` | ESA Edge Function using the Fetch/V8 runtime and full CRS. Current Edge Functions allow [100 ms CPU per request](https://help.aliyun.com/en/edge-security-acceleration/esa/user-guide/edge-function). |
| Tencent EdgeOne | `src/adapters/edgeone.js` | EdgeOne Pages Edge Function using the Fetch/V8 runtime and full CRS. The documented per-invocation CPU slice is [200 ms](https://pages.edgeone.ai/document/edge-functions). |

Provider limits and plans change. Confirm the target account's current quota and production CPU metrics before rollout. The local benchmark reports Windows/Node results only; it does not certify an edge provider's CPU budget.

## Cloudflare Workers

`wrangler.jsonc` points directly at the complete CRS adapter:

```sh
npm run build:crs:cloudflare
npm run deploy
```

All CRS rules remain loaded, and request/response inspection remains enabled. The repository's local Node benchmark does not establish that the Worker Free CPU ceiling can contain every complete inspection; optimize the shared execution path and validate with Worker CPU profiles before claiming that guarantee.

## Build commands

```sh
npm install
npm run doctor
npm run build:cloudflare
npm run build:netlify
npm run build:vercel
npm run build:esa
npm run build:edgeone
```

Netlify's build emits a self-contained Deno-compatible edge bundle and embeds the local WebAssembly modules. Cloudflare, ESA, and EdgeOne use the shared Fetch runtime adapter and embedded CRS assets. Vercel uses Node.js and reads the checked-in CRS/WASM files through the Node loader.

No environment variable is required for the default full CRS firewall, proxy settings, or automatic L2 protection. Netlify runtime variables, if used for observe/off mode or explicit policy, must have Functions scope and a new deploy after changing them. Other platform entries read optional mode/policy bindings through their normal runtime environment interfaces.

## L0/L1/L2 rollout

1. Deploy the full CRS adapter. All routes get stable learning IDs automatically (the built-in health route is excluded).
2. L2 learns and L0 applies the derived token bucket automatically after the training gate. Read `edgeaegis_l2_review` reports in platform function logs.
3. Use `EDGEAEGIS_L2_MODE=observe` to turn off the adaptive limit temporarily while retaining learning/reporting. Use `off` for a complete L2 rollback. L0's existing rate limiter and full CRS remain active.
4. If a route needs a fixed operator-defined cap, set a versioned `EDGEAEGIS_L2_POLICY` with `EDGEAEGIS_L2_MODE=enforce`; that policy takes precedence over the automatic learned cap for the route.

The explicit policy is time-limited to at most 15 minutes and versions must increase monotonically. An empty policy list at a newer version removes all explicit caps and restores automatic learning. Details and schema: [Adaptive Protection](ADAPTIVE-PROTECTION.md).

## NGINX/OpenResty-aligned proxy configuration

Configure common NGINX-style upstream settings in `aegis.config.js` under `proxy`; override on an individual route with `route.proxy`. Supported controls include connection/send/read timeouts, request and response buffering, forwarded headers, host preservation, request/response header edits, redirects, multiple upstreams, retry status codes, and circuit breaking. See the configuration reference in [Adaptive Protection](ADAPTIVE-PROTECTION.md).

Fetch runtimes stream response bodies when `responseBuffering` is off. They do not provide NGINX disk temporary files, arbitrary TCP proxying, or OpenResty cosockets. All in-memory buffering has an explicit byte cap.

## Rule updates

The upstream registry is `rules/seclang-upstreams.json`; CRS resolves from the upstream `latest` release tag and pins the resulting commit plus file hashes in the bundle. The scheduled GitHub workflow checks daily, downloads and hash-verifies the new release, strictly validates full CRS, then opens or refreshes an update pull request. `npm run rules:sync` runs the same sync manually. Merging the generated bundle and deploying a new version loads the update.

For an upstream WAF control API, set `upstreamWafApi.endpoint` in `aegis.config.js` and store its bearer token as `EDGEAEGIS_UPSTREAM_WAF_TOKEN` in the target platform's secret store. The API receives aggregated L2 evidence asynchronously and may return a versioned policy for local L0 enforcement; see [the API contract](ADAPTIVE-PROTECTION.md#上游-waf-api-联动). The setting is optional, and local complete CRS protection works with the default empty endpoint.
