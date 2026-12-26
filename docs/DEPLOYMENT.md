# EdgeAegis Build and Deployment

[English README](../README.md) | [简体中文 README](../README.zh-CN.md)

Cloudflare, ESA, EdgeOne, Vercel, Netlify, and Node.js share the complete SecLang/OWASP CRS engine and pinned rule bundle. Requests execute phases 1/2 and inspected responses execute phases 3/4/5. Literal prefilters skip only rules that cannot match their required input. Large request bodies use bounded streaming detection while preserving the original stream; small supported request bodies go through the complete CRS body rules. Runtime third-party dependencies are forbidden (`npm run audit:runtime`).

## Requirements

- Node.js 20.19+ for the full SecLang/CRS engine and Node server.
- Node.js 22.12+ for Cloudflare Wrangler builds.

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

## Rule and CVE sync

- OWASP CRS sync: `npm run rules:sync` (manual). `.github/workflows/update-crs.yml` checks upstream releases daily and opens or refreshes a pull request only after per-file hashes, complete rule execution, regex behavior, and the ESA bundle pass validation. The generated literal matcher plan is committed with the same bundle so all hosts use the same compiled rules.
- CVE virtual patch research sync: `npm run cve:sync -- --dry-run` (unverified candidates stay `pending_research` and are never auto-enabled for blocking).

## Shared intelligence service (optional)

Self-host the zero-dependency exchange server with `src/intel-server.js` and configure `sharedIntel` in `aegis.config.js` with separate opt-in flags (`uploadEnabled`, `subscribeEnabled`, `autoApplyMode`).

When using `high_confidence_block` with subscriptions, set a **separate**, secret `feedSigningSecret` (at least 32 characters) on both the client and exchange server. The server requires configured `nodeKeys` for authenticated uploads; a submitted `sourceId` is replaced with the authenticated node identity so one node cannot claim multiple independent sources. Unsigned or altered feeds are rejected before ingestion. Do not enable network-wide blocking without trusted node credentials and monitoring.

## Browser challenges

Set `challenge.enabled: true` only with a configured HMAC key (`challenge.keys`) and a deliberate client integration. A 403 challenge response returns `x-edgeaegis-challenge-token`, `x-edgeaegis-challenge-expires` and `x-edgeaegis-challenge-bits`. The client finds a bounded alphanumeric proof value such that `SHA256(token + ':' + proof)` has at least the advertised number of leading zero bits, and retries using `x-edgeaegis-challenge` (token) and `x-edgeaegis-proof` (solution). A token echoed without proof is rejected. The challenge is optional computational friction, not a CAPTCHA or proof of a human. Local replay protection is per running instance; use an atomic distributed `consumeIfAbsent` store when cross-node one-time verification is required.
