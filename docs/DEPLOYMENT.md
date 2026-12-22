# EdgeAegis Build and Deployment

[English README](../README.md) | [简体中文 README](../README.zh-CN.md)

All EdgeAegis production adapters run the complete native SecLang/OWASP CRS engine with PCRE2 and libinjection WebAssembly modules. Runtime third-party dependencies are forbidden (`npm run audit:runtime`).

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

## Platform targets

| Platform | Entry / Config | Trusted Client IP Header | Build Command |
| --- | --- | --- | --- |
| Cloudflare Workers | `wrangler.jsonc` -> `src/adapters/cloudflare.js` | `cf-connecting-ip` | `npm run build:crs:cloudflare` |
| Aliyun ESA Pages | `esa.jsonc` -> `dist/esa/worker.js` | `ali-real-client-ip` | `npm run build:esa` |
| Tencent EdgeOne | `src/adapters/edgeone.js` | `eo-connecting-ip` | `npm run build:edgeone` |
| Vercel | `vercel.json` -> `src/adapters/vercel.js` | `x-vercel-forwarded-for` | `npm run build:vercel` |
| Netlify Edge | `netlify.toml` -> `dist/netlify/` | `x-nf-client-connection-ip` | `npm run build:netlify` |
| Node.js / VPS / Docker | `Dockerfile` / `src/server.js` | Trusted proxy CIDR config | `npm run start` |

Each adapter reads only its own platform's trusted header and never chains or falls back to arbitrary `X-Forwarded-For` or `X-Real-IP`.

## Aliyun ESA Pages notes

- Root `esa.jsonc` configures:
  - `entry`: `./dist/esa/worker.js`
  - `installCommand`: `npm install`
  - `buildCommand`: `npm run build:esa`
- Enable **Managed Conversion** for `ali-real-client-ip` in the ESA console so client IP identification works accurately.
- Do **not** route static assets outside the firewall function if WAF protection is required.
- `npm run build:esa` enforces a 4 MB soft budget against the 5 MB Edge Routine limit and prints WASM module sizes and remaining headroom.

## Rule and CVE sync

- OWASP CRS sync: `npm run rules:sync` (manual) or `.github/workflows/rule-sync.yml` (scheduled weekly).
- CVE virtual patch research sync: `npm run cve:sync -- --dry-run` (unverified candidates stay `pending_research` and are never auto-enabled for blocking).

## Shared intelligence service (optional)

Self-host the zero-dependency exchange server with `src/intel-server.js` and configure `sharedIntel` in `aegis.config.js` with separate opt-in flags (`uploadEnabled`, `subscribeEnabled`, `autoApplyMode`).

When using `high_confidence_block` with subscriptions, set a **separate**, secret `feedSigningSecret` (at least 32 characters) on both the client and exchange server. The server requires configured `nodeKeys` for authenticated uploads; a submitted `sourceId` is replaced with the authenticated node identity so one node cannot claim multiple independent sources. Unsigned or altered feeds are rejected before ingestion. Do not enable network-wide blocking without trusted node credentials and monitoring.

## Browser challenges

Set `challenge.enabled: true` only with a configured HMAC key (`challenge.keys`) and a deliberate client integration. A 403 challenge response returns `x-edgeaegis-challenge-token`, `x-edgeaegis-challenge-expires` and `x-edgeaegis-challenge-bits`. The client finds a bounded alphanumeric proof value such that `SHA256(token + ':' + proof)` has at least the advertised number of leading zero bits, and retries using `x-edgeaegis-challenge` (token) and `x-edgeaegis-proof` (solution). A token echoed without proof is rejected. The challenge is optional computational friction, not a CAPTCHA or proof of a human. Local replay protection is per running instance; use an atomic distributed `consumeIfAbsent` store when cross-node one-time verification is required.
