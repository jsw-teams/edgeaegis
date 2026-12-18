# EdgeAegis

[简体中文](README.zh-CN.md) | **English**

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/jsw-teams/edgeaegis)
[![Open Aliyun ESA Console](https://img.shields.io/badge/Aliyun%20ESA-Console%20Import-orange)](https://esa.console.aliyun.com/)

EdgeAegis is a zero-runtime-dependency Fetch API firewall and reverse proxy for edge workers and Node.js. All production adapters run the complete native SecLang/OWASP CRS ruleset with PCRE2 and libinjection WebAssembly engines.

## Requirements

- Node.js 20.19 or newer for the complete SecLang/CRS engine and Node server.
- Node.js 22.12 or newer for Wrangler builds.
- Zero third-party runtime dependencies (enforced by `npm run audit:runtime`).

## Six Self-Developed Core Mechanisms

1. **Cross-Request Behavioral Correlation Engine (`src/adaptive-risk.js`)**
   - Normalizes IPv4, IPv6 (`/64` prefix default), and optional session binding (`ip|s:<session>`) to reduce NAT/shared-egress collateral blocking.
   - Tracks bounded path templates (collapsing numeric IDs and UUIDs), path change sequences, sensitive probe paths, inter-arrival interval anomalies (low-and-slow periodic scanning), and UA shifts.
   - Uses bounded LRU + TTL + exponential half-life decay, plus optional `exportDelta()` / `mergeRemoteState()` cross-node sync hooks.
   - Benign path diversity alone never triggers blocking or challenges.

2. **Adaptive Risk Scoring & Decision Engine (`src/adaptive-risk.js`, integrated in `src/shield.js`)**
   - Fuses weighted attack evidence (category, severity, reliability, cross-category bonus) with deduplication cooldowns and bounded normal-traffic recovery (poisoning resistant).
   - Supports per-route baselines (`routeBaselines`) and graduated modes: `off`, `observe`, `block` (legacy threshold block), and `enforce` (`observe` / `rate_limit` / `challenge` / `block` / `temp_ban`).
   - Supports policy versioning (`updatePolicy()`), false-positive feedback (`recordFalsePositive()`), fast rollback (`rollbackPolicy()`), and structured explainable events.
   - Fixed `src/shield.js` response finalization so non-attack upstream `5xx` or response-size-limit hits never penalize `adaptiveRisk`.

3. **Active Security Challenge & Request Authenticity (`src/challenge.js`)**
   - Web Crypto HMAC-SHA256 short-lived signed tokens with nonce replay protection, key rotation (`activeKeyId` + `keys`), and binding to session, purpose, and scope.
   - Separate browser challenge flow and API client signature flow (`x-edgeaegis-ts`, `x-edgeaegis-nonce`, `x-edgeaegis-sig`).
   - Configurable `nonJsPolicy` (`allow_observe`, `fallback_rate_limit`, `block`) and `allowMachineClients`.
   - Passing a challenge only moderates risk score with a bounded TTL; it **never** skips full OWASP CRS inspection.
   - Browser challenges also require a bounded SHA-256 proof-of-work (`browserWorkBits`, 12–24; default 12). The signed token alone is insufficient; return `x-edgeaegis-challenge` and `x-edgeaegis-proof` with a solution whose SHA-256 digest of `token:proof` has the required leading zero bits. This raises automation cost but does **not** establish human identity. Cross-node nonce replay prevention requires atomic `replayStore.consumeIfAbsent(nonce, expiresAt)`.

4. **CVE Virtual Patching & Automated Sync (`src/virtual-patch.js`, `tools/sync-cve-patches.mjs`)**
   - Treats virtual patches explicitly as temporary mitigations (`temporaryMitigation: true`).
   - Supports `user` vs `upstream` priority, `observe` / `canary` / `enforce` modes, expiry, route/method scoping, CRUD (`upsertPatch`, `removePatch`, `setPatchEnabled`), and rollback.
   - Unverified candidate rules (`verified !== true`) are strictly barred from production blocking.
   - Automated scheduled + manual sync workflow in `.github/workflows/rule-sync.yml`.

5. **Distributed Shared Security Intelligence (`src/shared-intel.js`, `src/intel-server.js`)**
   - Separate opt-in controls: `uploadEnabled`, `subscribeEnabled`, `autoApplyMode` (`off` | `observe` | `high_confidence_block`). All default to disabled.
   - Strictly strips raw bodies, cookies, `Authorization`, tokens, secrets, and PII via `sanitizeIntelSignal()`.
   - HMAC-SHA256 node authentication, source reputation scoring, multi-source cross-validation (`minSourcesForBlock`), expiration, revocation, and graceful offline fallback.
   - Includes a self-hostable zero-dependency Node exchange server (`src/intel-server.js`).

6. **Self-Developed SecLang Engine Optimization (`scr/seclang/`, `tools/build-esa.mjs`)**
   - Preserves full SecLang semantics (chain, TX, variable sets, transformations, anomaly scoring, exclusions, request/response phases).
   - Eliminates unnecessary header stringification in `src/shield.js` when custom CRS rules do not target `headers`.
   - Reports exact ESA bundle size, WASM module sizes, and 4 MB soft / 5 MB hard headroom in `tools/build-esa.mjs`.

## Deployment

- **Cloudflare Workers (One-Click Deploy)**: Click the Deploy to Cloudflare button above, or run `npm run build:crs:cloudflare && npm run deploy`.
- **Alibaba Cloud ESA Pages (Console Import)**: [Open the ESA Console](https://esa.console.aliyun.com/) and import `jsw-teams/edgeaegis` (`main` branch). This is a console entry point, not a pre-filled one-click auth URL. The root `esa.jsonc` supplies `buildCommand: "npm run build:esa"` and `entry: "./dist/esa/worker.js"`. Enable the trusted `ali-real-client-ip` Managed Conversion header, and do **not** configure static assets that bypass the WAF.
  - CLI alternative: `npm install && npm run deploy:esa` (requires `ESA_ACCESS_KEY_ID` / `ESA_ACCESS_KEY_SECRET` via `esa-cli login` or CI secrets).
- **Vercel / Netlify / EdgeOne / Node.js / VPS**: See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Commands

| Command | Purpose |
| --- | --- |
| `npm run audit:runtime` | Verify zero runtime third-party dependencies |
| `npm run test:security` | Verify adaptive risk, challenge, virtual patch, shared intel, and shield integration |
| `npm run test:ip-groups` | Verify CIDR IP group matching |
| `npm run test` | Run full dependency audit, CRS build, regex/base64/form/IP/security/CRS tests |
| `npm run build:esa` | Build self-contained ESA ESM bundle (CRS + PCRE2 + libinjection + HTML) with size diagnostics |
| `npm run build:crs:cloudflare` | Dry-run Cloudflare Workers full-CRS bundle |
| `npm run rules:sync` | Fetch, verify, and compile latest OWASP CRS bundle |
| `npm run cve:sync` | Run CVE virtual patch research sync (`--dry-run`, `--offline` supported) |

## Docs

- [Build and Deployment Guide](docs/DEPLOYMENT.md)
- [Configuration and First Request](docs/TUTORIAL.md)

## License

Apache-2.0
