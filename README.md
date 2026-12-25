# EdgeAegis

[简体中文](README.zh-CN.md) | **English**

EdgeAegis is a zero-runtime-dependency Fetch API firewall and reverse proxy for edge workers and Node.js. Cloud adapters share a lightweight, feature-selected CRS profile; the complete native SecLang/OWASP CRS engine remains available to local and Node tooling.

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
- Passing a challenge only moderates risk score with a bounded TTL; it **never** skips selected CRS feature inspection.
   - Browser challenges also require a bounded SHA-256 proof-of-work (`browserWorkBits`, 12–24; default 12). The signed token alone is insufficient; return `x-edgeaegis-challenge` and `x-edgeaegis-proof` with a solution whose SHA-256 digest of `token:proof` has the required leading zero bits. This raises automation cost but does **not** establish human identity. Cross-node nonce replay prevention requires atomic `replayStore.consumeIfAbsent(nonce, expiresAt)`.

4. **CVE Virtual Patching & Automated Sync (`src/virtual-patch.js`, `tools/sync-cve-patches.mjs`)**
   - Treats virtual patches explicitly as temporary mitigations (`temporaryMitigation: true`).
   - Supports `user` vs `upstream` priority, `observe` / `canary` / `enforce` modes, expiry, route/method scoping, CRUD (`upsertPatch`, `removePatch`, `setPatchEnabled`), and rollback.
   - Unverified candidate rules (`verified !== true`) are strictly barred from production blocking.
   - Daily upstream release checks open a reviewable CRS update pull request after hash, semantic, regex, and ESA bundle validation.

5. **Distributed Shared Security Intelligence (`src/shared-intel.js`, `src/intel-server.js`)**
   - Separate opt-in controls: `uploadEnabled`, `subscribeEnabled`, `autoApplyMode` (`off` | `observe` | `high_confidence_block`). All default to disabled.
   - Strictly strips raw bodies, cookies, `Authorization`, tokens, secrets, and PII via `sanitizeIntelSignal()`.
   - HMAC-SHA256 node authentication, source reputation scoring, multi-source cross-validation (`minSourcesForBlock`), expiration, revocation, and graceful offline fallback.
   - Includes a self-hostable zero-dependency Node exchange server (`src/intel-server.js`).

6. **Shared Lightweight CRS Feature Engine (`src/crs-feature-engine.js`, `src/request-features.js`)**
   - Cloudflare, ESA, EdgeOne, Netlify, and Vercel use the same request engine. A cloud isolate does not compile or load the 806-rule SecLang graph or PCRE2.
   - URL and headers get cheap candidate extraction. SQLi and XSS candidates use the same libinjection detectors as CRS rules 942100 and 941100. Only confirmed detector results and bounded high-confidence supplemental signatures block; other family indicators are observed for L2 correlation.
   - Request bodies are read incrementally. Deep SQLi/XSS detection is capped at 64 Ki characters, lexical signatures at 128 KiB, and content after those budgets continues to the business handler. Binary or encoded bodies bypass text scanning. No request body is retained in learning events. This is intentionally partial CRS coverage and does not claim complete CRS rule or response-phase coverage.
   - The full SecLang compiler remains for local/Node tooling and upstream validation. The feature-profile check verifies that upstream updates still contain CRS 942100 and 941100 with their expected libinjection operators.
   - The reverse proxy keeps at most 128 explicitly public, small text/JSON GET responses in a 256 KiB per-isolate cache (8 KiB per entry, 30-second maximum age). Requests with credentials, cookies, `Vary`, or conditional headers bypass it. Cache hits still pass through the shared request feature engine. This can reduce billable origin fetches, not platform ingress-request charges.
   - Reports exact ESA bundle size, WASM module sizes, and 4 MB soft / 5 MB hard headroom in `tools/build-esa.mjs`.

## Deployment

EdgeAegis uses one release path and one shared firewall runtime. Verify and release the package with:

```sh
npm test
git push origin HEAD:main
```

The `main` push runs the release workflow, verifies supported Node versions, and publishes the new package to npm. App repositories then update the shared package version, run their existing checks, and push `main` through their GitHub deployment connection. Cloudflare, ESA, EdgeOne, Vercel, and Netlify share the selected CRS feature engine, L0/L1/L2 modules, and policy configuration. Local and Node tooling retain the complete SecLang engine. A host entry only supplies trusted request metadata and the host's fetch context.

For the one-time host connection and trusted client-IP source, see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Commands

| Command | Purpose |
| --- | --- |
| `npm run audit:runtime` | Verify zero runtime third-party dependencies |
| `npm run test:security` | Verify adaptive risk, challenge, virtual patch, shared intel, and shield integration |
| `npm run test:crs-feature` | Verify selected CRS feature signals and low-cost edge inspection |
| `npm run test:ip-groups` | Verify CIDR IP group matching |
| `npm run test` | Run full dependency audit, CRS build, regex/base64/form/IP/security/CRS tests |
| `npm run rules:sync` | Fetch, verify, compile, and regenerate the shared CRS matcher plan |
| `npm run cve:sync` | Run CVE virtual patch research sync (`--dry-run`, `--offline` supported) |

## Docs

- [Build and Deployment Guide](docs/DEPLOYMENT.md)
- [Configuration and First Request](docs/TUTORIAL.md)

## License

Apache-2.0
