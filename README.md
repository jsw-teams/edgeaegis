# EdgeAegis

## Node ingress HTTPS redirects

The Nginx-style `.config` parser accepts a server-level HTTPS redirect on an HTTP-only listener. Use `308` to preserve POST bodies when redirecting DoH clients:

```nginx
http {
  server {
    listen 80;
    listen 8080;
    server_name api.example.com;
    return 308 https://$host$request_uri;
  }

  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_certificate /etc/ssl/api/fullchain.pem;
    ssl_certificate_key /etc/ssl/api/privkey.pem;
    location = /connect/dquery { proxy_pass http://127.0.0.1:18081; }
  }
}
```

[简体中文](README.zh-CN.md) | **English**

EdgeAegis is a zero-runtime-dependency Fetch API firewall and reverse proxy for edge workers and Node.js. Cloud adapters and Node.js share the complete SecLang/OWASP CRS engine, rule bundle, and request/response phase logic. Conservative literal prefilters skip rules only when their required input is absent; they do not select a reduced rule family.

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
- Passing a challenge only moderates risk score with a bounded TTL; it **never** skips CRS inspection.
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

6. **Shared CRS Execution and Bounded Streaming (`src/crs-edge.js`, `src/crs-engine.js`, `src/shield.js`)**
   - Cloudflare, ESA, EdgeOne, Netlify, Vercel, and Node.js use the same pinned SecLang bundle and executable rule graph. Request phases 1/2 and response phases 3/4/5 run through the shared engine.
   - The compiled literal index avoids PCRE work for rules whose required literal is absent. PCRE2 and libinjection stay available to the full rule graph and are initialized once per isolate. URI/header checks run before upload consumption so confirmed attacks can be stopped early.
   - Small and supported structured request bodies run full CRS body rules. Large bodies use bounded streaming detectors while the original bytes continue to the business function; response inspection still runs through CRS. Runtime stats distinguish complete CRS requests from bounded streaming-body requests. Learning events never retain request bodies.
   - The reverse proxy keeps at most 128 explicitly public, small text/JSON GET responses in a 256 KiB per-isolate memory cache (8 KiB per entry, 30-second maximum age). Credentials, cookies, `Vary`, and all conditional request headers bypass it. Cache hits still pass through the shared WAF request path. Large static and image bodies should use the hosting platform's native edge-cache rules; this process-local cache does not write large objects to a platform cache. Each runtime instance limits an origin to 16 active upstream streams and queues up to 32 requests for 25 ms; when all configured upstreams reject admission, EdgeAegis returns 503. This is an instance-level guard, not a fleet-wide quota. Unbuffered request bodies stream with backpressure by default, after the shared WAF inspection path.
   - ESA build verification reports the exact full CRS and WASM bundle sizes and checks the complete shared runtime entry.

## Deployment

EdgeAegis uses one release path and one shared firewall runtime. Verify and release the package with:

```sh
npm test
git push origin HEAD:main
```

The `main` push runs the release workflow, verifies supported Node versions, and publishes the new package to npm. App repositories then update the shared package version, run their existing checks, and push `main` through their GitHub deployment connection. Cloudflare, ESA, EdgeOne, Vercel, Netlify, and Node.js share the same CRS engine, L0/L1/L2 modules, and policy configuration. A host entry only supplies trusted request metadata and the host's fetch context.

For the one-time host connection and trusted client-IP source, see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Commands

| Command | Purpose |
| --- | --- |
| `npm run audit:runtime` | Verify zero runtime third-party dependencies |
| `npm run test:security` | Verify adaptive risk, challenge, virtual patch, shared intel, and shield integration |
| `npm run test:crs-feature` | Verify the standalone feature detector used by bounded streaming and correlation |
| `npm run test:ip-groups` | Verify CIDR IP group matching |
| `npm run test` | Run full dependency audit, CRS build, regex/base64/form/IP/security/CRS tests |
| `npm run rules:sync` | Fetch, verify, compile, and regenerate the shared CRS matcher plan |
| `npm run cve:sync` | Run CVE virtual patch research sync (`--dry-run`, `--offline` supported) |

## Docs

- [Build and Deployment Guide](docs/DEPLOYMENT.md)
- [Configuration and First Request](docs/TUTORIAL.md)

## License

Apache-2.0
