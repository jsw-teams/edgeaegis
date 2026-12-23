# L0 / L1 / L2 deployment

The names describe ownership, not the order in which a platform invokes a Worker. A provider-managed L1 rule can run before the application-level L0 shield.

| Layer | Ownership | Behavior |
| --- | --- | --- |
| L0 | API runtime | Request framing, host and route limits, rate limits, and complete SecLang/CRS request and response inspection. It stays authoritative. |
| L1 | Hosting provider | A short-lived provider control sent through the shared WAF API connector. Provider writes remain separate from request handling and are authenticated with the configured secret binding. |
| L2 | EdgeAegis runtime | Automatically learns per-route traffic baselines from eligible successful responses and confirmed inbound CRS outcomes. After training, it automatically applies a bounded per-client token bucket after full inbound CRS inspection. |

Every platform adapter uses the same L2 learner and enforcement path. There is no environment mode switch. Route IDs are generated for eligible business routes when the configuration does not provide one. Health, stats, and WAF management routes are excluded. Learning is bounded per isolate; it is not a global view and may restart with an isolate.

The learner uses a rolling 60-minute baseline, a robust median and median absolute deviation threshold, and successful-client P95 request rates. Default enforcement requires at least 10 training minutes, 100 accepted requests, and 10 distinct clients. A confirmed inbound CRS block contaminates its minute so attack traffic cannot raise the learned legitimate baseline. Request bodies, raw URLs, headers, credentials, and client IPs are never included in reports. Full CRS inspection always runs before a learned or upstream policy can rate-limit the request; accepted requests continue through response inspection.

When an upstream WAF API endpoint and secret are configured, EdgeAegis sends bounded, HMAC-authenticated aggregate reports asynchronously. A valid returned policy is installed automatically in the shared L0 limiter, scoped to named routes and bounded by a short expiry. API outages do not change request decisions. The provider-specific L1 write remains separate from this local L0 enforcement. Invalid, stale, overbroad, or expired policy data cannot replace the current policy.

The standalone snapshot helpers remain available to control-plane implementations that need explicit review workflows. They do not gate the automatic EdgeAegis runtime. The isolate-local baseline must not be described as global learning; short-lived isolates can lack enough observations to train.

Architecture references: [Cloud Armor recommendations, preview and baseline impact](https://docs.cloud.google.com/armor/docs/adaptive-protection-overview), [Cloud Armor expiration and multiple deployment gates](https://docs.cloud.google.com/armor/docs/adaptive-protection-auto-deploy), [AWS WAF count-mode tuning](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing-activities.html), and [AWS WAF scoped rate aggregation](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based-request-limiting.html).

### CPU verification

First record the complete rule manifest/source count and the deployed package revision. Benchmarks use ordinary HTTP/DNS traffic and local stand-ins, with no outbound probe payloads. Report cold startup, first request, warm request CPU, and wall time separately; never extrapolate Windows process CPU averages to Cloudflare, ESA or another edge runtime. For a hard 10 ms target, record the provider's billed CPU distribution and over-limit count on the target plan; warm P95 alone cannot certify it. Do not trim rules or skip integrity checks to hit the budget.
