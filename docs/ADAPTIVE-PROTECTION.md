# L0、L1 与 L2 自适应防护

所有平台共用 `src/shield.js` 的 L0 执行路径和 `src/adapters/shared-runtime.js` 的装配。Cloudflare、Netlify、Vercel、阿里云 ESA Pages、腾讯 EdgeOne 的入口选择可用的完整 CRS 运行时加载器，并提供受信任客户端 IP、环境变量和平台上下文；WAF 顺序、学习算法和策略执行不在各平台重复实现。

| 层 | 作用 | 连接方式 |
| --- | --- | --- |
| L0 | 对每个请求执行边界、路由、限流、完整 CRS 请求与响应检查，以及训练完成后自动学习的路由令牌桶。 | 运行在 EdgeAegis 共享防护管道中。完整 CRS 不因学习或平台等级而跳过。 |
| L1 | 平台原生 WAF/速率限制与部署策略。 | 使用平台现有防火墙规则管理。将 L2 报告中的证据和路由阈值作为审查输入；平台 API/规则发布由对应平台控制面完成。 |
| L2 | 自动建立路由流量基线、识别突增和 CRS 命中，生成速率策略并在 L0 自动执行。 | 每个运行时实例本地学习；报告可用于同步调整平台 L1。可选的版本化 `EDGEAEGIS_L2_POLICY` 可以覆盖相应路由的自动限流。 |

## 学习算法

路由会从 pattern、target 和 methods 自动生成稳定 ID；配置了 `adaptiveId` 时使用显式 ID。内置 health endpoint 不参与建模。观察资格由 L0 的完整 CRS 请求检查和响应检查结果决定：完整检查后成功返回的请求是正常样本；完整 CRS 的入站原生阻断规则（`seclang-<id>`）是攻击信号。响应检查命中、普通 4xx、上游故障、预检请求、限流/IP 组拒绝及明确绕过请求体检查的路由不会被当作正常样本。

每条路由按一分钟分桶，并保留默认 60 分钟基线和最近 5 分钟攻击信号。基线至少训练 10 分钟且包含至少 100 个成功请求、10 个不同客户端后，才生成限流建议。

突增使用稳健统计阈值。对最近完整分钟的成功请求数计算中位数 `M` 和中位绝对偏差 `MAD`：

```text
threshold = max(minAnomalyRpm, M + max(6 × MAD, 0.5 × M, 10))
```

当前分钟超过阈值时报告流量异常；最近 5 分钟达到默认 5 次完整 CRS 入站阻断时也报告确认攻击信号。报告含阈值、当前速率、训练样本量和最多 8 个 CRS 规则编号，不含请求内容或客户端 IP。

每个客户端在已成功请求样本中的最高单分钟速率构成客户端速率分布。达到训练门槛后，以该分布的 P95 生成带保守余量的令牌桶：`burst = clamp(ceil(4 × P95), 60, 500)`，`refillPerSec = clamp(3 × P95 / 60, 1, 500)`。L0 默认自动执行该策略；异常分钟从全局基线和客户端速率分布中剔除，并继续依据已训练基线执行。没有足够数据时只运行既有 L0 防护。策略随滚动基线每分钟更新，流量长期停止且训练数据过期后自动停止该路由策略。

客户端地址只存在于有上限的实例内存表中（观测和执行各最多 1024 个路由/客户端组合；显式审核策略另有每路由 512 项上限）；每条记录只保留最近基线窗口内的分钟计数。地址不会写入日志、报告或持久存储。实例冷启动、区域间和平台间不共享基线；短生命周期实例训练不够时不会伪装成全局结论。

## 启用和审核

默认部署即自动学习和执行；不需要配置环境变量或逐条添加路由 ID。例如：

```js
{
  pattern: "/api/*",
  target: "https://api.example.com"
}
```

学习报告写入平台函数日志，事件名为 `edgeaegis_l2_review`。字段包括 `routeId`、`evidenceId`、`model`、`training`、`baseline`、`anomalyDetected`、`confirmedRuleIds`；达到门槛时还会包含 `suggestedPolicy`。设置 `EDGEAEGIS_L2_MODE=observe` 可临时切换为只学习/报告，`off` 可关闭 L2。默认模式会自动执行学习出的 L0 限流。

可选地，通过版本化环境变量覆盖自动限流策略；生效时相应路由使用该审核策略：

```js
const issuedAt = Date.now();
const policy = JSON.stringify({
  version: 1,
  issuedAt,
  expiresAt: issuedAt + 10 * 60_000,
  policies: [{
    routeId: "api",
    burst: 24,
    refillPerSec: 1.2,
    evidenceId: "l2:api:abc123",
  }],
});
// Store `policy` as EDGEAEGIS_L2_POLICY and set EDGEAEGIS_L2_MODE=enforce.
```

策略版本必须严格递增，`expiresAt` 最多晚于 `issuedAt` 15 分钟。L0 先完整执行入站 CRS，再按路由和受信任客户端 IP 执行令牌桶；响应仍在返回前接受完整 CRS 检查。触发时返回 429。回滚使用更高版本号和空 `policies` 数组。各平台环境变量入口由 Cloudflare `env`、Netlify Edge `Netlify.env`、Vercel `process.env`、ESA/EdgeOne 函数 `env` 统一传入共享运行时。

## 上游 WAF API 联动

共享配置包含可选的 `upstreamWafApi` 连接器。`endpoint` 留空时本地 L0/L2 不依赖远端 API；设置 HTTPS API 地址后，达到学习报告门槛时才异步 POST 聚合证据。令牌从平台密钥绑定 `EDGEAEGIS_UPSTREAM_WAF_TOKEN` 读取，日志和事件中不会写入令牌。请求负载只含服务名、稳定路由 ID、证据 ID、模型摘要、基线、最多 8 个 CRS 规则编号和建议策略，不包含请求体、客户端 IP 或请求头。

平台支持 `waitUntil` 时，连接器把网络工作交给平台的请求后任务；其他运行时也不等待 API 返回。连接超时或 API 故障不会改变当前请求的 CRS 决策。上游 API 可返回如下 JSON；严格版本、时间范围、路由 ID、令牌桶边界和证据 ID 校验通过后，策略才进入本实例的 L0。策略最多有效 15 分钟，且版本必须递增。为减少误伤，远端策略至少保留本地学习算法的 `burst: 60`、`refillPerSec: 1` 下限；低于该安全底线的策略不会安装：

```json
{
  "policy": {
    "version": 2,
    "issuedAt": 1800000000000,
    "expiresAt": 1800000600000,
    "policies": [
      { "routeId": "api", "burst": 24, "refillPerSec": 1.2, "evidenceId": "l2:api:abc123" }
    ]
  }
}
```

此 endpoint 可由上游 WAF API 或负责代理厂商 API 的控制面适配器提供。各云厂商的认证字段和规则模型不同，连接器使用固定 JSON 合约互通，不会假定同一请求体可直接发布到所有厂商。远端策略只增加 L0 令牌桶约束，仍完整执行 CRS。策略在收到响应的当前函数实例里生效；跨实例统一状态由上游控制面负责管理和回传。

## 完整 CRS 与平台 CPU

所有生产适配器都加载完整 SecLang/OWASP CRS。L2 生成的 L0 限流在完整 CRS 检查之后执行，避免用学习到的阈值跳过规则检测。Cloudflare Free 的 10 ms CPU 限制仍需要通过优化共享 SecLang/PCRE2 热路径处理；平台适配器不缩小请求或响应检查范围。

基准报告分开记录编译/冷启动、首个请求、暖请求 CPU、墙钟时间和超限情况。Windows 或本地 Node 的测量不能证明 Cloudflare、ESA 或其他边缘运行时满足 CPU 预算。保留 CRS 规则和检查完整性。

## 反向代理配置映射

共享 `proxy` 配置接近 NGINX/OpenResty 的 HTTP 代理设置；每个路由可用 `proxy` 覆盖默认值。

| NGINX 设置 | EdgeAegis 设置 |
| --- | --- |
| `proxy_connect_timeout` | `connectTimeoutMs` |
| `proxy_send_timeout` | `sendTimeoutMs` |
| `proxy_read_timeout` | `readTimeoutMs` |
| `proxy_request_buffering` | `requestBuffering: "on" | "off"` |
| `proxy_buffering` | `responseBuffering: "on" | "off"` 与有界 `maxResponseBufferBytes` |
| `proxy_set_header` / `proxy_pass_request_headers` | `requestHeaders`, `removeRequestHeaders`, `forwardHeaders`, `preserveHost` |
| `proxy_hide_header` / `add_header` | `hideResponseHeaders`, `responseHeaders` |
| `proxy_redirect` | `redirect: { from, to }` |
| `proxy_next_upstream` | `nextUpstream: { tries, statuses, retryNonIdempotent }` 和 `upstreams` |

Fetch 运行时管理 HTTP 版本、连接池和网络层缓冲；边缘函数没有 NGINX 的磁盘临时缓冲区，所以响应缓冲必须有 `maxResponseBufferBytes` 上限。启用完整 CRS 请求体检查时，请求体必须先有界读取再回源；此时 `requestBuffering: "off"` 不会跳过 CRS 或强行提前回源。CRS 响应检查也独立于代理缓冲设置，仍会在返回前执行。请求流已经发出后不能安全重试；非幂等方法只有在请求体已完整有界缓冲且明确设置 `retryNonIdempotent: true` 时才允许状态码重试。回源目标只接受 HTTP(S)，不提供原始 TCP/UDP 或 OpenResty Lua cosocket API。

## 设计参考

- [Google Cloud Armor Adaptive Protection](https://docs.cloud.google.com/armor/docs/adaptive-protection-overview)：按后端学习基线、报告异常并生成 WAF 建议。
- [AWS WAF rate-based rules](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based-request-limiting.html)：滑动时间窗和聚合键。
- [NGINX proxy module](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)：代理头、超时、缓冲、重试和重定向配置。
- [OpenResty](https://openresty.org/en/)：在 NGINX 请求生命周期内扩展 LuaJIT 能力的架构参考。
