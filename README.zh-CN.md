# EdgeAegis

跨平台应用防火墙与反向代理，采用自主 SecLang 执行引擎及完整 OWASP CRS。

## 部署

- [Cloudflare Workers](https://deploy.workers.cloudflare.com/?url=https://github.com/jsw-teams/edgeaegis)
- [阿里云 ESA 控制台](https://esa.console.aliyun.com/)：导入本仓库 main 分支，使用根目录 esa.jsonc。控制台入口不是预填仓库的授权链接。

使用 Node.js 24：

```sh
npm install
npm test
npm run build:esa
```

部署前修改 aegis.config.js 的源站及允许的域名。ESA 需启用 ali-real-client-ip 可信请求头转换。不要将静态资源配置为绕过防火墙的路由。生产上线前检查正常请求、攻击拦截、实际 CPU 与内存。

## 防护机制

现有核心包含完整 CRS、PCRE2、libinjection、CIDR、令牌桶、临时封禁、并发及缓冲预算。白名单不跳过完整 CRS。

研发方向及验收要求：

1. 跨请求行为关联：有界状态、衰减、路径与攻击事件关联。
2. 自适应风险评分：可配置阈值、观察模式及回退。
3. 可选挑战：短时签名、会话绑定、防重放，不强制 API 使用验证码。
4. CVE 虚拟补丁：可信来源、规则生成、回归验证、签名更新。
5. 共享安全情报：显式授权、有效期、来源验证、防污染。
6. SecLang 优化：保留完整规则语义，以差分测试和平台 CPU 实测验证。

以上研发方向不等同于已实现功能。以源代码、测试和实际部署结果为准。

[英文说明](README.md) | [部署文档](docs/DEPLOYMENT.md)
