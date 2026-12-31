<p align="center">
  <img src="waf/admin/INROWAF.svg" width="82" height="82" alt="">
</p>
<h1 align="center">INROWAF</h1>
<p align="center">运行在 Nginx 和 OpenResty 上的 Lua Web 应用防火墙，内置中文管理控制台。</p>
<p align="center">
  <a href="LICENSE"><img src="docs/assets/license.svg" alt="License MIT"></a>
  <a href="docs/deployment.md"><img src="docs/assets/openresty.svg" alt="Server OpenResty"></a>
  <a href="waf/"><img src="docs/assets/lua.svg" alt="Lua LuaJIT"></a>
  <a href=".github/workflows/ci.yml"><img src="docs/assets/workflow.svg" alt="CI GitHub Actions"></a>
</p>
<p align="center"><strong>简体中文</strong> · <a href="README.en.md">English</a></p>

<picture>
  <source media="(max-width: 540px) and (prefers-color-scheme: dark)" srcset="docs/assets/dashboard-mobile-dark.png">
  <source media="(max-width: 540px)" srcset="docs/assets/dashboard-mobile.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/dashboard-dark.png">
  <img alt="INROWAF 模拟数据看板，展示请求趋势、拦截量和命中规则" src="docs/assets/dashboard-light.png" width="100%">
</picture>

<p align="center">
  <a href="docs/assets/dashboard-light.png">浅色看板</a> ·
  <a href="docs/assets/dashboard-dark.png">深色看板</a> ·
  <a href="docs/assets/rules.png">规则模拟器</a> ·
  <a href="docs/assets/dashboard-mobile.png">移动端</a>
</p>

截图来自离线回归，使用模拟流量和示例名单。

## 可以用它做什么

INROWAF 在 Nginx 工作进程内检查请求。规则匹配、限速和名单查询都在本机完成。单机可直接使用本地名单，多台实例可从同一个 Redis 集合定时同步封禁条目。

| 功能 | 具体行为 |
| --- | --- |
| 请求检测 | 检查 URL、查询参数、User-Agent、Cookie 和指定请求头。正文检查覆盖表单、JSON（含 `+json`）、分段表单及文本，支持限制字段数量和 JSON 嵌套深度。 |
| 流量控制 | 分别统计单个 IP 访问同一 URL 和访问全部 URL 的频率。默认阈值为每 60 秒 100 和 500 次，可独立调整。 |
| 名单与自动封禁 | 支持 IPv4、IPv6、CIDR 和 IPv4 区间。默认 60 秒内计入的攻击超过 10 次会封禁 20 秒，同一小时计数窗口内重复封禁时长翻倍，上限为一小时。 |
| 误报处理 | 按规则 ID、检测字段和路径设置例外。可以精确匹配单一路径，也可以匹配路径前缀。 |
| 运行监控 | 查看请求趋势、拦截率和命中排行。通过 Prometheus 监控规则降级、正则错误、日志丢弃和 Redis 同步失败。 |
| 异常处置 | 检测引擎自身异常时默认放行。敏感业务可在对应的 `server` 或 `location` 设置 `$waf_failure_mode` 为 `closed`，异常时返回 HTTP 500。 |

### 从日志定位误报

以搜索接口为例。若某条规则误拦了正常的查询参数，在攻击日志中找到命中记录，用[规则模拟器](docs/assets/rules.png)核对脱敏后的字段值和规则 ID。把例外限定到该 ID、`args` 字段和搜索接口的精确路径，其他规则和路径仍继续检测。

模拟器只检查选定字段。保存后先检查配置，再重载并等待旧工作进程退出。用完整请求复验正常搜索能通过，同时确认其他路径仍按预期拦截。详见[运行维护](docs/operations.md)。

## 性能开销

**默认使用 Lua 预筛，无需编译 C 组件。** 新版将 Prometheus 指标处理移至 [metrics.lua](waf/metrics.lua)，优化短 URL 检查和 JSON 转义字符串解码。升级时请同步更新 [Nginx 配置](docs/deployment.md#升级与回滚)。

下表对比同一版 INROWAF 关闭与开启实验性原生预筛的表现。两组均启用完整防护，吞吐单位为请求/秒。混合请求吞吐提高 4.97%，候选词正文提高 16.49%。多语言 JSON 的 p99 增加 5.48%，建议按实际流量评估后再启用。

| 正常请求 | 默认 | 原生预筛 | 吞吐变化 | 默认损耗 | 原生损耗 |
|---|---:|---:|---:|---:|---:|
| 普通 GET | 54,152 | 54,556 | +0.75% | 31.05% | 30.05% |
| 五参数 GET | 50,178 | 51,893 | +3.42% | 35.29% | 32.82% |
| 4 KiB JSON | 17,822 | 19,344 | +8.54% | 44.31% | 38.60% |
| 4 KiB Cookie | 24,461 | 26,908 | +10.01% | 51.51% | 45.62% |
| 多语言 JSON | 13,724 | 13,880 | +1.13% | 56.23% | 55.56% |
| 复杂 Cookie | 21,298 | 22,575 | +6.00% | 64.28% | 61.82% |
| 候选词正文 | 17,842 | 20,785 | +16.49% | 43.83% | 33.88% |
| 混合请求 | 22,271 | 23,378 | +4.97% | 51.20% | 49.30% |

Linux 回环测试使用 OpenResty 1.25.3.2、单 worker、16 条长连接，取六轮中位数。损耗以各组配套的未加载 WAF 吞吐为分母。测试调高了 CC 阈值，不含 TLS 或上游处理。八组均未达到损耗 ≤10% 的目标。

另一次同机升级对照中，新版开启原生预筛后，相比 [3fae2dd](https://github.com/inrowhite/INROWAF/commit/3fae2dd76741566c4dc5675df55a65dc5d1e7ba3) 的普通 GET、4 KiB JSON、混合吞吐分别提高 **67.87%、22.35%、52.04%**。该对照包含全部代码和配置改动。[分组数据与限制](docs/benchmarks/round3.md) · [启用与回退](docs/deployment.md#native-scan)

## 快速开始

### 在本机试跑

准备 Node.js 20+ 和 npm。在项目根目录安装测试依赖，运行规则和控制台逻辑测试。此步骤无需启动 Nginx 或配置凭据。

```sh
npm ci --prefix tests --ignore-scripts --no-fund --no-audit
node tests/run.js
node --test tests/admin-ui.test.js
```

已有 Google Chrome 时，运行 `node tests/admin-browser.js` 可以在四种屏宽下检查六个页面。若要验证真实 HTTP 请求、管理操作和 Redis 同步，请按[回归测试](docs/testing.md)启动隔离实例。

### 接入测试站点

1. 按[部署与升级](docs/deployment.md)准备支持 Lua 的 Nginx 或 OpenResty、运行目录和管理凭据。将 [nginx.conf](nginx.conf) 中的接入点合并到测试站点，检查业务路由是否经过检测阶段。
2. 检查 [config.lua](waf/config.lua) 和[规则文件](waf/wafconf/)。默认启用检测和拦截，检测自身异常时默认放行。初次接入可先用 `Redirect=off` 观察核心规则命中，复核误报后再开启拦截。
3. 运行 `nginx -t` 和 `python3 deploy/check-config.py`。启动后在本机核对 `/waf-status` 的就绪状态和加载规则数，通过 `/waf-admin/` 访问控制台，使用 `/waf-metrics` 查看指标。

> **上线前请检查访问边界。** 示例监听 HTTP 80，管理及监控入口只允许 IPv4 回环地址。前置代理也要限制这些路径。远程管理请使用受控隧道或独立的 HTTPS 入口。普通正文默认检查上限为 256 KiB。示例上传接口有独立的拒绝策略，`/myfiles/` 允许匿名下载。无需文件服务时请移除相关路由。

## 深入了解

- [架构与请求流程](docs/architecture.md) 介绍组件关系、名单优先级和检测顺序。
- [运行维护](docs/operations.md) 说明代理信任、规则生效、名单同步、日志和故障处理。
- [测试与性能对照](docs/testing.md) 包含 WAF 性能对照、回归命令、看板并发、名单更新及长字段基准。
- [变更记录](CHANGELOG.md) · [参与贡献](CONTRIBUTING.md) · [私下报告安全问题](SECURITY.md)

## 来源与许可

INROWAF 基于 [loveshell/ngx_lua_waf](https://github.com/loveshell/ngx_lua_waf) 的代码与过滤规则发展而来，现独立维护。感谢 loveshell 和上游贡献者。后续工作涵盖模块化请求检测、规则例外、名单同步、故障策略、可视化控制台及自动回归。

上游代码、过滤规则及本项目新增代码采用 [MIT 许可](LICENSE)。随附的 `lua-resty-redis` 和 `lua-resty-upload` 各自采用 BSD 两条款许可，详见[来源与第三方许可](THIRD_PARTY_NOTICES.md)。
