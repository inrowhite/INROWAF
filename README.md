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

在同一台 GitHub Actions Linux 运行器上对比 [b7ee46c](https://github.com/inrowhite/INROWAF/tree/b7ee46c772a14fc9fdf8563684bb0581745b55ab) 和 [def98be](https://github.com/inrowhite/INROWAF/tree/def98be1a6b3a5293ebe532d940c155f0825c719)。OpenResty 1.25.3.2 使用单个 worker、16 条长连接。表中吞吐为六轮中位数，单位为请求/秒。

| 正常请求 | 未加载¹ | 优化前 | 优化后 | 吞吐变化 | 吞吐损耗¹ | P95 增量¹ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 普通 GET | 112,006 | 27,120 | 31,207 | +15.1% | 72.1% | +0.390 ms |
| GET，5 个参数 | 109,580 | 25,330 | 30,646 | +21.0% | 72.0% | +0.412 ms |
| 4 KiB JSON POST | 38,533 | 13,032 | 14,448 | +10.9% | 62.5% | +0.805 ms |
| 4 KiB Cookie | 59,747 | 17,214 | 19,358 | +12.5% | 67.6% | +0.662 ms |

¹ 未加载列取新版的对照组。吞吐损耗和 P95 增量均相对该组计算。优化前后两列均启用 INROWAF。

表中为首次同机测试。在另一台运行器上完整复测，普通 GET 和带参 GET 的吞吐分别提高 26.9% 和 38.9%。补充负载的结果不一致，混合请求首测下降 1.5%，复测提高 9.9%。两次运行分别计算，未跨机器比较吞吐。

两组都读取正文并返回极简响应。启用组保留检测、统计和 CC 计数，只在临时实例调高限速阈值。长字段使用重复 ASCII 字符，测试不含 TLS 和上游处理时间。[八种负载、尾延迟与原始数据](docs/testing.md#benchmark) · [同机实测](https://github.com/inrowhite/INROWAF/actions/runs/52463795247) · [独立复测](https://github.com/inrowhite/INROWAF/actions/runs/52465003133)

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
