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

INROWAF 在 Nginx 的请求处理阶段检查流量。遇到误报时，可以从日志找到命中规则，在控制台模拟单个字段的匹配结果，再按规则、字段和路径设置例外。Redis 为可选组件，单机部署可以直接使用本地名单。

| 场景 | 可用功能 |
| --- | --- |
| 接入业务站点 | 检查 URL、查询参数、User-Agent、指定请求头、Cookie 和正文，支持观察与拦截两种模式 |
| 处理异常流量 | 按来源和路径限速，管理 IP、网段与临时封禁，按需从 Redis 同步名单 |
| 排查误报 | 检索攻击日志、模拟规则、定位规则 ID，设置限定范围的例外 |
| 查看运行状态 | 通过内置看板查看流量趋势、拦截率和命中排行，使用 Prometheus 采集指标 |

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
- [测试与性能对照](docs/testing.md) 提供本地回归命令、看板并发与名单更新测试以及长字段基准。
- [变更记录](CHANGELOG.md) · [参与贡献](CONTRIBUTING.md) · [私下报告安全问题](SECURITY.md)

## 来源与许可

INROWAF 基于 [loveshell/ngx_lua_waf](https://github.com/loveshell/ngx_lua_waf) 的代码与过滤规则发展而来，现独立维护。感谢 loveshell 和上游贡献者。后续工作涵盖模块化请求检测、规则例外、名单同步、故障策略、可视化控制台及自动回归。

上游代码、过滤规则及本项目新增代码采用 [MIT 许可](LICENSE)。随附的 `lua-resty-redis` 和 `lua-resty-upload` 各自采用 BSD 两条款许可，详见[来源与第三方许可](THIRD_PARTY_NOTICES.md)。
