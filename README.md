# nginxwaf

运行在 Nginx / OpenResty 请求处理阶段的 Lua Web 应用防火墙。可在本机管理规则、查看拦截记录和流量趋势，也可通过 Redis 同步封禁名单。

项目从 [loveshell/ngx_lua_waf](https://github.com/loveshell/ngx_lua_waf) 的代码和过滤规则发展而来，现独立维护。后续改动涵盖请求检测、名单同步、异常处理、管理控制台和自动回归。感谢 loveshell 与上游贡献者。

## 先在本机试用

已有 Node.js 20+ 和 npm 时，在项目根目录执行以下命令即可运行离线规则与控制台逻辑测试。此步骤无需部署 Nginx。

```sh
npm ci --prefix tests --ignore-scripts --no-fund --no-audit
node tests/run.js
node --test tests/admin-ui.test.js
```

安装 Chrome 后可执行 `node tests/admin-browser.js` 查看浏览器回归结果。要在临时实例上验证完整请求链路，请按[回归测试](docs/testing.md)准备 OpenResty 和 Redis。

## 接入流程

1. 按[部署与升级](docs/deployment.md)准备运行目录、独立管理账号和权限。将 [nginx.conf](nginx.conf) 中的防护接入点合并到测试站点，逐条检查业务路由。
2. 核对 [config.lua](waf/config.lua) 和 [规则文件](waf/wafconf/)。默认开启检测与拦截，检测自身异常时默认放行。初次接入可先设置 `Redirect=off` 观察命中并核对误报。
3. 执行 `nginx -t` 和 `python3 deploy/check-config.py`，检查启动日志与实际加载的规则数。正式接入前按[运行维护](docs/operations.md)核对来源 IP、监控、异常策略与回滚方法。

> 示例监听 HTTP 80。管理和监控入口默认仅允许 IPv4 回环地址。远程访问请使用受控隧道或独立的 HTTPS 管理入口，并在前置代理限制访问。示例的 `/myfiles/` 允许匿名下载，不需要文件服务时请移除上传和下载路由。

## 功能与边界

| 模块 | 用途 |
| --- | --- |
| 请求检测 | 检查 URI、参数、请求头、Cookie 和请求正文。使用正则规则、访问限速及精确到规则和路径的例外 |
| 名单管理 | 支持本地 IP、网段和临时封禁，可选择启用 Redis 同步。默认不信任客户端提供的代理头 |
| 控制台 | 在 `/waf-admin/` 查看数据看板、攻击日志、检测规则、黑白名单、封禁列表和基础配置 |
| 可观测性 | `/waf-status` 返回运行状态，`/waf-metrics` 提供 Prometheus 指标。可用本地工具生成巡检报告 |

WAF 仅覆盖实际进入检测流程的请求。默认普通正文检查上限为 256 KiB，上传示例使用独立处理流程。请结合应用授权、输入校验和业务流量验证防护效果。

## 维护与许可

[变更记录](CHANGELOG.md) · [安全反馈](SECURITY.md) · [自动回归流程](.github/workflows/ci.yml)

上游代码、过滤规则和本项目新增代码采用 [MIT 许可](LICENSE)。随附的两个 OpenResty Lua 模块各自采用 BSD 两条款许可，详见[来源与第三方许可](THIRD_PARTY_NOTICES.md)。
