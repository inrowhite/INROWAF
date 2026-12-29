# INROWAF 回归测试

以下命令在仓库根目录执行。请使用干净的源码副本和非特权账户，避免将部署中的规则、认证文件或业务数据带入测试。

## 离线逻辑与浏览器

准备 Node.js 20+、npm 和 Google Chrome。安装依赖需要访问 npm 源。浏览器回归由 Playwright 启动本机 Chrome，页面和接口均使用本地测试数据。

```sh
npm ci --prefix tests --ignore-scripts --no-fund --no-audit
node tests/run.js
node --test tests/admin-ui.test.js
node tests/admin-browser.js
```

设置 `WAF_SCREENSHOT_DIR` 可保存截图。建议放在被忽略的 `build/` 下。浏览器模拟只验证界面与交互，服务端认证和写入由集成回归覆盖。

## 运行引擎与 Redis

在 Linux 上准备 Python 3.10+、OpenSSL 命令行、带 LuaJIT 的 OpenResty、`redis-server` 和 `redis-cli`。脚本需要可写的临时目录、回环端口和本机 Unix 套接字。以下示例使用 OpenResty 的常见安装路径。

```sh
export NGINX_BIN=/usr/local/openresty/nginx/sbin/nginx
export WAF_LUALIB=/usr/local/openresty/lualib
export PYTHONDONTWRITEBYTECODE=1
mkdir -p build
WAF_TEST_LOCK="$PWD/build/waf-ci.lock" /usr/local/openresty/luajit/bin/luajit tests/run.lua
sh tests/ci-run.sh
python3 tests/redis_ci.py
```

- [ci-run.sh](../tests/ci-run.sh) 检查配置，运行 Python 单元测试、HTTP 集成测试、模式切换与故障恢复检查。
- [ci_engine.py](../tests/ci_engine.py) 在临时目录生成凭据并启动回环实例，自动启用管理写入及上传测试。完整集成回归出现跳过项也会失败。请通过启动器运行，避免将底层测试脚本指向现有站点。
- [redis_ci.py](../tests/redis_ci.py) 创建独立 Redis 和 WAF 实例，验证同步、过期、异常和恢复，无需提供外部 Redis 地址或密码。

[GitHub Actions](../.github/workflows/ci.yml) 将离线检查和运行引擎检查分开执行。工作流使用只读仓库权限，在 Ubuntu 上运行，第二项任务使用容器。无需在仓库中配置生产密钥。

### 重载回归如何判断生效

[模式回归](../tests/mode_ci.py) 在单 worker 临时实例中检查规则降级、开关、日志、拦截统计与故障恢复。重载时新旧进程可能短暂并存。只有在旧 worker 进入退出阶段，且另一 PID 返回全部预期状态后，才开始核对业务行为。日志中的“提前读到新状态”表示测试曾在旧进程退出之前观察到新状态。

每种模式的业务样本只发送一次，同时校验处理进程与 HTTP 状态码。超时、错误进程、错误响应、拦截计数或日志增量不符均导致失败。进程响应头和退出标记仅存在于测试配置中。

## 本地性能检查

在与引擎回归相同的环境执行。可选安装 `psutil` 以补充进程资源统计。

```sh
python3 tests/bench_local.py --with-list-update --output build/bench.json
python3 tests/bench_local.py --long-fields --output build/long-fields.json
```

第一组包含普通回环请求、看板访问和名单更新，第二组测量长字段。对比版本时可以用 `--baseline` 指向包含 `waf/` 的独立基线目录。保持运行环境与并发一致，先核对响应和回归结果，再比较多轮延迟与吞吐。单机数据不能直接用于生产容量规划。
