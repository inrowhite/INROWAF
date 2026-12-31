# INROWAF 部署与升级

本文使用 Linux 和仓库的默认目录。先在独立实例验收，再逐台接入流量。首次安装可选主机或容器。已有实例请直接看[升级与回滚](#升级与回滚)。

## 运行环境

准备带 LuaJIT、ngx_lua、PCRE、lua-resty-core 和 lua-resty-lrucache 的 OpenResty 或兼容 Nginx。启动阶段需要能用 `ngx.re` 编译规则。使用 Tengine 2.3.3 时参考 [构建脚本](../deploy/build-tengine-2.3.3.sh) 中的 ngx_lua 0.10.20 组合，随该版本 Tengine 提供的 0.10.14 无法完成本项目的启动期规则检查。生产部署前要核查所选组件的安全更新和兼容性。

从干净的发布目录部署。不要把本机生成的账户文件、名单、日志、密钥或备份带进源码包或镜像。发布源码、制作安装包和构建镜像时一并保留根目录的 [LICENSE](../LICENSE) 与 [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)，以及所分发组件要求保留的声明。

## 主机安装

> 运行安装脚本前，先核对日志、上传和规则目录。脚本会递归调整这三处的属主，并修改权限。即使未启用上传路由，脚本也会处理上传目录。请使用专用目录，避免影响共享文件。已有部署请先阅读下文的升级与回滚步骤。

在项目根目录执行。示例使用已有的 `nginx` 用户和同名组。准备 Python 3、`curl` 和提供 `htpasswd` 的 `apache2-utils` 或 `httpd-tools`。

```sh
nginx -V
id nginx
sudo sh deploy/install.sh
```

[安装脚本](../deploy/install.sh) 会复制运行代码、控制台静态资源、七个规则及例外文件和许可声明，创建运行目录、调整权限，并在凭据文件不存在时尝试交互创建管理员。它不合并站点配置，也不启动服务。若使用其他用户或目录，核对脚本的 `WAF_USER`、`WAF_DIR`、`LOG_DIR`、`UPLOAD_DIR`、`LUALIB_DIR` 与 `NGINX_CONF`。这些值不会自动改写 Nginx 或 Lua 配置。

| 默认位置 | 用途及权限 |
| --- | --- |
| `/etc/nginx/nginx.conf` | 主配置，保留站点的监听、证书、上游和访问控制 |
| `/etc/nginx/conf/waf/` | Lua 代码、`config.lua`、控制台及拦截页。worker 只需读取 |
| `/etc/nginx/conf/waf/LICENSE`、`THIRD_PARTY_NOTICES.md` | 两个文件与 `config.lua` 同级。主机安装时随 `WAF_DIR` 调整，镜像使用默认路径 |
| `/etc/nginx/conf/waf/wafconf/` | 规则、例外、名单、`settings.conf` 与 `ban_reasons.json`。worker 需要在目录内创建锁、临时文件和原子替换文件 |
| `/etc/nginx/conf/waf/admin.htpasswd` | Basic 认证哈希，位于静态目录之外，属主组 `root:nginx`，权限 `0640` |
| `/var/log/nginx/waf/` | WAF 日志和统计快照，worker 可读写，限制其他账户访问 |
| `/export/share/upload/` | 仅在启用示例上传时使用，限制写入账户并禁止脚本执行 |

若由 systemd 托管，按实际二进制和 PID 路径核对 [服务模板](../deploy/nginx-waf.service)。启用 `ProtectSystem=full` 时保留指向规则目录的 `ReadWritePaths`。更新单元后执行 `sudo systemctl daemon-reload`。同一实例只交给一个服务单元管理。

## 合并 Nginx 配置

以 [nginx.conf](../nginx.conf) 为参照逐段合并。示例监听 HTTP 80，根路径提供静态文件，命名位置 `@backend` 需要业务路由显式调用。先将测试监听限定在回环地址。

1. 主配置保留所需的 `env WAF_REDIS_*` 各行。核对运行账户、工作目录、`mime.types`、Lua 包搜索路径和 [config.lua](../waf/config.lua) 中的 `RulePath`、`logdir`、`htmlPath`、`upload_dir`。规则目录末尾保留斜杠。
2. 在 `http` 中引入共享字典、正则资源限制、初始化和请求入口。七个字典为 `urllimit`、`iplimit`、`localipblacklist`、`rdbipblacklist`、`waf_pending`、`waf_admin`、`waf_stats`。保留 `init_by_lua_file`、`init_worker_by_lua_block` 和 `access_by_lua_file`。同步复制日志脱敏映射、`waf_main` 格式和管理限速配置。
3. 每个受保护的 `server` 都要声明 `$waf_skip_body`、`$waf_skip_all`、`$waf_blocked` 和 `$waf_failure_mode`。逐项检查会提前结束请求的 `return`、`rewrite ... last` 以及自行定义的 access 处理器。仅给经过审查、由其他措施保护的入口设置跳过标记。
4. 普通请求默认允许 Nginx 接收至 1 MiB，WAF 正文检查上限和缓冲区均为 256 KiB。拦截模式下，超过检查上限或落入临时文件的正文会被拦截。扩大限额前一起核对 `post_max_size`、`client_body_buffer_size`、`client_max_body_size` 与并发内存预算。

### 管理与上传

保留 `/waf-admin/`、`/waf-admin/api` 的来源限制、Basic 认证、限速、安全响应头和禁止下载源码的规则。示例仅允许 `127.0.0.1` 访问管理和监控入口。远程管理使用受控隧道或独立的 HTTPS 管理入口。若前置代理与 WAF 同机，必须在代理处阻止公网请求进入管理、状态和指标路径。

若安装时未生成凭据，确认文件不存在后再使用 `-c`。已有文件更新账号时省略 `-c`，避免清空其他用户。密码由终端提示输入。

```sh
credentials=/etc/nginx/conf/waf/admin.htpasswd
if ! sudo test -e "$credentials"
then
    sudo htpasswd -c -B "$credentials" admin &&
    sudo chown root:nginx "$credentials" &&
    sudo chmod 0640 "$credentials"
fi
```

不需要上传功能时移除相关示例路由。启用时，`/uploadFile` 使用独立流式处理、Basic 认证与限速，示例与管理台共用凭据。业务用户应使用独立的认证文件。请求总大小受 Nginx 的 `100m` 限制，Lua 的单文件上限为 100 MiB，分段表单自身也占空间。默认 `/myfiles/` 允许匿名下载，私有文件必须另加访问控制。保留带尾斜杠的 `location` 和 `alias`、禁止执行的规则及强制下载响应头。

## 容器安装

在包含许可文件的项目根目录构建。以下命令只将示例 HTTP 端口发布到宿主机回环地址，适合临时检查。

```sh
docker build -f deploy/Dockerfile -t waf:INROWAF-local .
docker run --rm --name waf-local -p 127.0.0.1:8080:80 waf:INROWAF-local
```

[容器入口](../deploy/docker-entrypoint.sh) 在启动前执行 `nginx -t`。没有凭据文件且未提供初始密码时会创建空文件，管理台和上传无法认证。部署时优先只读挂载预先生成的 `admin.htpasswd`，核对容器内用户组的读取权限。已有文件不会被启动参数覆盖。

持久化规则目录、日志目录和需要保留的上传内容。首次挂载空宿主目录会遮住镜像自带的规则，先填入经过审核的规则并设置权限。端口映射可能让 Nginx 看到容器网关地址，默认来源限制仍会生效。可在容器内部用回环地址检查状态，避免扩大管理入口的允许范围。

## 启动验收

先校验主配置和展开后的路由。默认 [接入检查](../deploy/check-config.py) 调用 `nginx -T`，自定义二进制可指定 `NGINX_BIN`。逐项核实警告，静态检查无法证明业务路由已经经过 WAF。

```sh
sudo nginx -t
sudo python3 deploy/check-config.py
```

容器示例可在宿主机的项目根目录先执行以下检查。检查脚本和 Python 在宿主机运行。展开后的配置可能包含敏感值，不要将输出上传到公开渠道。

```sh
docker exec waf-local nginx -t
docker exec waf-local nginx -T | python3 deploy/check-config.py -
```

主机部署全部通过后由现有服务管理器启动，运行中的实例执行 `sudo nginx -s reload`。以下命令在 Nginx 所在主机或容器网络空间内运行，按实际监听端口调整。容器示例可在每条 curl 命令前加 `docker exec waf-local`。

```sh
curl -fsS http://127.0.0.1/waf-status
curl -fsS http://127.0.0.1/waf-metrics
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1/waf-admin/
```

确认 `ready=1`、`degraded=0`、`enabled=1`，四组规则数与发布清单一致。正式拦截还应看到 `redirect=1`。本机匿名访问管理页应返回 401。再通过受控入口登录，核对正常业务请求、记录写入与统计增长。代理、Redis 和异常策略见[运维指南](operations.md)。

<a id="native-scan"></a>
## 可选的原生预筛

默认使用 Lua 路径。主机脚本和示例镜像包含加载模块，不自动编译或启用动态库。需要试验时，在与运行环境匹配的 Linux 构建环境中，从仓库根目录执行以下命令。

```sh
mkdir -p build
gcc -std=c99 -O3 -Wall -Wextra -Werror -shared -fPIC -nostdlib \
  -o build/scan.so native/scan.c
SCAN_LIB="$PWD/build/scan.so" python3 -Bu tests/native_check.py
```

验证脚本需要 [OpenResty 集成测试环境](testing.md)，仅向临时配置注入库路径。检查启用、缺库回退、规则差分及重新关闭。部署时只加载经过验证的本机库，将文件和上层目录设为服务账号不可写。动态库在 worker 进程内执行，Lua 异常处理无法隔离原生崩溃。

在独立实例的 `waf/config.lua` 将 `native_scan_library` 从 `false` 改为受信任的绝对路径，例如 `"/usr/local/lib/inrowaf/scan.so"`。按启动验收步骤检查并重载。缺库、ABI 不匹配或自检失败会记录告警并保留 Lua 路径。服务就绪本身不能证明原生扫描已生效。

回退时设回 `false` 并重载。确认旧 worker 已退出后再移除旧库。不要覆盖运行中的动态库。

## 升级与回滚

**从内联指标版本升级时**，先复制 `waf/metrics.lua` 和 `waf/lib/native.lua`。在原 `location = /waf-metrics` 内仅将指标输出的 `content_by_lua_block` 替换为 `content_by_lua_file /etc/nginx/conf/waf/metrics.lua;`，按实际目录调整路径，保留来源限制、响应类型和跳过标志。旧站点只更新 Lua 文件不会获得这项配置优化。回滚时同时恢复匹配的配置和代码。

1. 记录生效版本、规则数、监控基线和变更窗口。限制并发管理写入，备份站点配置、服务单元、WAF 代码、规则及运行名单、认证文件和密钥引用。限制备份权限，保留可回退的二进制或镜像。
2. 在独立目录对比新版与现有文件。安装脚本会复制同名文件，升级时手工合并本地规则与路径配置，保留 `settings.conf`、`ipblacklist`、`ban_reasons.json` 和上传数据。同步更新 Nginx 路由、监控字段、许可声明与服务配置。
3. 先在单台实例完成启动验收，再逐台切换。改变服务环境变量、共享字典大小或二进制时安排受控重启。重启可能丢失未落盘的计数和临时封禁。
4. 出现异常时先停止继续发布并摘除异常实例。恢复上一版代码、匹配的配置和服务单元，核对变更期间新增的封禁与解封，避免旧快照覆盖现行处置。重新校验、启动并复查健康状态和业务，再恢复流量。
