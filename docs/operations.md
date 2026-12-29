# INROWAF 运行维护

初装、目录权限及版本回退见[部署与升级](deployment.md)。以下示例从项目根目录执行，假定 Nginx 在本机 80 端口提供受限的监控入口。

## 日常检查

```sh
curl -fsS http://127.0.0.1/waf-status
curl -fsS http://127.0.0.1/waf-metrics
python3 deploy/waf-report.py --minutes 60 --top 10 \
  --status-url http://127.0.0.1/waf-status
```

状态接口返回 JSON，指标接口提供 Prometheus 文本。两者默认只允许 `127.0.0.1`。优先由本机采集器读取，远端抓取只授权指定采集端。记录每次发布的生效模式、各组规则数和错误计数，按变化告警。

| 信号 | 判断与处理 |
| --- | --- |
| `waf_up`、`waf_enabled`、`waf_redirect` | 正常拦截时三项均为 1。`waf_up` 只反映已就绪且无规则降级 |
| `waf_rules`、`waf_regex_errors_total` | 分组对比规则数。规则数异常或正则错误持续增加时查编译、合并及运行错误 |
| `waf_attacklog`、`waf_log_disabled`、`waf_log_dropped` | 预期开启记录时前两项应为 1 和 0。丢弃计数增长时检查写入权限、磁盘容量和延迟 |
| `waf_stats_available`、`waf_requests_24h`、`waf_blocked_24h` | 先确认统计可用。后两项是最近 24 小时的滚动值，可能下降 |
| `waf_failures_total`、`waf_failopen_total`、`waf_failclosed_total` | 新增故障立即核对错误日志，区分异常放行和异常拒绝 |
| `waf_dict_used_bytes`、`waf_dict_capacity_bytes` | 按 `dict` 标签观察内存余量，结合写入错误判断扩容需求 |

## 变更检测策略

Nginx 平滑重载时，新旧 worker 会短暂并存。单次状态查询只反映处理该请求的进程。发布后请确认旧 worker 已退出，再核对生效配置、规则数和代表性业务请求。对不能接受过渡期旧策略的站点，可先将实例移出流量，完成验证后再接回。

[config.lua](../waf/config.lua) 提供默认值，规则目录的 `settings.conf` 按 `键=值` 覆盖可写项。无效项会告警并保留默认值。控制台保存设置会把当前有效配置写入文件，变更后应尽快复核并重载，防止后续保存覆盖尚未生效的改动。

- `WafEnable=on` 开启检测。`Redirect=off` 使核心检测进入观察模式，规则命中不触发核心检测的拦截和自动封禁。独立上传处理器仍会拒绝受限后缀，记录事件并按策略累计封禁计数。观察时保持 `attacklog=on`。Nginx 认证、限速、正文限制及独立值守程序仍可生效。
- `FailureMode=open` 是默认异常策略，检测自身异常时放行。`closed` 返回 500。可在敏感的 `server` 或 `location` 用 `$waf_failure_mode` 单独指定。策略不处理 Nginx 配置错误、进程退出等启动故障。
- 规则位于 `url`、`args`、`user-agent`、`cookie`。处理误报时先用脱敏样本在控制台模拟，核对命中规则和业务路径。模拟结果只覆盖选定字段。需要例外时，优先在 `ruleallowlist` 按 `规则ID|字段|路径` 精确限定，规则更新后复查 16 位十六进制 ID。路径末尾的 `*` 会扩展到整个前缀。
- 精确 IP 白名单和 Host 白名单优先于黑名单，网段白名单在黑名单之后判断。慎用整站或大范围放行。设置、检测规则、白名单及规则例外变更后，执行 `sudo nginx -t && sudo nginx -s reload`，再核对运行状态。

管理 API 写入要求 Basic 认证、允许的来源、JSON 格式 POST 和有效 CSRF 令牌。令牌有效期一小时。遇到写入 403 时先刷新页面，再核对代理是否保留带端口的 Host 以及浏览器的 Origin。不要关闭来源检查。

## 可信代理与来源地址

`trusted_proxies` 默认留空，WAF 使用 `$remote_addr`。直连地址未匹配可信代理列表时，WAF 不使用转发头还原来源。匹配后先取合法的 `X-Real-IP`，缺失或无效时再从右向左检查 `X-Forwarded-For`，最多检查八项并跳过可信代理。没有取得合法地址时使用直连地址。

只填直接管理的转发节点，入口代理必须重写客户端可控的来源头。启用 Nginx realip 模块时先明确由哪一层还原地址。核对访问日志、攻击日志、限速键和管理入口实际看到的地址。代理或共享出口被当成单一客户端时先暂停自动联动。

## 名单与 Redis

本地 `ipblacklist` 每行一项，支持 IP、CIDR 和 IPv4 区间。临时条目在末尾追加下划线及 Unix 到期秒数，永久项无时间戳。优先通过控制台封禁或解封，精确地址直接更新共享字典，各 worker 通常在下一秒刷新匹配器。外部文件改动由后台维护任务检查，默认间隔 10 秒。

默认 `ipBlackrate=10/60`，窗口内超过 10 次计入的攻击会触发自动封禁。初始时长 20 秒，一小时计数窗口内重复封禁会加倍，最长一小时。控制台解除本地条目后若仍命中，检查重叠网段和 Redis 来源。

Redis 默认关闭。启用前准备独立的 Set 和只读访问权限，确认账户允许对目标键执行 `SSCAN`。客户端使用单密码认证。以下为 systemd 环境示例，假定本机 Redis 启用了 TLS，并使用名称与证书一致的服务名。

```ini
[Service]
Environment=WAF_REDIS_HOST=127.0.0.1
Environment=WAF_REDIS_PORT=6379
Environment=WAF_REDIS_KEY=ipblacklist
Environment=WAF_REDIS_PASSWORD_FILE=/run/secrets/waf-redis
Environment=WAF_REDIS_TLS=on
Environment=WAF_REDIS_TLS_VERIFY=on
Environment=WAF_REDIS_SERVER_NAME=redis.example.invalid
```

将示例服务名改成实际证书的名称，在 Nginx 的 `http` 中配置 `lua_ssl_trusted_certificate` 指向受信 CA 文件。用主机名连接时还需可用的 Nginx DNS 解析配置。限制密码文件的读取权限，确认主进程可读。非空 `WAF_REDIS_PASSWORD` 优先于文件。核对 `settings.conf` 中可能覆盖环境配置的地址、端口、键及 TLS 开关。变更服务环境后重载 systemd 单元并受控重启主进程。

默认每 5 秒同步，超时 100 毫秒。精确地址逐页生效，网段在整轮扫描成功后替换。失败后从首批重新扫描，旧缓存按各自 TTL 到期。TTL 为同步间隔的 3 倍且至少 10 秒。成功读取空集合会清除网段，已缓存的精确地址依旧按 TTL 淘汰。

启用后监视 `waf_redis_last_success_seconds` 的时间差及 `waf_redis_sync_errors_total` 的增量。首次成功前时间戳为 0。持续失败时检查 `/waf-status` 的 `redis_last_error`、证书、认证、键类型和共享字典余量。同步恢复后当前错误类别清除，累计次数保留。

## 日志和统计口径

| 文件 | 记录与限制 |
| --- | --- |
| `/var/log/nginx/access.log` | 示例 `waf_main` 移除请求目标和 Referer 的查询串。末列 `$waf_blocked` 为 1 表示 WAF 拦截。不要把所有 403 都算作拦截 |
| `/var/log/nginx/error.log` | 启动、配置、规则降级、定时器及写入错误 |
| `/var/log/nginx/waf/attack.log` | 命中记录含来源、时间、方法与路径、UA、规则标签。默认每 2 秒批量写入，每个 worker 对相同 IP 与标签每 60 秒最多记录 20 条 |
| `/var/log/nginx/waf/error.log`、`admin.log` | 前者记录 WAF 运行异常，后者记录成功的管理写操作及操作者 |
| `/var/log/nginx/waf/waf_stats.db` | 5 分钟粒度的流量快照，默认每 60 秒保存一次，桶保留 40 天。全新共享字典启动时尝试恢复 |

WAF 攻击和错误日志默认按 100 MiB 阈值轮转。为归档文件、管理日志、Nginx 日志及值守输出单独安排保留期限和磁盘告警。查询串被移除后，路径、IP、UA 及错误上下文仍可能含敏感信息，导出前要脱敏。

看板趋势来自共享统计，攻击榜单只读取当前攻击日志末尾最多 4 MiB，汇总可复用 5 秒。日志检索最多读取末尾 2 MiB、返回 1,000 行。轮转、去重和观察模式都会使命中行数与实际拦截量不同。

名单计数通常每 5 秒采样，版本更新可提前刷新。本地统计合并文件与内存条目并去重。每个共享字典最多计入 8,192 个键。检查 `waf_blacklist_sampled_at_seconds` 和分来源的 `waf_blacklist_partial`，采样时间为 0 或标记为 1 时不要将结果用作精确总量。

## 只读巡检与自动联动

[巡检报表](../deploy/waf-report.py) 读取日志尾部和本地名单，不修改策略。`--watch 30` 可每 30 秒刷新。高流量或日志轮转后，报表可能只覆盖选定窗口的一部分。

先用以下命令观察一轮。[值守程序](../deploy/redteam-monitor.py) 在 `--no-ban` 模式下只写报告和自身状态，不写封禁名单。使用独立的低权限账户，只授予必要的日志、名单读取权限及报告目录写权限。

```sh
python3 deploy/redteam-monitor.py --once --no-ban \
  --scenarios deploy/scenarios.json \
  --status-url http://127.0.0.1/waf-status \
  --report-dir /var/log/nginx/waf/redteam
```

默认窗口为 300 秒。连续观察可将 `--once` 替换为 `--interval 30`，保留 `--no-ban`。检查 `heartbeat`、`alerts.log`、`redteam.log`、`redteam.jsonl` 和 `state.json`。窗口重叠会让同一事件出现在多个周期。

[服务模板](../deploy/redteam-monitor.service) 按系统服务设计。先创建独立的 `waf-monitor` 系统用户和同名组，预建报告目录并授权该账户写入。通过 ACL 等方式授予该账户必要的目录遍历和日志、名单读取权限，轮转后也要复核。安装脚本不部署值守程序。另行将脚本和场景文件放到 `/opt/ngx-lua-waf/deploy/`，或同步修改单元内的工作目录和文件路径。避免赋予值守账户修改脚本或场景文件的权限。

模板默认带 `--no-ban`。**直接运行脚本时同样要显式携带该参数。** 启用联动前先复核[场景阈值](../deploy/scenarios.json)、`observe` 与 `ban` 动作、`--exclude-ip` 排除项及 `--ban-cooldown`，确认候选列表未误含代理和管理来源。如需启用自动封禁，先配置 `--admin-pass-file` 并验证管理入口，再移除 `--no-ban`。

联动优先调用管理 API，凭据通过受限的 `--admin-pass-file` 提供，该文件包含口令，不能用认证哈希代替。缺少凭据或 API 失败时程序会尝试直接写本地名单和原因文件。事先检查目录权限、锁和备份。发生误封时先停止联动，再逐项解除错误封禁，核对运行名单和审计日志后恢复观察。

## 故障排查

| 现象 | 优先检查 |
| --- | --- |
| 已启动但规则数意外为零 | 核对 `RulePath`、文件内容、读取权限和启动期 `ngx.re` 支持。可读的空文件允许清空该组规则，即使没有降级告警也要与发布清单对比 |
| 控制台显示 401、403 或 429 | 依次核对账号与哈希文件、Nginx 实际来源地址和请求频率。只有写操作受影响时补查令牌、代理头与目录写权限 |
| 正常业务收到 403 或 413 | 对照访问日志末列、攻击标签和 Nginx 错误日志，区分规则命中、正文落盘与请求大小限制 |
| 看板无趋势或无榜单 | 分别确认 `waf_stats` 字典与 `attack.log` 可用性，核对当前时间窗口、缓存时间及日志轮转 |
| 故障随发布出现且无法迅速恢复 | 暂停发布、保留日志与配置差异，按[回滚步骤](deployment.md#升级与回滚)恢复上一版本并复验 |
