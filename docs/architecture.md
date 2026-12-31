# INROWAF 运行架构

INROWAF 在 Nginx worker 内执行。业务请求进入 `access` 阶段后，由 [waf.lua](../waf/waf.lua) 调用 [core.lua](../waf/lib/core.lua)。规则匹配和黑名单查询在本机完成，请求无需等待 Redis 响应。

## 组件与数据流

```mermaid
flowchart TB
    Client["业务请求"] --> Check["Nginx worker 内的检测模块"]
    Check -->|继续处理| App["静态资源或上游应用"]
    Check -->|拦截| Stop["返回响应或断开连接"]
    Check <-->|名单和计数| Shared["实例内共享字典"]
    Check -->|记录命中| Logs["攻击日志缓冲区"]
    Logs -->|定时写入| File["attack.log"]
    Console["管理控制台"] --> API["管理 API"]
    API -->|保存| Config["本地配置和规则文件"]
    Config -->|启动或重载| Check
    API -->|封禁或解封| Shared
    Redis["可选 Redis 集合"] -->|后台同步| Timer["worker 0 定时任务"]
    Timer <-->|维护| List["本地黑名单文件"]
    Timer <-->|更新名单和采集统计| Shared
    Shared -->|运行状态| Monitor["状态与指标接口"]
```

- 启动或重载时，[init.lua](../waf/init.lua) 读取配置、编译规则并初始化名单。每个 worker 定时刷新自己的匹配器、写入缓冲日志。
- 同一实例的 worker 共享限速计数、封禁数据和流量统计。worker 0 负责本地名单维护、可选的 Redis 同步及流量快照保存。多实例部署需要分别管理配置与本地状态。
- [Redis 同步](../waf/lib/blacklist.lua) 按页更新精确地址，整轮成功后替换网段。同步失败会重试，原缓存仍按各自的有效期过期。

## 规则执行与回退

[规则模块](../waf/lib/rules.lua)按完整原文识别可预筛的内置规则。短 URL 只有在必要片段都不存在时才排除命中。预筛遇到候选会继续按原有规则匹配、归因并检查例外。内置调用规则在执行时限制重复回溯，规则 ID、日志与策略仍取原文。

[原生预筛](../native/scan.c)默认关闭。启用后，[加载模块](../waf/lib/native.lua)在初始化时构建字节表。后缀冲突不能消除时按候选处理。高位字节、NUL 和运行异常回到原检查；自定义规则未通过原文核对时，所在规则组不使用此优化。分号语句和带等号的比较保留上下文检查。扫描器不保存请求内容或判定，不改变名单、CC 和统计顺序。

[JSON 模块](../waf/lib/json.lua)仅对至少 256 字节且带简单转义的单个字符串尝试可选的 `cjson.safe`。缺少模块、Unicode 转义、NUL 或解码失败时使用原解析器。结构限制、重复键处理及解码后字段检测仍由原流程执行。

## 请求检测顺序

下图适用于已启用、已就绪且未跳过检测的业务请求。图中的“继续”表示由 Nginx 处理后续阶段，最终结果仍取决于其他访问控制和应用逻辑。

```mermaid
flowchart TD
    Start["还原来源 IP 并统计外部请求"] --> Exact{"精确 IP 在白名单中？"}
    Exact -->|是| Continue["继续"]
    Exact -->|否| Host{"站点在 Host 白名单中？"}
    Host -->|是| Continue
    Host -->|否| Deny{"本地或 Redis 黑名单命中？"}
    Deny -->|是| Hit["按攻击日志开关记录命中"]
    Deny -->|否| Range{"网段或区间在白名单中？"}
    Range -->|是| Continue
    Range -->|否| Detect{"其余已启用的检查命中？"}
    Detect -->|否| Continue
    Detect -->|是| Hit
    Hit --> Mode{"开启拦截？"}
    Mode -->|否| Continue
    Mode -->|是| Block["统计拦截、评估自动封禁并终止请求"]
```

白名单中的 IPv4 `/32` 和 IPv6 `/128` 按精确地址处理。Host 白名单匹配 Nginx 选中的 `$server_name`。黑名单先查本地，再查 Redis 缓存。

其余检查依次为扫描器特征、访问频率、User-Agent、指定请求头、URL、查询参数、Cookie 和[请求正文](../waf/lib/body.lua)。首次命中即结束本轮检测。`Redirect=off` 对上述核心检测只记录命中，不触发核心检测的拦截或自动封禁。独立上传处理器仍会拒绝受限后缀，并按策略累计封禁计数。

## 控制面与部署边界

- [管理 API](../waf/admin/api.lua) 与控制台由 Nginx 提供。示例使用来源限制和 Basic 认证，写入还需 JSON 格式的 POST、来源校验与 CSRF 令牌。设置、规则、白名单与规则例外保存后需要重载。本地封禁和解封通过共享字典与后台刷新生效。
- 只有可信代理可以提供转发来源地址。复核 [nginx.conf](../nginx.conf) 中各站点的检测入口和提前结束请求的路由。`/uploadFile` 跳过通用正文读取，由[上传处理器](../waf/upfile.lua)单独处理。
- 检测未就绪或执行异常时，[故障策略](../waf/lib/failure.lua) 默认放行，可配置为返回 500。上线前通过 `/waf-status` 和 `/waf-metrics` 分别核对就绪状态、规则数、拦截开关和错误计数。

[部署与升级](deployment.md) · [运行维护](operations.md) · [回归测试](testing.md)
