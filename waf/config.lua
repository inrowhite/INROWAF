-- config.lua
-- INROWAF 配置。
--
-- 兼容性说明：
--   1. 保留了旧版的全部配置项名（RulePath / attacklog / UrlDeny / CookieMatch / CCDeny ...），
--      老部署通常只需要改本文件就能升级。所有项同时以全局变量形式导出，供旧代码直接引用。
--   2. 旧版 config.lua 写的是 CookieMatch，而 init.lua 读的是 cookieMatch，
--      导致 cookie 检测从来没生效过；本版统一到 CookieMatch。
--   3. 旧版 config.lua 写的是 redis_connection_timeout，而 init.lua 读的是
--      redis_connect_timeout，set_timeout(nil) 会直接报错；本版统一到前者。
--   4. Redis 用环境变量或密码文件注入，缺省不启用。

-- 从文件读取 Redis 密码等 secret，去掉行尾空白。
local function read_secret(path)
    if type(path) ~= "string" or path == "" then
        return nil
    end
    local fd = io.open(path, "rb")
    if not fd then
        return nil
    end
    local s = fd:read("*a") or ""
    fd:close()
    s = s:gsub("%s+$", "")
    if s == "" then
        return nil
    end
    return s
end

local redis_password = os.getenv("WAF_REDIS_PASSWORD")
if not redis_password or redis_password == "" then
    redis_password = read_secret(os.getenv("WAF_REDIS_PASSWORD_FILE"))
end

local cfg = {
    --------------------------------------------------------------------
    -- 路径
    --------------------------------------------------------------------

    RulePath = "/etc/nginx/conf/waf/wafconf/",
    logdir = "/var/log/nginx/waf",

    -- 拦截页。旧版指向一个仓库里并不存在的文件，read_html 返回 nil 后
    -- ngx.say(nil) 会抛错，拦截页形同虚设。现在随包提供 waf/waf.html。
    htmlPath = "/etc/nginx/conf/waf/waf.html",

    --------------------------------------------------------------------
    -- 开关
    --------------------------------------------------------------------

    -- 可选实验性预筛。仅使用管理员部署、不可由服务账号写入的绝对路径。
    -- 设为 false 并重载即可关闭；加载失败自动使用原检查。
    native_scan_library = false,
    WafEnable = "on",         -- 总开关，设为 off 时完全放行（紧急摘除用）
    attacklog = "on",         -- 攻击日志
    UrlDeny = "on",           -- URL 检测
    CookieMatch = "on",       -- Cookie 检测
    HeaderMatch = "on",       -- 固定请求头的通用攻击载荷检测
    CCDeny = "on",            -- CC 限速
    Redirect = "on",          -- 命中后返回拦截页；off 时只记日志不拦截（灰度观察）
    postMatch = "on",         -- 任意方法的请求正文检测
    FailureMode = "open",     -- WAF 自身异常：open 放行；closed 返回 500

    --------------------------------------------------------------------
    -- 命中后的响应码
    --------------------------------------------------------------------

    BlockStatus = 403,        -- 规则 / 黑名单命中
    CCBlockStatus = 503,      -- CC 限速命中
    ScannerBlockStatus = 444, -- 扫描器特征命中，直接断开不回应

    --------------------------------------------------------------------
    -- CC 限速（次数/秒）
    --------------------------------------------------------------------

    urlCCrate = "100/60",     -- 单 IP 对单 URL
    ipCCrate = "500/60",      -- 单 IP 对全部 URL

    --------------------------------------------------------------------
    -- 攻击频率自动封禁
    --------------------------------------------------------------------

    ipBlackrate = "10/60",    -- 窗口内攻击次数超过该值自动加入本地黑名单
    checkBlacktime = 10,      -- 后台检查黑名单过期的间隔（秒），也是文件回写周期
    ipBlacktime = 20,         -- 自动封禁时长（秒）

    --------------------------------------------------------------------
    -- 文件上传拦截
    --------------------------------------------------------------------

    black_fileExt = {
        "php", "php5", "phtml", "phar", "jsp", "jspx", "jspf",
        "asp", "aspx", "cer", "asa", "cdx", "hta", "htr", "exe",
    },

    --------------------------------------------------------------------
    -- /uploadFile 上传落盘（content_by_lua 处理）
    --------------------------------------------------------------------

    -- 落盘目录。必须与 nginx.conf 里 /myfiles 的 alias 保持一致，
    -- 否则上传成功但对外访问不到；两者历史上就是不一致的。
    upload_dir = "/export/share/upload",
    upload_max_size = 104857600,   -- 单个文件上限（字节）

    --------------------------------------------------------------------
    -- POST 正文检测
    --------------------------------------------------------------------

    -- 只对不超过该字节数的正文做深度检测，超过或正文落入临时文件时明确拦截。
    -- /uploadFile 使用独立的流式上传限制，不受此值影响。
    post_max_size = 262144,
    body_scan_prefix = 4096,  -- 文件字段只扫描前 N 字节
    multipart_max_parts = 64, -- multipart 最多解析多少个 part
    form_max_fields = 512,    -- 表单一页最多解析多少个字段
    json_max_depth = 32,      -- JSON 最大嵌套深度
    json_max_fields = 1024,   -- JSON 最多遍历的键和值节点数

    --------------------------------------------------------------------
    -- 日志
    --------------------------------------------------------------------

    log_flush_interval = 2,   -- 定时器落盘周期（秒）
    log_max_size = 104857600, -- 单个日志文件超过该字节数轮转，0 表示不轮转
    log_dedupe_window = 60,   -- 同一 IP + 同一规则的去重窗口
    log_dedupe_max = 20,      -- 去重窗口内最多记多少条

    --------------------------------------------------------------------
    -- Redis 远程黑名单
    --------------------------------------------------------------------

    -- 留空表示不启用 Redis 远程黑名单。生产环境用环境变量注入，
    -- 不要把内网地址和密码写进代码库。
    redis_host = os.getenv("WAF_REDIS_HOST") or "",
    redis_port = tonumber(os.getenv("WAF_REDIS_PORT")) or 6379,
    -- 密码优先取环境变量；没有时支持 WAF_REDIS_PASSWORD_FILE 指向的 secret 文件，
    -- 避免密码出现在进程环境或 ps 输出里。
    redis_auth = redis_password,
    redis_ssl = os.getenv("WAF_REDIS_TLS") == "on",
    redis_ssl_verify = os.getenv("WAF_REDIS_TLS_VERIFY") == "on",
    redis_server_name = os.getenv("WAF_REDIS_SERVER_NAME") or "",
    redis_connection_timeout = 100,  -- 毫秒
    redis_key = os.getenv("WAF_REDIS_KEY") or "ipblacklist",
    redis_cache_ttl = 5,             -- 同步周期（秒）

    --------------------------------------------------------------------
    -- 来源 IP 还原
    --------------------------------------------------------------------

    -- 只有当直连对端（ngx.var.remote_addr）落在该列表里时，才信任
    -- X-Real-IP / X-Forwarded-For。留空表示完全不信任这两个头。
    --
    -- 旧版无条件信任，攻击者只要自己加一个 X-Forwarded-For: 127.0.0.1
    -- 就能绕过全部黑名单，并用伪造 IP 污染 CC 计数的键空间。
    --
    -- 写法同黑白名单（单 IP / a-b / x/y），多个用逗号或换行分隔。
    trusted_proxies = "",

}

-- 管理页面写入的纯数据配置（wafconf/settings.conf），优先于上面的默认值。
-- settings.conf 里出现非法项时会自动回落到默认值并打告警，不会导致启动失败。
local settings_loader = require "lib.settings"

local merged, applied, warnings = settings_loader.load(cfg.RulePath .. "settings.conf", cfg)
cfg = merged

-- core.lua 期望 trusted_proxies 是字符串，这里把校验后的列表还原成逗号串
if type(cfg.trusted_proxies) == "table" then
    cfg.trusted_proxies = table.concat(cfg.trusted_proxies, ",")
end

for i = 1, #warnings do
    if ngx and ngx.log then
        ngx.log(ngx.WARN, "ngx-lua-waf settings.conf: ", warnings[i])
    end
end

-- 以全局变量形式导出，兼容按旧方式引用 config.lua 的代码
for k, v in pairs(cfg) do
    _G[k] = v
end

return cfg
