-- lib/settings.lua
-- 管理页面可修改的配置项：schema 定义、校验、读写 settings.conf。
--
-- 安全前提：settings.conf 是纯数据文件（key=value），不含任何 Lua 代码。
-- 管理页面永远不会生成或执行代码，只按下面的白名单 schema 写入，
-- 因此页面被攻破也无法通过"改配置"来执行任意命令。
--
-- 路径类配置（RulePath / logdir / htmlPath / upload_dir）标记为只读：
-- 允许在线修改写文件目录等于把任意路径写权限交出去。

local util = require "lib.util"
local ipmod = require "lib.ip"

local _M = {}

local MAX_STRING_LEN = 512
local MAX_LIST_ITEMS = 100
local MAX_IP_ITEMS = 500


------------------------------------------------------------------------
-- schema
------------------------------------------------------------------------

-- type:
--   onoff    on / off
--   int      整数，受 min/max 约束
--   rate     "次数/秒"
--   enum     限定字符串集合
--   text     单行文本
--   iplist   逗号或换行分隔的 IP / a-b / x/y 列表
--   extlist  逗号分隔的文件后缀
--   path     只读展示
_M.schema = {
    { key = "WafEnable", group = "开关", label = "WAF 总开关", type = "onoff",
      default = "on", hint = "off 时完全放行，用于紧急摘除" },
    { key = "attacklog", group = "开关", label = "攻击日志", type = "onoff", default = "on" },
    { key = "UrlDeny", group = "开关", label = "URL 检测", type = "onoff", default = "on" },
    { key = "CookieMatch", group = "开关", label = "Cookie 检测", type = "onoff", default = "on" },
    { key = "HeaderMatch", group = "开关", label = "请求头检测", type = "onoff", default = "on",
      hint = "检测 UA / Referer / Origin / X-Forwarded-* / X-Api-Key 等固定头" },
    { key = "CCDeny", group = "开关", label = "CC 限速", type = "onoff", default = "on" },
    { key = "Redirect", group = "开关", label = "命中后拦截", type = "onoff", default = "on",
      hint = "off 时只记日志不拦截，用于灰度观察" },
    { key = "postMatch", group = "开关", label = "请求正文检测", type = "onoff", default = "on" },

    { key = "BlockStatus", group = "响应", label = "规则命中状态码", type = "int",
      default = 403, min = 400, max = 599 },
    { key = "CCBlockStatus", group = "响应", label = "CC 命中状态码", type = "int",
      default = 503, min = 400, max = 599 },
    { key = "ScannerBlockStatus", group = "响应", label = "扫描器状态码", type = "int",
      default = 444, min = 400, max = 599, hint = "444 表示直接断开不返回内容" },
    { key = "FailureMode", group = "响应", label = "WAF 内部故障策略", type = "enum",
      default = "open", values = { "open", "closed" },
      hint = "open 放行并计数；closed 返回 500。location 可用 $waf_failure_mode 覆盖" },

    { key = "urlCCrate", group = "CC 限速", label = "单 IP 单 URL", type = "rate",
      default = "100/60", hint = "次数/秒" },
    { key = "ipCCrate", group = "CC 限速", label = "单 IP 总速率", type = "rate",
      default = "500/60", hint = "次数/秒" },

    { key = "ipBlackrate", group = "自动封禁", label = "攻击频率阈值", type = "rate",
      default = "10/60", hint = "窗口内攻击次数超过该值自动封禁" },
    { key = "checkBlacktime", group = "自动封禁", label = "黑名单检查周期", type = "int",
      default = 10, min = 1, max = 3600, hint = "单位秒" },
    { key = "ipBlacktime", group = "自动封禁", label = "封禁时长", type = "int",
      default = 20, min = 1, max = 86400, hint = "单位秒" },

    { key = "black_fileExt", group = "上传", label = "拦截后缀", type = "extlist",
      default = { "php", "php5", "phtml", "phar", "jsp", "jspx", "jspf",
                  "asp", "aspx", "cer", "asa", "cdx", "hta", "htr", "exe" },
      hint = "逗号分隔；按每个点分段比对，x.php.jpg 也会被拦" },

    { key = "post_max_size", group = "正文检测", label = "最大检测正文", type = "int",
      default = 262144, min = 1, max = 10485760, hint = "字节；超过或无法读取正文时拦截" },
    { key = "body_scan_prefix", group = "正文检测", label = "文件字段扫描长度", type = "int",
      default = 4096, min = 0, max = 1048576, hint = "字节" },
    { key = "multipart_max_parts", group = "正文检测", label = "multipart 最多 part 数", type = "int",
      default = 64, min = 1, max = 1000 },
    { key = "form_max_fields", group = "正文检测", label = "表单最多字段数", type = "int",
      default = 512, min = 1, max = 10000 },
    { key = "json_max_depth", group = "正文检测", label = "JSON 最大嵌套深度", type = "int",
      default = 32, min = 1, max = 128 },
    { key = "json_max_fields", group = "正文检测", label = "JSON 最多键值节点", type = "int",
      default = 1024, min = 1, max = 100000, hint = "对象键、数组元素和标量值的总遍历上限" },

    { key = "log_flush_interval", group = "日志", label = "落盘周期", type = "int",
      default = 2, min = 1, max = 60, hint = "秒" },
    { key = "log_max_size", group = "日志", label = "单文件轮转大小", type = "int",
      default = 104857600, min = 0, max = 1073741824, hint = "字节，0 表示不轮转" },
    { key = "log_dedupe_window", group = "日志", label = "去重窗口", type = "int",
      default = 60, min = 1, max = 86400, hint = "秒" },
    { key = "log_dedupe_max", group = "日志", label = "去重窗口内最多条数", type = "int",
      default = 20, min = 0, max = 1000 },

    { key = "redis_host", group = "Redis", label = "地址", type = "text",
      default = "", hint = "留空表示不启用远程黑名单" },
    { key = "redis_port", group = "Redis", label = "端口", type = "int",
      default = 6379, min = 1, max = 65535 },
    { key = "redis_key", group = "Redis", label = "set 名称", type = "text", default = "ipblacklist" },
    { key = "redis_cache_ttl", group = "Redis", label = "同步周期", type = "int",
      default = 5, min = 1, max = 3600, hint = "秒" },
    { key = "redis_connection_timeout", group = "Redis", label = "连接超时", type = "int",
      default = 100, min = 1, max = 10000, hint = "毫秒" },
    { key = "redis_ssl", group = "Redis", label = "TLS 加密", type = "onoff",
      default = "off", hint = "开启后使用 TLS 连接（需 redis-server 支持）" },
    { key = "redis_server_name", group = "Redis", label = "TLS SNI / 校验域名", type = "text",
      default = "", hint = "开启校验时必须填写证书里的域名" },

    { key = "trusted_proxies", group = "来源 IP", label = "可信代理段", type = "iplist",
      default = "", hint = "只有来自这些地址的请求才信任 X-Real-IP / X-Forwarded-For；留空则完全不信任" },

    -- 只读展示
    { key = "RulePath", group = "路径（只读）", label = "规则目录", type = "path", default = "" },
    { key = "logdir", group = "路径（只读）", label = "日志目录", type = "path", default = "" },
    { key = "htmlPath", group = "路径（只读）", label = "拦截页", type = "path", default = "" },
    { key = "upload_dir", group = "路径（只读）", label = "上传目录", type = "path", default = "" },
}

local by_key = {}
for i = 1, #_M.schema do
    by_key[_M.schema[i].key] = _M.schema[i]
end

function _M.field(key)
    return by_key[key]
end

--- 返回可写（非只读）字段列表
function _M.writable_schema()
    local out = {}
    for i = 1, #_M.schema do
        if _M.schema[i].type ~= "path" then
            out[#out + 1] = _M.schema[i]
        end
    end
    return out
end


------------------------------------------------------------------------
-- 校验与归一化
------------------------------------------------------------------------

local function is_onoff(v)
    return v == "on" or v == "off"
end


local function normalize(key, value)
    local f = by_key[key]
    if not f then
        return nil, "未知配置项: " .. tostring(key)
    end
    if f.type == "path" then
        return nil, "该项只读，不允许在线修改: " .. key
    end

    if f.type == "onoff" then
        if type(value) == "boolean" then
            return value and "on" or "off"
        end
        if is_onoff(value) then
            return value
        end
        return nil, key .. " 只能是 on 或 off"
    end

    if f.type == "int" then
        local n = tonumber(value)
        if not n or n ~= math.floor(n) then
            return nil, key .. " 必须是整数"
        end
        if f.min and n < f.min then
            return nil, key .. " 不能小于 " .. f.min
        end
        if f.max and n > f.max then
            return nil, key .. " 不能大于 " .. f.max
        end
        return n
    end

    if f.type == "rate" then
        local c, s = tostring(value):match("^%s*(%d+)%s*/%s*(%d+)%s*$")
        if not c then
            return nil, key .. " 格式应为 次数/秒，例如 100/60"
        end
        c, s = tonumber(c), tonumber(s)
        if c < 1 or s < 1 then
            return nil, key .. " 的次数和秒数都必须大于 0"
        end
        return c .. "/" .. s
    end

    if f.type == "enum" then
        if type(value) ~= "string" then
            return nil, key .. " 必须是字符串"
        end
        for i = 1, #(f.values or {}) do
            if value == f.values[i] then
                return value
            end
        end
        return nil, key .. " 只能是 " .. table.concat(f.values or {}, " / ")
    end

    if f.type == "text" then
        if type(value) ~= "string" then
            return nil, key .. " 必须是字符串"
        end
        if #value > MAX_STRING_LEN then
            return nil, key .. " 过长"
        end
        if value:find("[%c]") then
            return nil, key .. " 不能包含控制字符或换行"
        end
        return value
    end

    if f.type == "extlist" then
        local items = value
        if type(value) == "string" then
            items = {}
            for item in value:gmatch("[^,]+") do
                items[#items + 1] = util.trim(item)
            end
        end
        if type(items) ~= "table" then
            return nil, key .. " 必须是列表"
        end
        if #items > MAX_LIST_ITEMS then
            return nil, key .. " 条目过多"
        end

        local out = {}
        local seen = {}
        for i = 1, #items do
            local ext = util.trim(tostring(items[i])):lower():gsub("^%.", "")
            if ext ~= "" then
                if not ext:match("^[%w%-_]+$") then
                    return nil, "非法后缀: " .. tostring(items[i])
                end
                if not seen[ext] then
                    seen[ext] = true
                    out[#out + 1] = ext
                end
            end
        end
        return out
    end

    if f.type == "iplist" then
        local text = value
        if type(value) == "table" then
            text = table.concat(value, ",")
        end
        if type(text) ~= "string" then
            return nil, key .. " 必须是字符串或列表"
        end
        if #text > MAX_STRING_LEN * 4 then
            return nil, key .. " 过长"
        end

        local out = {}
        local seen = {}
        local count = 0
        for item in (text:gsub("[\r\n]+", ",")):gmatch("[^,]+") do
            local v = util.trim(item)
            if v ~= "" then
                count = count + 1
                if count > MAX_IP_ITEMS then
                    return nil, key .. " 条目过多"
                end
                if not ipmod.parse_entry(v) then
                    return nil, "非法 IP / 网段 / 区间: " .. v
                end
                if not seen[v] then
                    seen[v] = true
                    out[#out + 1] = v
                end
            end
        end
        return out
    end

    return nil, "未知类型: " .. f.type
end

_M.normalize = normalize


--- 把一个值渲染成 settings.conf 里的一行文本
local function to_line(key, value)
    if type(value) == "table" then
        return key .. "=" .. table.concat(value, ",")
    end
    return key .. "=" .. tostring(value)
end


------------------------------------------------------------------------
-- 读写
------------------------------------------------------------------------

--- 解析 settings.conf。返回 { [key] = 原始字符串值 }, 错误行列表
function _M.parse(text)
    local values = {}
    local errors = {}
    local line_no = 0

    for raw in (text or ""):gmatch("[^\n]+") do
        line_no = line_no + 1
        local line = util.trim((raw:gsub("\r", "")))
        if line ~= "" and line:sub(1, 1) ~= "#" then
            local k, v = line:match("^([%w_]+)%s*=%s*(.*)$")
            if k then
                if by_key[k] then
                    values[k] = v
                else
                    errors[#errors + 1] = "第 " .. line_no .. " 行: 未知配置项 " .. k
                end
            else
                errors[#errors + 1] = "第 " .. line_no .. " 行格式错误"
            end
        end
    end

    return values, errors
end


--- 读取 settings.conf 并覆盖到 defaults 上。任何非法项都回落到默认值，
--- 保证一个手抖写坏的配置不会让 WAF 起不来。
-- 返回 merged, applied, warnings
function _M.load(path, defaults)
    local merged = {}
    for k, v in pairs(defaults) do
        merged[k] = v
    end

    local applied = {}
    local warnings = {}

    local text, err = util.read_file(path)
    if not text then
        -- 文件不存在是正常情况：使用 config.lua 的默认值
        return merged, applied, warnings
    end

    local values, parse_errors = _M.parse(text)
    for i = 1, #parse_errors do
        warnings[#warnings + 1] = parse_errors[i]
    end

    for key, raw in pairs(values) do
        local normalized, verr = normalize(key, raw)
        if normalized ~= nil then
            merged[key] = normalized
            applied[#applied + 1] = key
        else
            warnings[#warnings + 1] = key .. " 未采用: " .. tostring(verr)
        end
    end

    return merged, applied, warnings
end


--- 把当前有效值写回 settings.conf（原子替换）。
-- 只写 schema 里的可写项，按 schema 顺序输出，便于人工阅读与 diff。
function _M.save(path, values)
    local lines = {
        "# ngx-lua-waf 在线配置",
        "# 由管理页面生成，也可手工编辑；修改后需 nginx -s reload 生效",
        "# 本文件是纯数据，不含任何 Lua 代码",
        "",
    }

    for i = 1, #_M.schema do
        local f = _M.schema[i]
        if f.type ~= "path" and values[f.key] ~= nil then
            lines[#lines + 1] = to_line(f.key, values[f.key])
        end
    end

    lines[#lines + 1] = ""

    return util.write_file_atomic(path, table.concat(lines, "\n"))
end


return _M
