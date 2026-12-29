-- admin/api.lua
-- 管理页面后端（content_by_lua_file）。
--
-- 安全模型（四层，缺一不可）：
--   1. nginx 层：auth_basic 账号密码 + allow/deny 来源 IP 白名单；
--   2. 该 location 设置 $waf_skip_all=1，WAF 自身的规则不参与（否则保存含
--      "select.+" 的规则时会被自己的规则拦掉），管理接口的鉴权完全依赖 1 层；
--   3. 写操作要求 POST + Content-Type: application/json + CSRF token
--      （token 存在共享字典里，1 小时过期），并校验 Origin / Sec-Fetch-Site；
--   4. 写入仅限白名单内的配置、规则、名单与封禁原因，字段逐项校验，
--      绝不生成或执行 Lua 代码；路径类配置（规则目录/日志目录/上传目录）只读。

local json = require "lib.json"
local util = require "lib.util"
local ipmod = require "lib.ip"
local settings = require "lib.settings"
local statsmod = require "lib.stats"
local dashboard = require "lib.dashboard"
local blacklist = require "lib.blacklist"
local rulemod = require "lib.rules"
local policy = require "lib.policy"
local config = require "config"

local MAX_BODY = 262144
local MAX_RULE_BYTES = 262144
local MAX_LOG_READ = 2097152
local MAX_LOG_LINES = 1000

local RULE_FILES = { "url", "args", "cookie", "user-agent" }
-- ipblacklist 故意不在这里：它由 worker 0 自动维护，
-- 用整份文本覆盖会误删期间自动落盘的封禁条目。名单页只编辑白名单。
local LIST_FILES = { "ipwhitelist", "hostwhitelist", "ruleallowlist" }

local rule_dir = config.RulePath
local log_dir = config.logdir
local ban_reason_path = rule_dir .. "ban_reasons.json"


local function read_ban_reasons()
    local text = util.read_file(ban_reason_path)
    if not text then
        return {}
    end
    local data = json.decode(text)
    return type(data) == "table" and data or {}
end


local function write_ban_reasons(reasons)
    return util.write_file_atomic(ban_reason_path, json.encode(reasons))
end


------------------------------------------------------------------------
-- 响应
------------------------------------------------------------------------

local function send(status, payload)
    ngx.status = status
    ngx.header["Content-Type"] = "application/json; charset=utf-8"
    ngx.header["Cache-Control"] = "no-store"
    ngx.header["X-Content-Type-Options"] = "nosniff"
    ngx.print(json.encode(payload))
    ngx.exit(status)
end


local function ok(payload)
    payload.ok = true
    send(200, payload)
end


local function err(status, message)
    send(status, { ok = false, error = message })
end


------------------------------------------------------------------------
-- CSRF token
------------------------------------------------------------------------

local dict_name = "waf_admin"

local function admin_dict()
    return ngx.shared[dict_name]
end


local counter = 0

local function new_token()
    local dict = admin_dict()
    if not dict then
        return nil, "缺少 lua_shared_dict " .. dict_name .. "，请在 nginx.conf 中声明"
    end

    counter = counter + 1
    local rid = ""
    pcall(function() rid = ngx.var.request_id or "" end)

    local seed = table.concat({
        tostring(ngx.now()), tostring(ngx.worker.pid()), rid,
        tostring(counter), tostring(os.time()),
    }, "|")

    local token = ngx.md5(seed)
    dict:set("tk:" .. token, 1, 3600)
    return token
end


local function check_token(token)
    if type(token) ~= "string" or #token ~= 32 then
        return false
    end
    local dict = admin_dict()
    if not dict then
        return false
    end
    return dict:get("tk:" .. token) ~= nil
end


------------------------------------------------------------------------
-- 写操作的前置校验
------------------------------------------------------------------------

local function same_origin()
    local origin = ngx.var.http_origin
    if not origin or origin == "" then
        -- 没有 Origin 时退而检查 Sec-Fetch-Site（现代浏览器都会带）
        local site = ngx.var.http_sec_fetch_site
        if site and site ~= "same-origin" and site ~= "none" then
            return false, "跨站请求被拒绝"
        end
        return true
    end

    -- 比较 host[:port]。用 $http_host（含端口）而不是 $host（不含端口），
    -- 否则监听非 80/443 端口时合法同源请求会被误判为跨站。
    local origin_host = origin:match("^[A-Za-z][%w+.-]*://([^/]+)")
    local host = ngx.var.http_host
    if not host or host == "" then
        host = ngx.var.host
    end

    if origin_host and host and origin_host:lower() == host:lower() then
        return true
    end

    return false, "Origin 与 Host 不一致，拒绝跨站请求"
end


local function read_json_body()
    local length = tonumber(ngx.var.http_content_length) or 0
    if length > MAX_BODY then
        return nil, "请求体过大"
    end

    ngx.req.read_body()
    local body = ngx.req.get_body_data()
    if not body or body == "" then
        return nil, "请求体为空"
    end
    if #body > MAX_BODY then
        return nil, "请求体过大"
    end

    local decoded, derr = json.decode(body)
    if type(decoded) ~= "table" then
        return nil, "JSON 解析失败: " .. tostring(derr)
    end

    return decoded
end


------------------------------------------------------------------------
-- 读取类操作
------------------------------------------------------------------------

local function action_config()
    local values = {}
    for i = 1, #settings.schema do
        local f = settings.schema[i]
        local v = config[f.key]
        if v == nil and f.default ~= nil then
            v = f.default
        end
        values[f.key] = v
    end

    local auth_configured = type(config.redis_auth) == "string" and config.redis_auth ~= ""

    ok({
        values = values,
        schema = json.array(settings.writable_schema()),
        readonly = {
            RulePath = config.RulePath,
            logdir = config.logdir,
            htmlPath = config.htmlPath,
            upload_dir = config.upload_dir,
        },
        secrets = { redis_auth = auth_configured },
    })
end


local function action_rules()
    local out = {}
    local ids = {}
    for i = 1, #RULE_FILES do
        local name = RULE_FILES[i]
        local text = util.read_file(rule_dir .. name) or ""
        out[name] = text
        ids[name] = {}
        local line_no = 0
        for raw in (text .. "\n"):gmatch("([^\n]*)\n") do
            line_no = line_no + 1
            local line = raw:gsub("\r", ""):gsub("^%s+", ""):gsub("%s+$", "")
            if line ~= "" and line:sub(1, 1) ~= "#" then
                local id = util.hash8(name .. "\n" .. line) .. util.hash8(line .. "\n" .. name)
                ids[name][#ids[name] + 1] = { line = line_no, id = id }
            end
        end
        ids[name] = json.array(ids[name])
    end
    ok({ files = out, ids = ids })
end


local function action_lists()
    local out = {}
    for i = 1, #LIST_FILES do
        local name = LIST_FILES[i]
        out[name] = util.read_file(rule_dir .. name) or ""
    end
    ok({ files = out })
end


local function tail(path, max_bytes)
    local fd = io.open(path, "rb")
    if not fd then
        return nil, "无法读取日志文件"
    end

    local size = fd:seek("end")
    if not size then
        fd:close()
        return nil, "无法读取日志文件"
    end

    local offset = 0
    if size > max_bytes then
        offset = size - max_bytes
    end

    if not fd:seek("set", offset) then
        fd:close()
        return nil, "无法读取日志文件"
    end
    -- 文件可能边读边写，限制本次读取为测量时的大小。
    local data = size == 0 and "" or fd:read(size - offset)
    fd:close()
    if not data then return nil, "无法读取日志文件" end

    if offset > 0 then
        -- 丢掉第一行残片
        local nl = data:find("\n", 1, true)
        if nl then
            data = data:sub(nl + 1)
        else
            data = ""
        end
    end

    return data, nil, offset > 0
end


local function action_logs()
    local limit = math.floor(tonumber(ngx.var.arg_limit) or 200)
    if limit < 1 then limit = 1 end
    if limit > MAX_LOG_LINES then limit = MAX_LOG_LINES end

    -- $arg_q 是原始查询参数。只还原前端那一层编码，保留日志里的字面 + 和 %XX。
    local q = ngx.unescape_uri(ngx.var.arg_q or "")
    q = q:gsub("^%s+", ""):gsub("%s+$", "")

    local data, terr = tail(log_dir .. "/attack.log", MAX_LOG_READ)
    if not data then
        -- 必须显式标成数组：Lua 空表默认编码为 {}，前端拿到对象后调 .forEach 会抛错。
        -- 新部署且尚无拦截记录时 attack.log 还不存在，正好走到这里。
        ok({ lines = json.array({}), note = terr })
        return
    end

    local matched, count = {}, 0
    local needle = q:lower()

    for raw in data:gmatch("[^\n]+") do
        local line = dashboard.redact_line(raw)
        if needle == "" or line:lower():find(needle, 1, true) then
            matched[count % limit + 1] = line
            count = count + 1
        end
    end

    local out = {}
    for i = math.max(0, count - limit), count - 1 do
        out[#out + 1] = matched[i % limit + 1]
    end

    ok({
        lines = json.array(out),
        total = count,
        truncated = count > limit,
    })
end


local function action_banned()
    local items = {}
    local seen = {}
    local reasons = read_ban_reasons()

    local function metadata(ip)
        local meta = reasons[ip]
        if type(meta) ~= "table" then
            return nil, nil
        end
        return meta.reason, meta.scenario
    end

    -- 文件里的持久条目
    local now = ngx.now()
    local lines = util.read_lines(rule_dir .. "ipblacklist")
    for i = 1, #lines do
        local line = lines[i]
        local body = line:match("^(.-)_") or line
        local expire = tonumber(line:match("_(%d+)$"))
        if not expire or expire > now then
            local reason, scenario = metadata(body)
            items[#items + 1] = {
                ip = body,
                expire = expire,
                source = "file",
                reason = reason,
                scenario = scenario,
            }
            seen[body] = true
        end
    end

    -- 共享字典里的条目（自动封禁，尚未落盘的部分）
    local dict = ngx.shared.localipblacklist
    if dict then
        -- 全量枚举只用于管理页面，不能截断，否则封禁列表会少算。
        local keys = dict:get_keys(0)
        for i = 1, #keys do
            local k = keys[i]
            if type(k) == "string" and k:sub(1, 1) ~= "#" and not seen[k] and dict:get(k) then
                local expire = nil
                if dict.ttl then
                    local tok, ttl = pcall(dict.ttl, dict, k)
                    if tok and ttl and ttl > 0 then
                        expire = ngx.now() + ttl
                    end
                end
                local reason, scenario = metadata(k)
                items[#items + 1] = { ip = k, expire = expire, source = "memory",
                                      reason = reason, scenario = scenario }
            end
        end
    end

    table.sort(items, function(a, b) return tostring(a.ip) < tostring(b.ip) end)
    ok({ items = json.array(items) })
end


------------------------------------------------------------------------
-- 数据看板
------------------------------------------------------------------------

local DASH_WINDOWS = {
    ["1h"]  = { hours = 1,   step = 300,   unit = "minute" },
    ["24h"] = { hours = 24,  step = 3600,  unit = "hour" },
    ["7d"]  = { hours = 168, step = 3600,  unit = "hour" },
    ["30d"] = { hours = 720, step = 86400, unit = "day" },
}


local function action_dashboard()
    local name = ngx.var.arg_window or "24h"
    if not DASH_WINDOWS[name] then name = "24h" end
    local spec = DASH_WINDOWS[name]
    local now = ngx.time()
    local slots = spec.hours * 12
    local buckets = statsmod.series(slots, now, math.floor(spec.step / 300))
    local available = #buckets > 0
    local since = statsmod.since()
    local from = available and buckets[1].t or (now - spec.hours * 3600)
    local req_total, blocked_total = 0, 0
    for i = 1, spec.hours * 3600 / spec.step do
        local bucket = buckets[i] or { t = from + (i - 1) * spec.step, total = 0, blocked = 0 }
        bucket.n = bucket.blocked
        buckets[i] = bucket
        req_total = req_total + bucket.total
        blocked_total = blocked_total + bucket.blocked
    end

    local sample, cached = dashboard.summary(log_dir .. "/attack.log", name, from, now, tail)

    -- WAF 运行状态。core 未初始化时降级，不影响看板本身。
    local waf = { enabled = false, ready = false }
    local sok, stats = pcall(function()
        return require("lib.core").stats()
    end)
    if sok and type(stats) == "table" then
        waf.enabled = stats.enabled and true or false
        waf.ready = stats.ready and true or false
        waf.redirect = stats.redirect
        waf.attacklog = stats.attacklog
        waf.degraded = stats.degraded and true or false
        waf.degraded_reason = stats.degraded_reason
        waf.error = stats.error
        waf.failure_mode = stats.failure_mode
        waf.failures = stats.failures
        waf.rule_exceptions = stats.rule_exceptions
        waf.rules = stats.rules
        waf.regex = stats.regex
        waf.local_entries = stats.local_entries
        waf.rdb_entries = stats.rdb_entries
        waf.rdb_entries_partial = stats.rdb_entries_partial
        waf.redis_enabled = stats.redis_enabled
        waf.redis_last_success = stats.redis_last_success
        waf.redis_sync_errors = stats.redis_sync_errors
        waf.redis_sync_failed = stats.redis_last_error ~= nil
        waf.redis_last_error = stats.redis_last_error
        waf.dicts = stats.dicts
        waf.log = stats.log
    else
        stats = {}
    end

    local rules_total = 0
    if waf.rules then
        rules_total = (waf.rules.url or 0) + (waf.rules.args or 0)
            + (waf.rules.ua or 0) + (waf.rules.cookie or 0)
    end

    ok({
        window = name,
        unit = spec.unit,
        step = spec.step,
        now = now,
        from = from,
        log = {
            available = sample.available,
            scanned = sample.scanned,
            bytes = sample.bytes,
            truncated = sample.truncated,
            sampled_at = sample.sampled_at,
            cached = cached,
            cache_seconds = sample.cache_seconds,
        },
        waf = waf,
        rules_total = rules_total,
        banned = stats.banned_count,
        banned_count_at = stats.banned_count_at,
        banned_count_approximate = stats.banned_count_approximate,
        banned_count_partial = stats.banned_count_partial,
        totals = sample.totals,
        traffic = {
            available = available,
            requests = req_total,
            blocked = blocked_total,
            block_rate = req_total > 0 and (blocked_total / req_total) or 0,
            -- since 是快照保留的统计起点，用于标明当前窗口的数据覆盖范围
            since = since,
            -- 攻击日志条数（按窗口过滤），和上面的统计并列展示
            log_attacks = sample.totals.attacks,
        },
        coverage = {
            -- attack.log 里能读到的最早事件；早于这个时间的窗口数据必然偏少
            log_oldest = sample.oldest,
            log_scanned = sample.scanned,
            stats_since = since,
        },
        buckets = json.array(buckets),
        top_ips = sample.top_ips,
        top_rules = sample.top_rules,
        top_urls = sample.top_urls,
    })
end


------------------------------------------------------------------------
-- 写入类操作
------------------------------------------------------------------------

local function save_settings(values)
    if type(values) ~= "table" then
        return nil, "values 必须是对象"
    end

    -- 以当前生效值为基线，支持部分提交
    local baseline = {}
    for i = 1, #settings.schema do
        local f = settings.schema[i]
        if f.type ~= "path" then
            baseline[f.key] = config[f.key]
        end
    end

    local changed = {}
    for key, value in pairs(values) do
        local normalized, verr = settings.normalize(key, value)
        if normalized == nil then
            return nil, verr
        end
        baseline[key] = normalized
        changed[#changed + 1] = key
    end

    if #changed == 0 then
        return nil, "没有需要保存的配置项"
    end

    local wok, werr = settings.save(rule_dir .. "settings.conf", baseline)
    if not wok then
        return nil, "写入失败: " .. tostring(werr)
    end

    return true, #changed
end


local function validate_rule_text(content)
    if type(content) ~= "string" then
        return nil, "content 必须是字符串"
    end
    if #content > MAX_RULE_BYTES then
        return nil, "内容过大"
    end

    local count = 0
    local line_no = 0
    for raw in (content .. "\n"):gmatch("([^\n]*)\n") do
        line_no = line_no + 1
        local line = raw:gsub("\r", ""):gsub("^%s+", ""):gsub("%s+$", "")
        if line ~= "" and line:sub(1, 1) ~= "#" then
            count = count + 1
            local okk, perr = rulemod.validate(line)
            if not okk then
                return nil, "第 " .. line_no .. " 行正则非法: " .. tostring(perr)
            end
        end
    end

    if count == 0 then
        return nil, "规则内容为空（至少需要一条规则）"
    end
    if count > 5000 then
        return nil, "规则条数过多"
    end

    return true, count
end


local function save_rule(name, content)
    local allowed = false
    for i = 1, #RULE_FILES do
        if RULE_FILES[i] == name then
            allowed = true
            break
        end
    end
    if not allowed then
        return nil, "不允许的规则文件: " .. tostring(name)
    end

    local vok, verr = validate_rule_text(content)
    if not vok then
        return nil, verr
    end

    local wok, werr = util.write_file_atomic(rule_dir .. name, content)
    if not wok then
        return nil, "写入失败: " .. tostring(werr)
    end

    return true
end


local function validate_list_text(name, content)
    if type(content) ~= "string" then
        return nil, "content 必须是字符串"
    end
    if #content > MAX_RULE_BYTES then
        return nil, "内容过大"
    end

    local count = 0
    local line_no = 0
    for raw in (content .. "\n"):gmatch("([^\n]*)\n") do
        line_no = line_no + 1
        local line = raw:gsub("\r", ""):gsub("^%s+", ""):gsub("%s+$", "")
        if line ~= "" and line:sub(1, 1) ~= "#" then
            count = count + 1
            if count > 10000 then
                return nil, "条目过多"
            end

            if name == "ipwhitelist" then
                if not ipmod.parse_entry(line) then
                    return nil, "第 " .. line_no .. " 行不是合法 IP / 网段 / 区间: " .. line
                end
            elseif name == "hostwhitelist" then
                local okk, perr = rulemod.validate(line)
                if not okk then
                    return nil, "第 " .. line_no .. " 行正则非法: " .. tostring(perr)
                end
            elseif name == "ruleallowlist" then
                local entry, perr = policy.parse_line(line)
                if not entry then
                    return nil, "第 " .. line_no .. " 行例外非法: " .. tostring(perr)
                end
            end
        end
    end

    return true, count
end


local function save_list(name, content)
    local allowed = false
    for i = 1, #LIST_FILES do
        if LIST_FILES[i] == name then
            allowed = true
            break
        end
    end
    if not allowed then
        return nil, "不允许的名单文件: " .. tostring(name)
    end

    local vok, verr = validate_list_text(name, content)
    if not vok then
        return nil, verr
    end

    local wok, werr = util.write_file_atomic(rule_dir .. name, content)
    if not wok then
        return nil, "写入失败: " .. tostring(werr)
    end

    return true
end


local function save_file_batch(kind, files)
    if type(files) ~= "table" then
        return nil, "files 必须是对象"
    end

    local allowed = kind == "rules" and RULE_FILES or LIST_FILES
    local validate = validate_list_text
    if kind == "rules" then
        validate = function(name, content)
            return validate_rule_text(content)
        end
    end
    local allowed_map = {}
    for i = 1, #allowed do
        allowed_map[allowed[i]] = true
    end

    local entries = {}
    local backups = {}
    for name, content in pairs(files) do
        if not allowed_map[name] then
            return nil, "不允许的文件: " .. tostring(name)
        end
        local vok, verr = validate(name, content)
        if not vok then
            return nil, tostring(name) .. ": " .. tostring(verr)
        end
        local backup, berr = util.read_file(rule_dir .. name)
        if backup == nil then
            return nil, "无法备份原文件 " .. tostring(name) .. ": " .. tostring(berr)
        end
        entries[#entries + 1] = { name = name, content = content }
        backups[name] = backup
    end
    if #entries == 0 then
        return nil, "没有需要保存的文件"
    end

    table.sort(entries, function(a, b) return a.name < b.name end)
    local written = {}
    for i = 1, #entries do
        local entry = entries[i]
        local wok, werr = util.write_file_atomic(rule_dir .. entry.name, entry.content)
        if not wok then
            local rollback_failed = false
            for j = 1, #written do
                local name = written[j]
                local old = backups[name]
                local rok
                if old ~= nil then
                    rok = util.write_file_atomic(rule_dir .. name, old)
                else
                    rok = os.remove(rule_dir .. name)
                end
                if not rok then
                    rollback_failed = true
                end
            end
            return nil, "写入失败: " .. tostring(werr)
                .. (rollback_failed and "；部分文件回滚失败，请立即检查" or "；已回滚本次修改")
        end
        written[#written + 1] = entry.name
    end

    local names = {}
    for i = 1, #entries do
        names[i] = entries[i].name
    end
    return true, table.concat(names, ",")
end


--- 手工添加封禁条目。单 IP 立即写共享字典生效；网段/区间写入文件，
--- 由 worker 0 在下一个检查周期内并入匹配器（也可 reload 立即生效）。
local function add_ban(ip, ttl, reason, scenario)
    if type(ip) ~= "string" or ip == "" then
        return nil, "IP 不能为空"
    end

    local entry = ipmod.parse_entry(ip)
    if not entry then
        return nil, "非法 IP / 网段 / 区间: " .. ip
    end

    ttl = tonumber(ttl)
    if ttl ~= nil and (ttl < 1 or ttl > 31536000) then
        return nil, "ttl 必须是 1..31536000 秒"
    end

    reason = reason or "管理台手动封禁"
    if type(reason) ~= "string" or #reason > 500 or reason:find("[%c]") then
        return nil, "封禁原因必须是 500 字节以内的单行文本"
    end
    if scenario ~= nil and (type(scenario) ~= "string" or #scenario > 128 or scenario:find("[%c]")) then
        return nil, "场景名称不合法"
    end

    local path = rule_dir .. "ipblacklist"
    return util.with_file_lock(path .. ".lock", function()
        local text, err, errno = util.read_file(path)
        if not text and errno ~= 2 then return nil, "读取黑名单失败: " .. tostring(err) end
        text = text or ""
        local replacement = entry.raw
        if ttl then
            replacement = replacement .. "_" .. string.format("%.0f", ngx.now() + ttl)
        end

        local kept = {}
        local exists = false
        for line in (text .. "\n"):gmatch("([^\n]*)\n") do
            local raw = line:gsub("\r", "")
            local body = raw:match("^(.-)_") or raw
            if body == entry.raw then
                exists = true
                kept[#kept + 1] = replacement
            elseif raw ~= "" then
                kept[#kept + 1] = raw
            end
        end
        if not exists then
            kept[#kept + 1] = replacement
        end

        local wok, werr = util.write_file_atomic(path, table.concat(kept, "\n") .. "\n")
        if not wok then
            return nil, "写入失败: " .. tostring(werr)
        end

        local dict = ngx.shared.localipblacklist
        if dict then
            if entry.kind == "ip" or entry.kind == "ip6" then
                dict:set(entry.raw, 1, ttl or 0)
            end
            blacklist.mark_updated()
        end

        local reasons = read_ban_reasons()
        reasons[entry.raw] = {
            reason = reason,
            scenario = scenario,
            updated = ngx.now(),
        }
        local rok, rerr = write_ban_reasons(reasons)
        if not rok then
            ngx.log(ngx.ERR, "ngx-lua-waf: write ban reasons failed: ", tostring(rerr))
        end

        return true
    end)
end


local function unban(ip)
    local entry = type(ip) == "string" and ipmod.parse_entry(ip) or nil
    if not entry then
        return nil, "非法 IP"
    end
    ip = entry.raw

    local path = rule_dir .. "ipblacklist"
    return util.with_file_lock(path .. ".lock", function()
        local dict = ngx.shared.localipblacklist
        local pending = ngx.shared.waf_pending

        local text, err, errno = util.read_file(path)
        if not text and errno ~= 2 then return nil, "读取黑名单失败: " .. tostring(err) end
        text = text or ""
        local kept = {}
        local removed = 0
        for line in (text .. "\n"):gmatch("([^\n]*)\n") do
            local raw = line:gsub("\r", "")
            local body = raw:match("^(.-)_") or raw
            if body == ip then
                removed = removed + 1
            elseif raw ~= "" then
                kept[#kept + 1] = raw
            end
        end

        if removed > 0 then
            local content = table.concat(kept, "\n")
            if #kept > 0 then
                content = content .. "\n"
            end
            local wok, werr = util.write_file_atomic(path, content)
            if not wok then
                return nil, "解封失败，黑名单文件未修改: " .. tostring(werr)
            end
        end

        -- 文件更新成功后才清理当前封禁和待处理记录。
        if dict then
            dict:delete(ip)
            blacklist.mark_updated()
        end
        if pending then pending:delete("#c:" .. ip) end
        blacklist.cancel_pending(ip)

        local reasons = read_ban_reasons()
        if reasons[ip] ~= nil then
            reasons[ip] = nil
            local rok, rerr = write_ban_reasons(reasons)
            if not rok then
                ngx.log(ngx.ERR, "ngx-lua-waf: update ban reasons failed: ", tostring(rerr))
            end
        end
        return true, removed
    end)
end


------------------------------------------------------------------------
-- 规则模拟器 / 审计日志
------------------------------------------------------------------------

local SIM_FIELDS = { url = true, args = true, cookie = true, ["user-agent"] = true, host = true }


--- 对一条输入逐个规则跑一遍，告诉管理员命中了哪几条（用于排误杀/验证规则）。
local function simulate(payload)
    local field = payload.field
    if type(field) ~= "string" or not SIM_FIELDS[field] then
        return nil, "不支持的字段: " .. tostring(field)
    end

    local subject = payload.subject
    if type(subject) ~= "string" or subject == "" then
        return nil, "subject 不能为空"
    end
    if #subject > 8192 then
        return nil, "subject 过长（上限 8192 字节）"
    end

    local core = require "lib.core"
    local sets = core.rule_sets()
    local obj = sets[field]
    if not obj then
        return nil, "该字段没有加载规则"
    end

    local hits = {}
    for i = 1, obj.total do
        local ok, from, _, rerr = pcall(ngx.re.find, subject, obj.list[i], "ijso")
        if not ok then
            return nil, "规则 " .. tostring(obj.ids[i] or ("#" .. i)) .. " 执行失败: " .. tostring(from)
        end
        if rerr then
            return nil, "规则 " .. tostring(obj.ids[i] or ("#" .. i)) .. " 执行失败: " .. tostring(rerr)
        end
        if from then
            hits[#hits + 1] = { index = i, id = obj.ids[i], rule = obj.list[i] }
        end
    end

    return {
        field = field,
        total_rules = obj.total,
        hit = #hits > 0,
        hits = json.array(hits),
    }
end


--- 管理端写操作审计：谁、从哪、改了什么。
local function audit(action, detail)
    local line = table.concat({
        os.date("%Y-%m-%d %H:%M:%S"),
        ngx.var.remote_addr or "-",
        ngx.var.remote_user or "-",
        action,
        util.sanitize_log(detail or "", 300),
    }, "\t") .. "\n"

    local ok, err = util.append_file(log_dir .. "/admin.log", line)
    if not ok then
        ngx.log(ngx.ERR, "ngx-lua-waf: write admin.log failed: ", tostring(err))
    end
end


------------------------------------------------------------------------
-- 路由
------------------------------------------------------------------------

local function handle_read(action)
    if action == "token" then
        local token, terr = new_token()
        if not token then
            err(500, terr)
            return
        end
        ok({ token = token })
    elseif action == "config" then
        action_config()
    elseif action == "rules" then
        action_rules()
    elseif action == "lists" then
        action_lists()
    elseif action == "logs" then
        action_logs()
    elseif action == "banned" then
        action_banned()
    elseif action == "dashboard" then
        action_dashboard()
    else
        err(400, "未知 action: " .. tostring(action))
    end
end


local function handle_write(method)
    if method ~= "POST" then
        err(405, "写操作必须使用 POST")
        return
    end

    local ctype = ngx.var.http_content_type or ""
    if not ctype:lower():match("^%s*application/json") then
        err(415, "Content-Type 必须是 application/json")
        return
    end

    local origin_ok, origin_err = same_origin()
    if not origin_ok then
        err(403, origin_err)
        return
    end

    local payload, perr = read_json_body()
    if not payload then
        err(400, perr)
        return
    end

    if not check_token(payload.token) then
        err(403, "CSRF token 无效或已过期，请刷新页面")
        return
    end

    local action = payload.action

    if action == "settings" then
        local sok, serr = save_settings(payload.values)
        if not sok then
            err(400, serr)
            return
        end
        audit("settings", "changed=" .. tostring(serr))
        ok({ message = "已保存。修改需执行 nginx -s reload 后生效。", changed = serr })

    elseif action == "rules" then
        local rok, rerr = save_rule(payload.name, payload.content)
        if not rok then
            err(400, rerr)
            return
        end
        audit("rules", payload.name)
        ok({ message = "规则已保存。执行 nginx -s reload 后生效。" })

    elseif action == "lists" then
        local lok, lerr = save_list(payload.name, payload.content)
        if not lok then
            err(400, lerr)
            return
        end
        audit("lists", payload.name)
        ok({ message = "名单已保存。执行 nginx -s reload 后生效（解封操作立即生效）。" })

    elseif action == "rules_batch" or action == "lists_batch" then
        local kind = action == "rules_batch" and "rules" or "lists"
        local bok, detail = save_file_batch(kind, payload.files)
        if not bok then
            err(400, detail)
            return
        end
        audit(kind .. "_batch", detail)
        ok({ message = "已全部保存。执行 nginx -s reload 后生效。" })

    elseif action == "unban" then
        local uok, uerr = unban(payload.ip)
        if not uok then
            err(400, uerr)
            return
        end
        audit("unban", payload.ip)
        ok({ message = "已解封 " .. payload.ip, removed = uerr })

    elseif action == "simulate" then
        local result, serr = simulate(payload)
        if not result then
            err(400, serr)
            return
        end
        ok(result)

    elseif action == "ban" then
        local bok, berr = add_ban(payload.ip, payload.ttl, payload.reason, payload.scenario)
        if not bok then
            err(400, berr)
            return
        end
        audit("ban", payload.ip .. (payload.ttl and (" ttl=" .. tostring(payload.ttl)) or ""))
        ok({ message = "已封禁 " .. payload.ip })

    else
        err(400, "未知 action: " .. tostring(action))
    end
end


local function main()
    local method = ngx.req.get_method()

    if method == "GET" then
        handle_read(ngx.var.arg_action)
    elseif method == "POST" then
        handle_write(method)
    else
        ngx.header["Allow"] = "GET, POST"
        err(405, "只支持 GET / POST")
    end
end


local okk, run_err = pcall(main)

if not okk then
    ngx.log(ngx.ERR, "ngx-lua-waf admin api error: ", tostring(run_err))
    ngx.status = 500
    ngx.header["Content-Type"] = "application/json; charset=utf-8"
    ngx.print(json.encode({ ok = false, error = "服务端错误: " .. tostring(run_err) }))
    ngx.exit(500)
end
