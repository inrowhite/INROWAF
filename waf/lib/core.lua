-- lib/core.lua
-- WAF 主体：配置装配、来源 IP 还原、白/黑名单、CC 限速、规则匹配、拦截响应。
--
-- 规则编译发生在 init_by_lua 阶段，编译结果随 fork 的写时复制被所有 worker 共享；
-- 每个请求由 waf.lua 调用 core.exec()。

local util = require "lib.util"
local ipmod = require "lib.ip"
local rules = require "lib.rules"
local logmod = require "lib.log"
local blacklist = require "lib.blacklist"
local body = require "lib.body"
local statsmod = require "lib.stats"
local policy = require "lib.policy"
local failure = require "lib.failure"

local _M = {}

local DEFAULT_HTML = [[<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>403 Forbidden</title></head>
<body style="font-family:sans-serif;text-align:center;padding-top:80px">
<h1>403 Forbidden</h1>
<p>您的请求存在安全风险，已被站点防护系统拦截。</p>
</body></html>]]

local MAX_HTML_SIZE = 65536

local cfg
local raw
local opts = {}
local url_rules, args_rules, ua_rules, cookie_rules
local rule_policy
local ip_white_exact, ip_white_broad, host_white
local proxy_white
local block_html
local urllimit, iplimit
local enabled = false
local ready = false
local init_err = nil
local degraded = false
local degraded_reason = nil


------------------------------------------------------------------------
-- 请求上下文缓存（每个请求只读一次 ngx.var）
------------------------------------------------------------------------

local function reqctx(ctx)
    local c = ctx.waf_req
    if not c then
        c = {
            uri = ngx.var.request_uri or "",
            path = ngx.var.uri or "",
            args = ngx.var.args,
            -- 注意：白名单必须用 $server_name（nginx 匹配到的 server 块），
            -- 不能用 $host —— $host 来自 Host 头，可被伪造后绕过全部检测。
            host = ngx.var.server_name or "",
            ua = ngx.var.http_user_agent,
            cookie = ngx.var.http_cookie,
        }
        ctx.waf_req = c
    end
    return c
end


-- 字段集合固定。回调只保留字段名，在真正命中规则后读取当前请求的路径。
local policy_checks = {}
for _, field in ipairs({"url", "args", "cookie", "user-agent", "header", "post-body"}) do
    policy_checks[field] = function(_, rule_id)
        return policy.allows(rule_policy, rule_id, field, reqctx(ngx.ctx).path)
    end
end

local function match_rules(field, obj, subject)
    local check = rule_policy and rule_policy.total > 0 and policy_checks[field] or nil
    local hit, rule, id = rules.match(obj, subject, check)
    if hit and id then
        rule = "[" .. id .. "] " .. rule
    end
    return hit, rule, id
end


------------------------------------------------------------------------
-- 共享字典自增（兼容不带 init/TTL 的旧版 ngx_http_lua）
------------------------------------------------------------------------

local function dict_incr(dict, key, ttl)
    local n = dict:incr(key, 1, 0, ttl)
    if n ~= nil then
        return n
    end

    -- 兼容旧版本/遗留的无 TTL key：先自增，再补上过期时间，避免永久驻留。
    n = dict:incr(key, 1)
    if n then
        if dict.expire then
            pcall(dict.expire, dict, key, ttl)
        end
        return n
    end

    dict:set(key, 1, ttl)
    return 1
end


--- 滑动窗口近似计数：当前窗口全量 + 上一窗口按剩余比例折算。
-- 固定窗口在边界处会允许接近 2 倍阈值，这里把上一窗口的尾部分量算进来。
local function sliding_count(dict, key, window, now)
    local slot = math.floor(now / window)
    local cur = dict_incr(dict, key .. ":" .. slot, window * 2)
    local prev = dict:get(key .. ":" .. (slot - 1)) or 0
    local frac = (now - slot * window) / window
    return cur + prev * (1 - frac)
end


------------------------------------------------------------------------
-- 来源 IP
------------------------------------------------------------------------

local function pick_from_xff(value)
    if type(value) ~= "string" or value == "" then
        return nil
    end

    local parts = util.split(value, ",")

    -- 从右往左跳过可信代理，第一个不可信的地址才是真实客户端。
    -- 从左边取会让客户端自己塞一个 X-Forwarded-For 就冒充任意 IP。
    local hops = 0
    for i = #parts, 1, -1 do
        local candidate = util.trim(parts[i])
        if candidate and candidate ~= "" then
            if not proxy_white or not ipmod.matcher_match(proxy_white, candidate) then
                return candidate
            end
        end
        hops = hops + 1
        if hops >= 8 then
            break
        end
    end

    return nil
end


local function client_ip(ctx)
    local cached = ctx.waf_client_ip
    if cached then
        return cached
    end

    local peer = ngx.var.remote_addr or "unknown"
    local ip = peer

    if proxy_white and peer ~= "unknown" and ipmod.matcher_match(proxy_white, peer) then
        local real = ngx.var.http_x_real_ip
        if real and ipmod.is_ip(real) then
            ip = real
        else
            local xff = pick_from_xff(ngx.var.http_x_forwarded_for)
            if xff and ipmod.is_ip(xff) then
                ip = xff
            end
        end
    end

    ctx.waf_client_ip = ip
    return ip
end


function _M.client_ip()
    return client_ip(ngx.ctx)
end


------------------------------------------------------------------------
-- 拦截与日志
------------------------------------------------------------------------

--- 命中拦截。
local function block(ip, method, target, tag, status)
    if not ip then
        ip = _M.client_ip()
    end

    if opts.attacklog then
        logmod.attack(ip, method, target, tag)
    end

    if not opts.redirect then
        return
    end

    statsmod.block(tag)
    blacklist.register_attack(ip)

    status = status or cfg.block_status

    pcall(function() ngx.var.waf_blocked = "1" end)
    local ok, err = pcall(function()
        ngx.status = status
        if status ~= 444 then
            ngx.header.content_type = "text/html; charset=utf-8"
            ngx.print(block_html)
        end
        ngx.exit(status)
    end)

    if not ok then
        logmod.error("block response failed: " .. tostring(err))
    end
end

_M.block = block


------------------------------------------------------------------------
-- 各类检测
------------------------------------------------------------------------

--- 白/黑名单。返回 true 表示已由名单裁决，无需继续检测。
local function check_lists(ctx, ip, ip_int)
    if ip_white_exact and ipmod.matcher_match(ip_white_exact, ip, ip_int) then
        return true
    end

    if host_white and host_white.total > 0 then
        local hit = rules.match(host_white, reqctx(ctx).host)
        if hit then
            return true
        end
    end

    local blocked, source, entry = blacklist.lookup(ip, ip_int)
    if blocked then
        block(ip, "BLACK", reqctx(ctx).uri, source .. " blacklist " .. tostring(entry))
        return true
    end

    if ip_white_broad and ipmod.matcher_match(ip_white_broad, ip, ip_int) then
        return true
    end

    return false
end


local function check_scanners(ctx)
    if ngx.var.http_acunetix_aspect or ngx.var.http_x_scan_memo then
        block(nil, "SCAN", reqctx(ctx).uri, "scanner header", cfg.scanner_status)
        return true
    end
    return false
end


local function check_cc(ip, req)
    if not opts.cc then
        return false
    end

    local uri = req.uri
    if not uri or uri == "" then
        return false
    end

    local now = ngx.now()

    -- 用 crc32 压缩键长。旧版把整个 request_uri 做 base64 再拼接，
    -- 在 10M 的共享字典里很快吃光内存并触发 forcible eviction。
    local token = "u:" .. ip .. ":" .. ngx.crc32_long(uri)

    local n = sliding_count(urllimit, token, opts.cc_url_seconds, now)
    if n and n > opts.cc_url_count then
        block(ip, "CCDeny", uri, "urlCCDeny", cfg.cc_status)
        return true
    end

    n = sliding_count(iplimit, "i:" .. ip, opts.cc_ip_seconds, now)
    if n and n > opts.cc_ip_count then
        block(ip, "CCDeny", uri, "ipCCDeny", cfg.cc_status)
        return true
    end

    return false
end


local function match_header_value(value, field)
    local hit, rule = match_rules(field, args_rules, value)
    if hit then
        return true, rule
    end

    local chain = util.decode_chain(value, 8)
    for i = 1, #chain do
        hit, rule = match_rules(field, args_rules, chain[i])
        if hit then
            return true, rule
        end
    end
    return false, nil
end


local function check_ua(req)
    local ua = req.ua
    if not ua or ua == "" then
        return false
    end

    local hit, rule = match_rules("user-agent", ua_rules, ua)
    if hit then
        block(nil, "UA", req.uri, rule)
        return true
    end

    if opts.header then
        hit, rule = match_header_value(ua, "user-agent")
        if hit then
            block(nil, "UA", req.uri, rule)
            return true
        end
    end

    return false
end


local HEADER_FIELDS = {
    { var = "http_referer", name = "Referer" },
    { var = "http_origin", name = "Origin" },
    { var = "http_x_requested_with", name = "X-Requested-With" },
    { var = "http_x_api_key", name = "X-Api-Key" },
    { var = "http_x_forwarded_host", name = "X-Forwarded-Host" },
    { var = "http_x_forwarded_for", name = "X-Forwarded-For" },
    { var = "http_x_real_ip", name = "X-Real-IP" },
}

local function check_headers(req)
    if not opts.header then
        return false
    end

    for i = 1, #HEADER_FIELDS do
        local field = HEADER_FIELDS[i]
        local value = ngx.var[field.var]
        if value and value ~= "" then
            local hit, rule = match_header_value(value, "header")
            if hit then
                -- 日志只写头名称与规则，避免泄漏 X-Api-Key 等敏感头值。
                block(nil, "HEADER", req.uri, "header " .. field.name .. ": " .. rule)
                return true
            end
        end
    end
    return false
end


local function check_url(req)
    if not opts.url_deny then
        return false
    end

    local uri = req.uri
    local hit, rule = match_rules("url", url_rules, uri)
    if hit then
        block(nil, "GET", uri, rule)
        return true
    end

    -- 多重 URL 编码（%252e%252e%252f）不能只解一次
    local chain = util.decode_chain(uri, 8)
    for i = 1, #chain do
        hit, rule = match_rules("url", url_rules, chain[i])
        if hit then
            block(nil, "GET", uri, rule)
            return true
        end
    end

    return false
end


local function check_args(req)
    local qs = req.args
    if not qs or qs == "" then
        return false
    end

    -- 整段 query string 只跑一次合并正则，替代旧版 规则数 x 参数数 次
    -- ngx.re.match + 每次都 unescape 的写法。
    local hit, rule = match_rules("args", args_rules, qs)
    if hit then
        block(nil, "GET", req.uri, rule)
        return true
    end

    local chain = util.form_decode_chain(qs, 8)
    for i = 1, #chain do
        hit, rule = match_rules("args", args_rules, chain[i])
        if hit then
            block(nil, "GET", req.uri, rule)
            return true
        end
    end

    return false
end


local function check_cookie(req)
    if not opts.cookie then
        return false
    end

    local ck = req.cookie
    if not ck or ck == "" then
        return false
    end

    local hit, rule = match_rules("cookie", cookie_rules, ck)
    if hit then
        block(nil, "Cookie", req.uri, rule)
        return true
    end

    local chain = util.decode_chain(ck, 8)
    for i = 1, #chain do
        hit, rule = match_rules("cookie", cookie_rules, chain[i])
        if hit then
            block(nil, "Cookie", req.uri, rule)
            return true
        end
    end

    return false
end


local function check_body(req)
    if not opts.post then
        return false
    end

    local hit, rule, kind = body.check()
    if hit then
        block(nil, ngx.req.get_method(), req.uri, (kind or "post") .. ": " .. rule)
        return true
    end

    return false
end


------------------------------------------------------------------------
-- 请求入口
------------------------------------------------------------------------

-- 受保护的回调只创建一次。ngx.ctx 每次读取都要查询当前请求，仅在本次调用内复用。
local function skip_all_value()
    return ngx.var.waf_skip_all
end


local function inspect()
    local ctx = ngx.ctx
    local ip = client_ip(ctx)
    local ip_int = ipmod.v4_to_int(ip)

    -- 一次客户端请求只计一次：nginx 的 index 指令会触发内部 redirect
    -- （/ -> /index.html），access 阶段会再跑一遍。实测 ngx.ctx 在内部
    -- redirect 之间不会保留（request_id 也会变），所以用 ngx.req.is_internal()
    -- 排除内部请求/子请求，再保留 ctx 标记做双保险。
    local iok, internal = pcall(ngx.req.is_internal)
    if (not iok or not internal) and not ctx.waf_counted then
        ctx.waf_counted = true
        statsmod.hit()
    end

    if check_lists(ctx, ip, ip_int) then
        return
    end
    if check_scanners(ctx) then
        return
    end
    local req = reqctx(ctx)
    if check_cc(ip, req) then
        return
    end
    if check_ua(req) then
        return
    end
    if check_headers(req) then
        return
    end
    if check_url(req) then
        return
    end
    if check_args(req) then
        return
    end
    if check_cookie(req) then
        return
    end
    check_body(req)
end


function _M.exec()
    if not enabled then
        return
    end
    if not ready then
        failure.handle("not_ready", init_err or "WAF is not ready")
        return
    end

    -- 管理控制台等 location 设置 $waf_skip_all=1，完全跳过 WAF。
    -- 否则保存含 "select.+" 的规则、或按关键字检索攻击日志时，
    -- 会被 WAF 自己的规则拦掉。这些 location 的鉴权由 nginx 的
    -- auth_basic + allow/deny 负责。
    local skip_ok, skip_all = pcall(skip_all_value)
    if skip_ok and skip_all == "1" then
        return
    end

    local ok, err = pcall(inspect)

    if not ok then
        failure.handle("exec", err)
    end
end


_M.handle_failure = failure.handle


------------------------------------------------------------------------
-- 初始化
------------------------------------------------------------------------

--- 白名单按"精确"和"网段"拆成两个匹配器：
--- 精确命中直接放行（优先级最高），网段命中则在黑名单之后才放行，
--- 这样"黑名单里有 A 段、A 段中的 B 单独列入白名单"时 B 可以被放行。
local function split_ip_whitelist(name)
    local lines = util.read_lines(cfg.rulepath .. name)
    local exact, broad = {}, {}

    for i = 1, #lines do
        local entry = ipmod.parse_entry(lines[i])
        if entry then
            if entry.kind == "ip" or entry.kind == "ip6"
                or (entry.kind == "cidr" and entry.bits == 32)
                or (entry.kind == "cidr6" and entry.bits == 128) then
                exact[#exact + 1] = lines[i]
            else
                broad[#broad + 1] = lines[i]
            end
        end
    end

    return ipmod.build(exact), ipmod.build(broad)
end


--- 可读的空文件可用于明确清空某组规则，读失败、部分编译失败和合并失败均告警。
local function compile_rules(name)
    local lines, read_err = rules.load(cfg.rulepath, name)
    local obj = rules.compile(lines, name)

    if read_err or #obj.rejected > 0 or (#lines > 0 and not obj.joined) then
        degraded = true
        if not degraded_reason then
            degraded_reason = "规则文件 " .. name .. (read_err and " 无法读取"
                or (" 有效 " .. obj.total .. "/" .. #lines .. " 条"
                .. (not obj.joined and "，合并正则不可用" or "")))
        end
        ngx.log(ngx.ERR, "ngx-lua-waf: degraded: ", degraded_reason)
    end

    return obj
end


function _M.init(config)
    ready, init_err, degraded, degraded_reason = false, nil, false, nil
    raw = config
    enabled = config.WafEnable ~= "off"
    failure.init(config.FailureMode)

    local ok, err = pcall(function()
        cfg = {
            rulepath = config.RulePath,
            logdir = config.logdir,
            block_status = tonumber(config.BlockStatus) or 403,
            cc_status = tonumber(config.CCBlockStatus) or 503,
            scanner_status = tonumber(config.ScannerBlockStatus) or 444,
        }

        opts = {
            attacklog = config.attacklog == "on",
            url_deny = config.UrlDeny == "on",
            cookie = config.CookieMatch == "on",
            header = config.HeaderMatch == "on",
            cc = config.CCDeny == "on",
            redirect = config.Redirect == "on",
            post = config.postMatch == "on",
        }
        enabled = config.WafEnable ~= "off"

        local count, seconds = util.parse_rate(config.urlCCrate, 100, 60)
        opts.cc_url_count, opts.cc_url_seconds = count, seconds

        count, seconds = util.parse_rate(config.ipCCrate, 500, 60)
        opts.cc_ip_count, opts.cc_ip_seconds = count, seconds

        local black_count, black_window = util.parse_rate(config.ipBlackrate, 10, 60)

        urllimit = ngx.shared.urllimit
        iplimit = ngx.shared.iplimit
        if not urllimit or not iplimit then
            error("缺少 lua_shared_dict：需要 urllimit 与 iplimit")
        end

        url_rules = compile_rules("url")
        args_rules = compile_rules("args")
        ua_rules = compile_rules("user-agent")
        cookie_rules = compile_rules("cookie")

        ip_white_exact, ip_white_broad = split_ip_whitelist("ipwhitelist")
        host_white = rules.compile(rules.load(cfg.rulepath, "hostwhitelist"), "host")
        rule_policy = policy.compile(util.read_lines(cfg.rulepath .. "ruleallowlist"))
        for i = 1, #rule_policy.rejected do
            ngx.log(ngx.WARN, "ngx-lua-waf: rule exception rejected: ", rule_policy.rejected[i])
        end

        statsmod.init({ logdir = cfg.logdir })

        if type(config.trusted_proxies) == "string" and config.trusted_proxies ~= "" then
            -- 允许逗号或换行分隔
            local normalized = config.trusted_proxies:gsub("[\r\n]+", ",")
            local items = util.split(normalized, ",")
            local cleaned = {}
            for i = 1, #items do
                local v = util.trim(items[i])
                if v and v ~= "" then
                    cleaned[#cleaned + 1] = v
                end
            end
            proxy_white = ipmod.build(cleaned)
        end

        local html = util.read_file(config.htmlPath)
        if html and #html > 0 and #html <= MAX_HTML_SIZE then
            block_html = html
        else
            block_html = DEFAULT_HTML
        end

        blacklist.attach_logger(logmod)

        local bok, berr = blacklist.init({
            rulepath = cfg.rulepath,
            black_count = black_count,
            black_window = black_window,
            ip_black_time = tonumber(config.ipBlacktime) or 20,
            check_black_time = tonumber(config.checkBlacktime) or 10,
            redis_host = config.redis_host,
            redis_port = config.redis_port,
            redis_password = config.redis_auth,
            redis_timeout = config.redis_connection_timeout,
            redis_key = config.redis_key,
            redis_ttl = config.redis_cache_ttl,
            redis_ssl = config.redis_ssl,
            redis_ssl_verify = config.redis_ssl_verify,
            redis_server_name = config.redis_server_name,
        })
        if not bok then
            error(berr)
        end

        body.init({
            post_max_size = config.post_max_size,
            body_scan_prefix = config.body_scan_prefix,
            multipart_max_parts = config.multipart_max_parts,
            form_max_fields = config.form_max_fields,
            json_max_depth = config.json_max_depth,
            json_max_fields = config.json_max_fields,
            black_fileExt = config.black_fileExt,
        }, args_rules, rules, function(rules_obj, subject)
            return match_rules("post-body", rules_obj, subject)
        end)

        local rejected = {}
        local sets = { url_rules, args_rules, ua_rules, cookie_rules }
        for i = 1, #sets do
            local list = sets[i].rejected or {}
            for j = 1, #list do
                rejected[#rejected + 1] = list[j]
            end
        end

        for i = 1, #rejected do
            ngx.log(ngx.WARN, "ngx-lua-waf: rule rejected: ", rejected[i])
        end

        ready = true
    end)

    if not ok then
        init_err = err
        ngx.log(ngx.ERR, "ngx-lua-waf init failed: ", tostring(err))
        ready = false
    end

    return ready, init_err
end


--- 由 nginx.conf 的 init_worker_by_lua_block 调用，每个 worker 各跑一次。
function _M.init_worker()
    if not ready then
        return false
    end

    logmod.init({
        logdir = cfg.logdir,
        log_flush_interval = raw.log_flush_interval,
        log_max_size = raw.log_max_size,
        log_dedupe_window = raw.log_dedupe_window,
        log_dedupe_max = raw.log_dedupe_max,
    })

    logmod.start()
    blacklist.start_timers()
    statsmod.start()

    local s = _M.stats()
    ngx.log(ngx.INFO, "ngx-lua-waf worker ready: rules url=", s.rules.url,
            " args=", s.rules.args, " ua=", s.rules.ua, " cookie=", s.rules.cookie,
            " local_bl=", s.local_entries, " rdb_bl=", s.rdb_entries)

    return true
end


--- 共享字典水位，供 /waf-status、看板和监控使用。
local function dict_usage()
    local names = { "urllimit", "iplimit", "localipblacklist", "rdbipblacklist",
                    "waf_pending", "waf_stats" }
    local out = {}
    for i = 1, #names do
        local d = ngx.shared[names[i]]
        if d then
            local cap = d.capacity and d:capacity() or 0
            local free = d.free_space and d:free_space() or 0
            out[names[i]] = { capacity = cap, free = free, used = cap - free }
        end
    end
    return out
end


function _M.stats()
    local s = blacklist.stats()
    s.enabled = enabled
    s.ready = ready
    s.redirect = opts.redirect == true
    s.attacklog = opts.attacklog == true
    s.error = init_err
    s.degraded = degraded
    s.degraded_reason = degraded_reason
    s.failure_mode = failure.mode()
    s.failures = failure.stats()
    s.dicts = dict_usage()
    s.rules = {
        url = url_rules and url_rules.total or 0,
        args = args_rules and args_rules.total or 0,
        ua = ua_rules and ua_rules.total or 0,
        cookie = cookie_rules and cookie_rules.total or 0,
    }
    s.regex = rules.stats()
    s.rule_exceptions = rule_policy and rule_policy.total or 0
    s.log = logmod.stats()
    return s
end


--- 供管理端规则模拟器使用：返回各字段编译后的规则集。
function _M.rule_sets()
    return {
        url = url_rules,
        args = args_rules,
        ["user-agent"] = ua_rules,
        cookie = cookie_rules,
        host = host_white,
    }
end


function _M.html()
    return block_html
end


function _M.modules()
    return {
        util = util,
        ip = ipmod,
        rules = rules,
        log = logmod,
        blacklist = blacklist,
        body = body,
        stats = statsmod,
    }
end


return _M
