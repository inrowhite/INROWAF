-- 逐次对照原始检测顺序、解码变体及共享字典操作。复用 run.lua 的字典桩。
local new_dict = ...
local saved_ngx = ngx
local util = require "lib.util"
local rules = require "lib.rules"
local old_match, old_read = rules.match, util.read_lines
local old_preload = package.preload["lib.core"]
local modules = {}
for _, name in ipairs({"core", "body", "stats", "blacklist", "failure", "log"}) do
    local id = "lib." .. name
    modules[id] = package.loaded[id] or false
    package.loaded[id] = nil
end

local checks = 0
local function same(got, want)
    checks = checks + 1
    assert(got == want, "request " .. checks .. ": " .. tostring(got) .. " != " .. tostring(want))
end

local function run()
    local now, internal = 0, false
    local shared, trace = {}, {}
    for name in pairs(saved_ngx.shared) do shared[name] = new_dict() end
    ngx = {
        shared = shared, var = {}, ctx = {}, header = {},
        req = {
            is_internal = function() return internal end,
            read_body = function() end, get_body_data = function() end,
        },
        now = function() return now end, time = function() return math.floor(now) end,
        unescape_uri = saved_ngx.unescape_uri, crc32_long = saved_ngx.crc32_long,
        log = function() end, print = function() end, exit = function() end,
        re = saved_ngx.re, worker = saved_ngx.worker,
    }
    local core = require "lib.core"
    local cfg = {RulePath = "test/", HeaderMatch = "on", CookieMatch = "on", UrlDeny = "on",
                 postMatch = "on", CCDeny = "on", Redirect = "on", urlCCrate = "100/7",
                 ipCCrate = "200/13", ipBlackrate = "1000/60"}
    local allowed = "0123456789abcdef"
    util.read_lines = function(path)
        if path == "test/ruleallowlist" then return {allowed .. "|args|/orders"} end
        return {}
    end
    assert(core.init(cfg))
    local sets = core.rule_sets()
    local values = {}
    rules.match = function(obj, value, check)
        if obj == sets.args and value == "stop" and not check("test", allowed) then
            return true, "test", allowed
        end
        values[#values + 1] = value
        return false
    end
    local function monitor(name)
        local dict = shared[name]
        local incr, get = dict.incr, dict.get
        function dict:incr(key, n, init, ttl)
            trace[#trace + 1] = name .. "+" .. key .. "/" .. ttl
            same(n, 1)
            same(init, 0)
            return incr(self, key, n, init, ttl)
        end
        function dict:get(key)
            trace[#trace + 1] = name .. "?" .. key
            return get(self, key)
        end
    end
    for _, name in ipairs({"urllimit", "iplimit", "waf_stats"}) do monitor(name) end
    local ip = "192.0.2.7"
    local v = {remote_addr = ip, uri = "/orders", request_uri = "/orders?q=one"}
    ngx.var = v
    local function expected(name, key, window)
        local slot = math.floor(now / window)
        local prefix = name .. "?" .. key .. ":"
        -- 字典桩的 incr 内部也会读取一次当前窗口。
        return {name .. "+" .. key .. ":" .. slot .. "/" .. (2 * window),
                prefix .. slot, prefix .. (slot - 1)}
    end
    for _, stamp in ipairs({0, 6.999, 7, 7.1, 12.999, 13, 299.9, 300, 300.5, 611, 5, 300}) do
        now, ngx.ctx, trace = stamp, {}, {}
        v.request_uri = "/orders?q=" .. tostring(stamp)
        core.exec()
        local tk = "t:" .. math.floor(now / 300)
        local want = {"waf_stats+" .. tk .. "/3456000", "waf_stats?" .. tk}
        for _, k in ipairs(expected("urllimit", "u:" .. ip .. ":" .. ngx.crc32_long(v.request_uri), 7)) do
            want[#want+1] = k
        end
        for _, k in ipairs(expected("iplimit", "i:" .. ip, 13)) do want[#want+1] = k end
        same(table.concat(trace, "|"), table.concat(want, "|"))
        same(ngx.ctx.waf_counted, true)
        trace = {}
        core.exec()
        same(#trace, 6)
    end
    internal, ngx.ctx, trace = true, {}, {}
    core.exec()
    same(#trace, 6)
    internal = false

    -- 不论是否有可解码的字节，始终与原来的完整变体构造器对照。
    cfg.CCDeny = "off"
    assert(core.init(cfg))
    sets = core.rule_sets()
    local deep = "%41"
    for _ = 1, 8 do deep = deep:gsub("%%", "%%25") end
    for _, s in ipairs({"plain", "a+b", "a%2Bb+c", "%", "%u0041", "%25U0041", deep,
                         "中文", "a\0b", string.rep("word", 64)}) do
        v.request_uri, v.args, v.http_cookie = "/orders?" .. s, s, s
        v.http_user_agent, v.http_origin = s, s
        values, ngx.ctx = {}, {}
        core.exec()
        local want = {s} -- UA 专用规则只检查原文，随后还要检查通用规则。
        local function add(value, decode)
            want[#want + 1] = value
            for _, variant in ipairs(decode(value, 8)) do want[#want+1] = variant end
        end
        add(s, util.decode_chain)
        add(s, util.decode_chain)
        add(v.request_uri, util.decode_chain)
        add(s, util.form_decode_chain)
        add(s, util.decode_chain)
        same(#values, #want)
        for i, value in ipairs(want) do same(values[i], value) end
    end
    ngx.var = {remote_addr = ip, request_uri = "/orders?stop", uri = "/orders", args = "stop"}
    ngx.ctx, ngx.status = {}, 200
    core.exec()
    same(ngx.status, 200)
    ngx.ctx, ngx.var.uri = {}, "/elsewhere"
    core.exec()
    same(ngx.status, 403)

    -- 名单为空也必须每次查询实时封禁。切换同一个地址的状态，确认不缓存裁决。
    local function visit(addr, want)
        ngx.var = { remote_addr = addr, uri = "/orders", request_uri = "/orders" }
        ngx.ctx, ngx.status = {}, 200
        core.exec()
        same(ngx.status, want)
    end
    for _, name in ipairs({"localipblacklist", "rdbipblacklist"}) do
        visit(ip, 200)
        shared[name]:set(ip, 1, 60)
        visit(ip, 403)
        shared[name]:delete(ip)
        visit(ip, 200)
    end
    -- 精确白名单优先，宽泛白名单仍排在封禁之后。IPv6 和映射地址也要保持一致。
    util.read_lines = function(path)
        if path == "test/ipwhitelist" then return {"192.0.2.7/32", "192.0.2.0/24", "2001:db8::/48"} end
        if path == "test/ipblacklist" then return {"192.0.2.0/28", "2001:db8::/64"} end
        return {}
    end
    assert(core.init(cfg))
    visit("192.0.2.7", 200)
    visit("192.0.2.8", 403)
    visit("::ffff:192.0.2.8", 403)
    visit("2001:db8::7", 403)
    visit("192.0.2.128", 200)
    visit("2001:db8:0:1::7", 200)
    same(require("lib.failure").stats().total, 0)

    -- 实际执行 access_by_lua_file 入口，覆盖预加载、冷加载及二者的异常路由。
    local entry = assert(loadfile("waf/waf.lua"))
    local events = {}
    local function note(where, err)
        events[#events + 1] = where .. "/" .. tostring(err)
    end
    local stub = { exec = function() error("exec failed", 0) end, handle_failure = note }
    package.loaded["lib.core"] = stub
    entry()
    same(events[1], "entry/exec failed")
    package.loaded["lib.core"] = nil
    package.preload["lib.core"] = function() return stub end
    entry()
    same(events[2], "entry/exec failed")
    package.loaded["lib.core"] = nil
    package.loaded["lib.failure"] = { handle = note }
    package.preload["lib.core"] = function() error("load failed", 0) end
    entry()
    same(events[3], "entry/load failed")
    same(#events, 3)
end

local ok, err = pcall(run)
package.preload["lib.core"] = old_preload
ngx, rules.match, util.read_lines = saved_ngx, old_match, old_read
for id, saved in pairs(modules) do package.loaded[id] = saved or nil end
if not ok then error(err, 0) end
print(("OK   %d request checks passed"):format(checks))
