-- 独立装载日志模块，以内存字典和文件桩检查实际落盘内容及跨 worker 汇总。
local log = assert(loadfile("waf/lib/log.lua"))()
local saved_ngx, saved_open, saved_remove = ngx, io.open, os.remove
local files, values = {}, { ["log:dropped"] = 7, ["log:buffered:slot:1"] = 3 }
local exiting = false
local dict = {
    get_keys = function() error("日志统计禁止枚举共享字典") end,
    get = function(_, key) return values[key] end,
    set = function(_, key, n, ttl)
        assert(ttl > 0, "worker 槽位需要自动过期")
        values[key] = n
        return true
    end,
}
ngx = {
    var = { http_user_agent = "DemoAgent" },
    shared = { waf_stats = dict },
    now = function() return 1700000000 end,
    worker = {
        id = function() return 0 end,
        count = function() return 2 end,
        exiting = function() return exiting end,
    },
}
io.open = function(path, mode)
    assert((path == "mock/.waf_write_test" and mode == "wb")
        or (path == "mock/attack.log" and mode == "ab"))
    return {
        write = function(_, text) files[path] = (files[path] or "") .. text return true end,
        flush = function() return true end,
        close = function() return true end,
    }
end
os.remove = function(path) assert(path == "mock/.waf_write_test") end

assert(log.init({ logdir = "mock", log_dedupe_max = 1 }))
local target = "/reports/a+b%3Fc?session=PRIVATE_MARKER&page=2"
local rule = "abc123 sample rule"
assert(log.redact_target(target) == "/reports/a+b%3Fc")
assert(log.redact_target("/plain") == "/plain")
assert(log.redact_target("?session=PRIVATE_MARKER") == "-")
assert(log.redact_target(nil) == "-")
log.attack("192.0.2.1", "GET", target, rule)
log.attack("192.0.2.1", "GET", "/other?session=PRIVATE_MARKER", rule)
assert(log.stats().buffered == 4 and log.stats().dropped == 7, "去重和跨 worker 计数")
assert(not files["mock/attack.log"], "写盘应留到 flush")
log.flush()
local row = assert(files["mock/attack.log"])
assert(not row:find("PRIVATE_MARKER", 1, true))
assert(row:match("^192%.0%.2%.1\t%[[^%]]+%]\tGET /reports/a%+b%%3Fc\tDemoAgent\tabc123 sample rule\n$"))
assert(log.stats().buffered == 3)

-- 退出中的旧 worker 不应在 flush 时覆盖接替它的 worker 的槽位。
log.attack("192.0.2.2", "POST", "/uploadFile?token=PRIVATE_MARKER", "file rule")
exiting = true
values["log:buffered:slot:0"] = 8
log.flush()
assert(log.stats().buffered == 11)
assert(files["mock/attack.log"]:find("POST /uploadFile\tDemoAgent\tfile rule", 1, true))
assert(not files["mock/attack.log"]:find("PRIVATE_MARKER", 1, true))
ngx.shared.waf_stats = nil
assert(log.stats().buffered == 0 and log.stats().dropped == 0)

-- 文件打开成功后仍可能因磁盘不足而刷盘失败。
local failed
ngx.log = function() failed = true end
io.open = function()
    return { write = function() return true end, flush = function() return nil, "full" end,
        close = function() return true end }
end
log.attack("192.0.2.3", "GET", "/disk", "flush rule")
log.flush()
assert(failed and log.stats().dropped == 1)

ngx, io.open, os.remove = saved_ngx, saved_open, saved_remove
