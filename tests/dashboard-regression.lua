-- 单 worker 合成数据，与旧版逐桶读及全量排序做差分。操作计数不代表服务端耗时。
local json = require "lib.json"
local util = require "lib.util"
local saved_ngx, saved_open = ngx, io.open
local saved_read, saved_write = util.read_file, util.write_file_atomic
local saved = {}
local names = { "config", "lib.stats", "lib.dashboard", "lib.core" }
for _, name in ipairs(names) do
    saved[name] = package.loaded[name]
    package.loaded[name] = nil
end

local now = 1767237653
local cur = math.floor(now / 300)
local reads, scans, files = 0, 0, 0
local values = { since = now - 31 * 86400 }
local dict = {}
function dict:get(key)
    if key ~= "since" then reads = reads + 1 end
    return values[key]
end
function dict:set(key, value)
    values[key] = value
    return true
end
function dict:get_keys()
    scans = scans + 1
    local keys = {}
    for k in pairs(values) do keys[#keys + 1] = k end
    return keys
end
local output
ngx = {
    var = {}, header = {}, req = { get_method = function() return "GET" end },
    now = function() return now end, time = function() return now end,
    print = function(text) output = text end, log = function() end, exit = function() end,
    shared = { waf_stats = dict, localipblacklist = dict }, unescape_uri = function(s) return s end,
}
package.loaded.config = { RulePath = "test-dashboard/", logdir = "test-dashboard" }
package.loaded["lib.core"] = { stats = function() return {
    ready = true, enabled = true, redis_enabled = true, redis_last_success = now - 3,
    redis_sync_errors = 2, redis_last_error = "connect", banned_count = 13,
    banned_count_at = now - 2, banned_count_approximate = true,
    banned_count_partial = false, rdb_entries_partial = true,
} end }

local stats = require "lib.stats"
local api = assert(loadfile("waf/admin/api.lua"))
local function get(window, action, q)
    ngx.var.arg_window, ngx.var.arg_action, ngx.var.arg_q = window, action or "dashboard", q
    output = nil
    api()
    local result = assert(json.decode(output))
    assert(result.ok, result.error)
    return result
end

local function line(addr, target, tag, t)
    return addr .. "\t[" .. os.date("%Y-%m-%d %H:%M:%S", t or now) ..
        "]\tGET " .. target .. "?private=omitted\tbrowser\t" .. tag .. "\n"
end
local lines, expected = {}, {}
for i = 1, 35 do
    local ip, n = "192.0.2." .. i, i % 4 + 1
    expected[i] = { ip = ip, n = n }
    for j = 1, n do lines[#lines + 1] = line(ip, "/item", j == 1 and "blacklist" or "rule") end
end
table.sort(expected, function(a, b) return a.n > b.n or (a.n == b.n and a.ip < b.ip) end)
local content = table.concat(lines) .. line("192.0.2.150", "/old", "old", now - 40 * 86400)
io.open = function(path, mode)
    assert(path == "test-dashboard/attack.log" and mode == "rb")
    files = files + 1
    if not content then return nil end
    return {
        seek = function(_, op, offset) return op == "end" and #content or offset end,
        read = function(_, bytes) assert(bytes == #content) return content end,
        close = function() end,
    }
end

-- 旧版从首个 5 分钟桶逐个读取后求和。窗口起点故意不对齐整点。
local function reference(slots, width)
    local rows = {}
    for i = 0, slots - 1 do
        local slot = math.floor(now / 300) - slots + 1 + i
        if i % width == 0 then rows[#rows + 1] = { t = slot * 300, total = 0, blocked = 0 } end
        local b = rows[#rows]
        b.total = b.total + (dict:get("t:" .. slot) or 0)
        b.blocked = b.blocked + (dict:get("b:" .. slot) or 0)
    end
    return rows
end
local function same(rows, expected_rows)
    assert(#rows == #expected_rows)
    for i, b in ipairs(rows) do
        local ref = expected_rows[i]
        assert(b.t == ref.t and b.total == ref.total and b.blocked == ref.blocked, "统计不一致 " .. i)
    end
end

for i = 0, 8639, 7 do
    values["t:" .. (cur - i)] = 200 + i
    values["b:" .. (cur - i)] = i % 17
end
assert(stats.init({ logdir = "test-dashboard" }))
local baseline = reference(8640, 288)
local old_reads = reads
reads = 0
local cold = get("30d")
same(cold.buckets, baseline)
local cold_reads = reads
assert(cold_reads == 17280 and cold_reads == old_reads and scans == 0 and files == 1)
assert(not cold.log.cached and cold.log.sampled_at == now and cold.log.scanned == #lines + 1)
assert(cold.totals.attacks == #lines and cold.totals.unique_ips == 35 and cold.totals.blacklist_hits == 35)
assert(#cold.top_ips == 10 and cold.top_urls[1].url == "/item" and cold.top_urls[1].n == #lines)
for i, row in ipairs(cold.top_ips) do assert(row.ip == expected[i].ip and row.n == expected[i].n) end
assert(cold.banned == 13 and cold.banned_count_at == now - 2 and cold.banned_count_approximate)
assert(cold.banned_count_partial == false and cold.waf.rdb_entries_partial)
assert(cold.waf.redis_enabled and cold.waf.redis_last_success == now - 3 and cold.waf.redis_sync_errors == 2)
assert(cold.waf.redis_sync_failed and cold.waf.redis_last_error == "connect")

values["t:" .. cur], values["b:" .. (cur - 1)] = 643, 2
now = now + 1
reads = 0
local warm = get("30d")
assert(reads == 4 and scans == 0 and files == 1)
assert(warm.log.cached and warm.log.sampled_at == cold.log.sampled_at)
assert(warm.traffic.requests == cold.traffic.requests + 443 and warm.traffic.blocked == cold.traffic.blocked + 2)
print(("看板 30d t/b 读取：旧版 %d，冷读 %d，复用 %d；复用时额外读取日志 0 次"):format(old_reads, cold_reads, reads))
same(warm.buckets, reference(8640, 288))
for _, case in ipairs({ {"1h", 12, 1}, {"24h", 288, 12}, {"7d", 2016, 12} }) do
    local dash = get(case[1])
    same(dash.buckets, reference(case[2], case[3]))
    local total, blocked = stats.totals(case[2], now)
    assert(total == dash.traffic.requests and blocked == dash.traffic.blocked)
    assert(dash.from == dash.buckets[1].t and not dash.log.cached)
end
same(stats.series(37, now, 5), reference(37, 5))
local altered = stats.series(7)
altered[1].total = -100
same(stats.series(7), reference(7, 1))
same(stats.series(1), reference(1, 1))

-- 热缓存期间日志明细仍须实时、脱敏后筛选，默认按时间保留最后若干条。
content = line("192.0.2.2", "/first", "x") .. line("192.0.2.1", "/second", "x") ..
          line("192.0.2.3", "/last", "x")
ngx.var.arg_limit = "2"
local recent = get(nil, "logs")
assert(recent.total == 3 and recent.truncated and #recent.lines == 2)
assert(recent.lines[1]:find("/second\t") and recent.lines[2]:find("/last\t"))
assert(not output:find("private") and get(nil, "logs", "omitted").total == 0)
now = now + cold.log.cache_seconds
local rotated = get("30d")
assert(rotated.totals.attacks == 3 and not rotated.log.cached)
-- 跨过时间桶边界时，即使前一轮采样未过期也要重算。
now = (cur + 1) * 300 - 1
assert(not get("30d").log.cached)
now = now + 1
assert(not get("30d").log.cached)
same(get("30d").buckets, reference(8640, 288))

-- 日志不可读时不缓存失败，恢复后立刻可见，中文标签不截断在字符内部。
now = now + cold.log.cache_seconds
content = nil
assert(not get("30d").log.available)
local base = "/" .. string.rep("a", 118)
content = line("192.0.2.4", base .. "测试", "中文日志")
local recovered = get("30d")
assert(recovered.log.available and not recovered.log.cached)
assert(recovered.top_urls[1].url == base .. "..." and recovered.top_urls[1].truncated)

-- 新字典恢复快照时不借用此前的工作进程缓存。
local snapshot
util.write_file_atomic = function(_, text) snapshot = text return true end
util.read_file = function() return snapshot end
local original = stats.series(8640, now, 288)
assert(stats.save() and scans == 1)
values = {}
assert(stats.init({ logdir = "test-dashboard" }))
same(stats.series(8640, now, 288), original)
values["t:" .. (cur - 7)] = 9000
assert(stats.init({ logdir = "test-dashboard" }))
same(stats.series(12), reference(12, 1))

for _, name in ipairs(names) do package.loaded[name] = saved[name] end
ngx, io.open = saved_ngx, saved_open
util.read_file, util.write_file_atomic = saved_read, saved_write
