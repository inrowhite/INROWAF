-- 离线运行真实定时器回调和仓库的 Redis 客户端。时钟、套接字、共享内存和文件均为内存桩。
local old_ngx, old_path, old_open = ngx, package.path, io.open
local old_util, old_redis = package.loaded["lib.util"], package.loaded.redis
package.path = "waf/?.lua;" .. package.path

local now, worker, scans, reads, checks = 1000, 0, 0, 0, 0
local function eq(actual, expected, name)
    checks = checks + 1
    assert(actual == expected, name .. " expected " .. tostring(expected) .. ", got " .. tostring(actual))
end

local function dict()
    local d, values, deadlines = {}, {}, {}
    function d:get(k)
        if deadlines[k] and deadlines[k] <= now then self:delete(k) end
        return values[k]
    end
    function d:delete(k)
        values[k], deadlines[k] = nil, nil
    end
    function d:set(k, v, ttl)
        if self.reject == k then return nil, "no memory" end
        values[k], deadlines[k] = v, ttl and ttl > 0 and now + ttl or nil
        return true
    end
    d.safe_set = d.set
    function d:ttl(k)
        if self:get(k) == nil then return nil end
        return deadlines[k] and deadlines[k] - now or 0
    end
    function d:expire(k, ttl)
        local v = self:get(k)
        if v == nil then return nil end
        return self:set(k, v, ttl)
    end
    function d:incr(k, step, init, ttl)
        local v = self:get(k)
        if not v and init == nil then return nil end
        self:set(k, (v or init) + step, ttl)
        return values[k]
    end
    function d:capacity() return 1048576 end
    function d:get_keys(limit)
        assert(limit and limit > 0 and limit <= 8193)
        scans = scans + 1
        local keys = {}
        for k in pairs(values) do
            if self:get(k) then keys[#keys + 1] = k end
            if #keys == limit then break end
        end
        return keys
    end
    return d
end

local local_ips, remote, pending = dict(), dict(), dict()
local timers, delay, logs = {}, {}, {}
local reply, sent_cursor, pooled, closed = "", nil, 0, 0
local offline = false
local function socket()
    return {
        settimeout = function() end,
        connect = function()
            if offline then return nil, "private connect error" end
            return true
        end,
        send = function(_, parts)
            assert(parts[5] == "sscan" and parts[10] == "test")
            sent_cursor = parts[15]
            return 1
        end,
        receive = function(_, len)
            if reply == "" then return nil, "closed" end
            local size = len or assert(reply:find("\r\n", 1, true)) - 1
            local part = reply:sub(1, size)
            reply = reply:sub(size + (len and 1 or 3))
            return part
        end,
        setkeepalive = function() pooled = pooled + 1 return true end,
        close = function() closed = closed + 1 end,
    }
end

ngx = {
    now = function() return now end, time = function() return math.floor(now) end,
    worker = { id = function() return worker end, pid = function() return worker + 10 end },
    timer = { at = function(seconds, fn)
        if not delay[fn] then timers[#timers + 1] = fn end
        delay[fn] = seconds
        return true
    end },
    shared = { localipblacklist = local_ips, rdbipblacklist = remote, waf_pending = pending },
    crc32_long = function(s)
        local h = 0
        for i = 1, #s do h = (h * 33 + s:byte(i)) % 2147483647 end
        return h
    end,
    socket = { tcp = socket },
    ERR = 4, log = function(_, _, msg) logs[#logs + 1] = msg end,
}
package.loaded.redis = nil
local util = assert(loadfile("waf/lib/util.lua"))()
package.loaded["lib.util"] = util
local file, failure, write_failure
io.open = function(_, mode)
    reads = reads + 1
    assert(mode == "r" or mode == "rb")
    if failure then return nil, "read failed", 13 end
    if not file then return nil, "missing", 2 end
    return { read = function() return file end, lines = function() return file:gmatch("[^\n]+") end,
        close = function() end }
end
util.with_file_lock = function(_, fn)
    local result, err = fn()
    return result ~= false, err
end
util.write_file_atomic = function(_, text)
    if write_failure then return false, "write failed" end
    file = text
    return true
end

local function init(host)
    local b = assert(loadfile("waf/lib/blacklist.lua"))()
    assert(b.init({ rulepath = "memory/", black_window = 30, black_count = 5, ip_black_time = 20,
        check_black_time = 10, redis_host = host, redis_port = 6379, redis_timeout = 100,
        redis_key = "test", redis_ttl = 5 }))
    timers = {}
    assert(b.start_timers())
    return b, timers[1], timers[2], timers[3]
end

local b, refresh, maintain = init("")
eq(#timers, 2, "未启用 Redis 时不创建远端定时器")
eq(b.stats().redis_enabled, false, "未启用远端同步")
maintain(false)
assert(b.ban("192.0.2.4", 20))
refresh(false)
eq(b.stats().banned_count, 1, "内存新增的封禁")
write_failure = true
maintain(false)
eq(file, nil, "写失败保留队列")
write_failure = false
maintain(false)
assert(file:find("192.0.2.4_1020", 1, true))
refresh(false)
eq(b.stats().banned_count, 1, "文件与内存去重")
eq(b.stats().banned_count_partial, false, "小字典完整计数")
eq(b.stats().banned_count_at, now, "计数时间")

file = file .. "192.0.2.128/25\n192.0.2.128/25\n"
b.mark_updated()
local before_reads, before_scans = reads, scans
b.tick()
b.lookup("192.0.2.135")
b.stats()
eq(reads, before_reads, "查询路径不读文件")
eq(scans, before_scans, "查询路径不枚举字典")
refresh(false)
eq(b.lookup("192.0.2.135"), true, "后台刷新网段")
eq(b.stats().banned_count, 2, "去重网段")

local previous = file
file = nil
b.mark_updated()
maintain(false)
refresh(false)
eq(file, nil, "运行中文件失踪时不覆盖")
eq(b.lookup("192.0.2.135"), true, "文件缺失保留匹配器")
file, failure = previous, true
refresh(false)
eq(b.lookup("192.0.2.135"), true, "读取失败保留匹配器")
failure = false
file = "192.0.2.4_1020\n"
refresh(false)
eq(b.lookup("192.0.2.135"), false, "失败后重试同一版本")
now = 1021
refresh(false)
eq(b.stats().banned_count, 0, "文件与内存到期")
eq(b.lookup("192.0.2.4"), false, "到期地址不命中")
assert(b.ban("192.0.2.12", 10))
write_failure = true
maintain(false)
now, write_failure = now + 11, false
maintain(false)
refresh(false)
eq(b.lookup("192.0.2.12"), false, "写入恢复后不重新封禁已过期地址")

file = "203.0.113.5\n203.0.113.0/28\n"
local sync
b, refresh, maintain, sync = init("stub")
refresh(false)
eq(b.stats().banned_count, 2, "重载恢复文件名单")
file = ""
local_ips:delete("203.0.113.5")
b.mark_updated()
refresh(false)
eq(b.stats().banned_count, 0, "解封刷新计数")
eq(b.lookup("203.0.113.6"), false, "空文件清除网段")

local function bulk(value)
    return "$" .. #value .. "\r\n" .. value .. "\r\n"
end
local function page(cursor, members)
    local data = "*2\r\n" .. bulk(cursor) .. "*" .. #members .. "\r\n"
    for _, value in ipairs(members) do data = data .. bulk(value) end
    reply = data
    sync(false)
end

page("0", { "192.0.2.8", "2001:db8::10", "198.51.100.0/24", "203.0.113.11-203.0.113.19" })
refresh(false)
eq(b.stats().redis_last_success, now, "完整扫描成功")
eq(b.stats().rdb_entries, 4, "精确地址与网段计数")
eq(b.lookup("192.0.2.8"), true, "远端 IPv4")
eq(b.lookup("2001:db8::10"), true, "远端 IPv6")
eq(b.lookup("198.51.100.7"), true, "远端 CIDR")
eq(b.lookup("203.0.113.13"), true, "远端区间")
eq(pooled, 1, "成功后复用连接")
local previous_version = remote:get("#version")
local previous_success = now
now = now + 1
page("9007199254740993", {})
eq(delay[sync], 0.05, "空页仍继续")
page("34", { "192.0.2.128/25" })
eq(sent_cursor, "9007199254740993", "大游标精确传递")
refresh(false)
eq(b.lookup("192.0.2.130"), false, "不发布半轮网段")
reply = "-ERR simulated private information\r\n"
sync(false)
eq(b.stats().redis_last_error, "sscan", "仅暴露错误分类")
eq(delay[sync], 5, "失败后按正常周期重试")
eq(closed, 1, "失败连接关闭")
eq(remote:get("#version"), previous_version, "半途失败不发布")
eq(b.stats().redis_last_success, previous_success, "失败不更新成功时间")
assert(not table.concat(logs, " "):find("private", 1, true))
reply = "*1\r\n" .. bulk("0")
sync(false)
eq(sent_cursor, "0", "中断后重新扫描")
eq(b.stats().redis_last_error, "invalid_reply", "无效协议响应")
remote.reject = "#version"
page("0", {})
remote.reject = nil
eq(b.stats().redis_sync_errors, 3, "失败次数")
eq(remote:get("#version"), previous_version, "发布失败保留原指针")
refresh(false)
eq(b.lookup("198.51.100.7"), true, "发布失败保留上次快照")

now = now + 1
page("8", { "2001:db8:1::/48", "203.0.113.80-203.0.113.89" })
page("0", { "203.0.113.80-203.0.113.89" })
refresh(false)
eq(b.stats().redis_last_error, nil, "恢复后清除当前错误")
eq(b.stats().redis_sync_errors, 3, "保留历史错误计数")
eq(b.stats().redis_last_success, now, "终页更新成功时间")
eq(b.stats().rdb_entries, 4, "重复网段去重与旧精确地址 TTL")
eq(b.lookup("192.0.2.130"), false, "恢复不混入中断页")
eq(b.lookup("198.51.100.7"), false, "终页替换旧网段")
eq(b.lookup("2001:db8:1::3"), true, "远端 IPv6 CIDR")
eq(b.lookup("203.0.113.85"), true, "多页区间")
worker = 1
local peer, update_peer = init("stub")
eq(#timers, 1, "普通 worker 只启动本地刷新")
eq(peer.lookup("203.0.113.85"), true, "新 worker 读取共享快照")
worker = 0
now = now + 16
refresh(false)
eq(b.stats().rdb_entries, 0, "过期后精确地址与网段计数")
eq(b.lookup("192.0.2.8"), false, "精确地址过期")
worker = 1
update_peer(false)
eq(peer.lookup("203.0.113.85"), false, "多 worker 失联后按 TTL 过期")
worker = 0
page("0", { "198.51.100.0/24" })
refresh(false)
previous_version = remote:get("#version")
now = now + 10
page("0", { "198.51.100.0/24", "192.0.2.10" })
refresh(false)
eq(remote:get("#version"), previous_version, "网段不变时无需重建")
eq(b.stats().rdb_entries, 2, "网段不变时也刷新精确地址计数")
now = now + 6
refresh(false)
eq(b.lookup("198.51.100.7"), true, "相同网段快照正常续期")
page("0", {})
refresh(false)
eq(b.stats().rdb_entries, 1, "成功空集合只保留有效期内的精确地址")
eq(b.lookup("198.51.100.7"), false, "空集合不保留旧网段")
now = now + 10
refresh(false)
eq(b.stats().rdb_entries, 0, "剩余精确地址到期后计数清零")

remote:set("#ranges", "198.51.100.0/24", 10)
remote:set("#version", 1)
refresh(false)
eq(b.lookup("198.51.100.7"), true, "重载兼容旧版数字版本")
now = now + 11
failure = true
b.mark_updated()
refresh(false)
eq(b.lookup("198.51.100.7"), false, "旧版网段到期")
eq(b.stats().rdb_entries, 0, "本地读取失败时仍统计远端到期")
failure = false
offline = true
sync(false)
eq(b.stats().redis_last_error, "connect", "连接中断记录类别")
eq(delay[sync], 5, "连接中断后正常重试")
offline = false
remote.reject = "192.0.2.50"
page("0", { "192.0.2.50" })
eq(b.stats().redis_last_error, "address_write", "精确地址写入失败可观测")
remote.reject = nil
page("0", { "192.0.2.50" })
eq(b.stats().redis_last_error, nil, "远端写入恢复")
assert(not table.concat(logs, " "):find("private", 1, true))

local function capped_keys(_, limit)
    assert(limit == 8193)
    local result = {}
    for i = 1, limit do result[i] = "key" .. i end
    return result
end
local_ips.get_keys, remote.get_keys = capped_keys, capped_keys
now = now + 5
refresh(false)
eq(b.stats().banned_count_partial, true, "本地字典超上限时标记")
eq(b.stats().rdb_entries_partial, true, "远端字典超上限时标记")
eq(b.stats().banned_count, 8192, "统计仅清点上限内的键")

ngx, package.path, io.open = old_ngx, old_path, old_open
package.loaded["lib.util"], package.loaded.redis = old_util, old_redis
print(("OK   %d blacklist checks passed"):format(checks))
