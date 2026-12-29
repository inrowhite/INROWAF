-- lib/stats.lua
-- 5 分钟粒度的请求量 / 拦截量计数器（共享字典 waf_stats）。
--
-- 目的：看板除了"拦截了多少"，还能给出"总请求多少、拦截率多少"，并支撑
-- /waf-metrics。请求路径上只做一次 incr（命中时再多两次），不分配大对象。
--
-- 持久化：共享字典在 nginx 重启后清空，看板的 7 天/30 天窗口会因此失真。
-- worker 0 定期把计数器快照写到 <logdir>/waf_stats.db（原子替换），
-- master 启动时如果没有 since 键（说明是全新字典）就回读快照。
-- reload 不会清空共享字典，也不会重复载入，避免把新数据覆盖成旧值。

local util = require "lib.util"

local _M = {}

local SLOT = 300          -- 5 分钟一个桶
local TTL = 40 * 86400    -- 保留 40 天
local SNAPSHOT = "waf_stats.db"
local SAVE_INTERVAL = 60  -- 秒

local dict
local enabled = false
local dir = nil
local history


local function slot_of(now)
    return math.floor(now / SLOT)
end


local function bump(key)
    local n = dict:incr(key, 1, 0, TTL)
    if n == nil then
        -- 兼容不支持四参数 incr 的旧版 ngx_lua
        n = dict:incr(key, 1)
        if n and dict.expire then
            pcall(dict.expire, dict, key, TTL)
        end
    end
    return n
end


--- 从快照恢复。只有"全新字典"（没有 since）时才调用。
local function load_snapshot()
    if not dir then
        return
    end

    local text = util.read_file(dir .. "/" .. SNAPSHOT)
    if not text then
        return
    end

    local now = ngx.time()
    local restored = 0

    for line in text:gmatch("[^\n]+") do
        local since = line:match("^since\t(%d+)$")
        if since then
            local v = tonumber(since)
            if v and v > 0 and v <= now then
                dict:set("since", v, 0)
            end
        else
            local kind, slot, value = line:match("^(%a):(%d+)\t(%d+)$")
            if kind and (kind == "t" or kind == "b") then
                local ttl = tonumber(slot) * SLOT + TTL - now
                if ttl > 0 then
                    dict:set(kind .. ":" .. slot, tonumber(value), ttl)
                    restored = restored + 1
                end
            end
        end
    end

    if restored > 0 then
        ngx.log(ngx.INFO, "ngx-lua-waf: restored ", restored, " stats buckets from ",
                dir .. "/" .. SNAPSHOT)
    end
end


--- 在 core.init 里调用（master 进程）。
function _M.init(cfg)
    history = nil
    dict = ngx.shared.waf_stats
    enabled = dict ~= nil
    dir = cfg and cfg.logdir or nil

    if not enabled then
        return false
    end

    if not dict:get("since") then
        -- 全新字典：先回读快照，再落一个统计起点
        load_snapshot()
        if not dict:get("since") then
            dict:set("since", ngx.time(), 0)
        end
    end

    return true
end


--- 统计起点（Unix 秒）。跨重启保留（来自快照）。
function _M.since()
    if not enabled then
        return nil
    end
    return dict:get("since")
end


-- 仅复用当前桶的键。每次请求仍立即在共享字典中自增。
local hit_slot, hit_key


function _M.hit()
    if not enabled then
        return
    end
    local slot = slot_of(ngx.now())
    if hit_slot ~= slot then
        hit_key, hit_slot = "t:" .. slot, slot
    end
    bump(hit_key)
end


--- 命中类型收敛到固定枚举，避免把规则原文当 key 写进共享字典。
local function kind_of(tag)
    if type(tag) ~= "string" then
        return "rule"
    end
    if tag:find("blacklist", 1, true) then
        return "blacklist"
    end
    if tag == "urlCCDeny" or tag == "ipCCDeny" then
        return "cc"
    end
    if tag == "scanner header" then
        return "scanner"
    end
    if tag:find("upload%-ext") or tag:find("file attack", 1, true) then
        return "upload"
    end
    return "rule"
end


function _M.block(tag)
    if not enabled then
        return
    end

    local slot = slot_of(ngx.now())
    bump("b:" .. slot)
    bump("k:" .. kind_of(tag) .. ":" .. slot)
end


-- 每个 worker 只保留当前五分钟内的一份历史前缀和，不额外占用共享字典。
-- 从上上桶往过去累加，当前和上一桶直接读取，兼顾跨 worker 切桶的时间差。
-- 1h/24h/7d/30d 共用同一份前缀，延伸到查询所需的最早时间为止。
local function completed(cur, slots)
    local since = dict:get("since")
    local reusable = since and slots <= 30 * 86400 / SLOT and cur == slot_of(ngx.now())
    local h = history
    if not reusable or not h or h.cur ~= cur or h.since ~= since then
        h = { cur = cur, since = since, total = { [0] = 0.0 }, blocked = { [0] = 0.0 } }
        history = reusable and h or nil
    end
    for i = #h.total + 1, slots - 2 do
        local s = cur - i - 1
        h.total[i] = h.total[i - 1] + (dict:get("t:" .. s) or 0)
        h.blocked[i] = h.blocked[i - 1] + (dict:get("b:" .. s) or 0)
    end
    return h
end


--- 从窗口的首个五分钟桶开始，每 width 个合成一组。默认保留原粒度。
function _M.series(slots, now, width)
    if not enabled then
        return {}
    end

    now = now or ngx.now()
    width = width or 1
    local cur = slot_of(now)
    local h = completed(cur, slots)
    local out = {}

    for i = 0, slots - 1, width do
        -- 本组包含倒数第 [first, last] 个五分钟桶（当前桶为第 1 个）。
        local last = slots - i
        local first = math.max(1, last - width + 1)
        local hi, lo = math.max(0, last - 2), math.max(0, first - 3)
        local total = h.total[hi] - h.total[lo]
        local blocked = h.blocked[hi] - h.blocked[lo]
        for j = first, math.min(2, last) do
            local s = cur - j + 1
            total = total + (dict:get("t:" .. s) or 0)
            blocked = blocked + (dict:get("b:" .. s) or 0)
        end
        out[#out + 1] = {
            t = (cur - last + 1) * SLOT,
            total = total,
            blocked = blocked,
        }
    end

    return out
end


function _M.totals(slots, now)
    local bucket = _M.series(slots, now, math.max(1, slots))[1]
    if not bucket then return 0, 0 end
    return bucket.total, bucket.blocked
end


--- 把 t:/b: 桶写成快照文件（worker 0 定时调用）。只保留 40 天内。
function _M.save()
    if not enabled or not dir then
        return false
    end

    local now = ngx.time()
    local cutoff = slot_of(now) - math.floor(TTL / SLOT)
    local lines = { "since\t" .. tostring(dict:get("since") or now) }

    local keys = dict:get_keys(0)
    for i = 1, #keys do
        local k = keys[i]
        local kind, slot = k:match("^(%a):(%d+)$")
        if (kind == "t" or kind == "b") and tonumber(slot) >= cutoff then
            lines[#lines + 1] = k .. "\t" .. tostring(dict:get(k) or 0)
        end
    end

    local ok, err = util.write_file_atomic(dir .. "/" .. SNAPSHOT, table.concat(lines, "\n") .. "\n")
    if not ok then
        ngx.log(ngx.ERR, "ngx-lua-waf: save stats failed: ", tostring(err))
        return false
    end

    return true
end


--- 只让 worker 0 起落盘定时器。
function _M.start()
    if not enabled or not dir then
        return false
    end

    local id = 0
    if ngx.worker and ngx.worker.id then
        id = ngx.worker.id() or 0
    end
    if id ~= 0 then
        return false
    end

    local function tick(premature)
        if premature then
            local ok, err = pcall(_M.save)
            if not ok then
                ngx.log(ngx.ERR, "ngx-lua-waf: final stats snapshot failed: ", tostring(err))
            end
            return
        end
        local ok, err = pcall(_M.save)
        if not ok then
            ngx.log(ngx.ERR, "ngx-lua-waf: stats snapshot failed: ", tostring(err))
        end
        ngx.timer.at(SAVE_INTERVAL, tick)
    end

    ngx.timer.at(SAVE_INTERVAL, tick)
    return true
end


return _M
