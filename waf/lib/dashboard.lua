-- 控制台日志尾部聚合。模块级缓存属于当前 worker，只保留四个窗口的汇总。
local json = require "lib.json"
local log = require "lib.log"

local _M = {}
local MAX_READ = 4194304
local TOP_N = 10
local LABEL_MAX = 120
local CACHE_SECONDS = 5
local cache = {}


--- 旧日志可能含查询串。先去除请求目标中的查询串，再执行过滤和展示。
function _M.redact_line(line)
    if not line:find("?", 1, true) then return line end
    local prefix, request, rest = line:match("^([^\t]*\t[^\t]*\t)([^\t]*)(.*)$")
    if not request then return log.redact_target(line) end
    local method, target = request:match("^(%S+%s+)(.*)$")
    return prefix .. (method or "") .. log.redact_target(target or request) .. rest
end


-- 攻击日志的时间来自本机时区，精度可能含毫秒。
local function timestamp(s)
    local Y, M, D, h, mi, se =
        s:match("^(%d%d%d%d)%-(%d%d)%-(%d%d) (%d%d):(%d%d):(%d%d)")
    if not Y then return nil end
    return os.time({
        year = tonumber(Y), month = tonumber(M), day = tonumber(D),
        hour = tonumber(h), min = tonumber(mi), sec = tonumber(se),
    })
end


-- 只维护排在前十的结果，按次数降序、展示标签升序，与旧版全量排序一致。
local function top(counts, field)
    local out = {}
    for key, n in pairs(counts) do
        if #out < TOP_N or n >= out[TOP_N].n then
            local label = key
            if #label > LABEL_MAX then
                local cut = LABEL_MAX
                while cut > 0 and label:byte(cut + 1) >= 128 and label:byte(cut + 1) < 192 do
                    cut = cut - 1
                end
                label = label:sub(1, cut) .. "..."
            end
            local pos = #out + 1
            while pos > 1 do
                local prev = out[pos - 1]
                if prev.n > n or (prev.n == n and prev[field] <= label) then break end
                pos = pos - 1
            end
            if pos <= TOP_N then
                table.insert(out, pos, { [field] = label, n = n, truncated = #key > LABEL_MAX })
                out[TOP_N + 1] = nil
            end
        end
    end
    return json.array(out)
end


-- 不缓存原始行、全量键集或错误。短时间复用同一路径和起点的同一窗口；
-- 过期后从当前文件重新生成，不对轮转前后的两个样本相加。
function _M.summary(path, name, from, now, tail)
    local entry = cache[name]
    if entry and entry.path == path and entry.from == from
        and now >= entry.sampled_at and now - entry.sampled_at < CACHE_SECONDS then
        return entry, true
    end
    local data, _, truncated = tail(path, MAX_READ)
    local ips, rules, urls = {}, {}, {}
    local totals = { attacks = 0, unique_ips = 0, rule_hits = 0, blacklist_hits = 0 }
    local scanned, oldest = 0, nil
    for line in (data or ""):gmatch("[^\n]+") do
        scanned = scanned + 1
        local ip, stamp, req, tag =
            line:match("^(%S+)\t%[([^%]]+)%]\t([^\t]*)\t[^\t]*\t(.*)$")
        local t = ip and timestamp(stamp)
        if t and (not oldest or t < oldest) then oldest = t end
        if t and t >= from and t <= now + 60 then
            totals.attacks = totals.attacks + 1
            if not ips[ip] then totals.unique_ips = totals.unique_ips + 1 end
            ips[ip] = (ips[ip] or 0) + 1
            if tag ~= "" then rules[tag] = (rules[tag] or 0) + 1 end
            if tag:find("blacklist", 1, true) then
                totals.blacklist_hits = totals.blacklist_hits + 1
            else
                totals.rule_hits = totals.rule_hits + 1
            end
            local target = req:match("^%S+%s+(%S+)") or req
            if target ~= "" and target:sub(1, 1) ~= "?" then
                local url = log.redact_target(target)
                urls[url] = (urls[url] or 0) + 1
            end
        end
    end

    entry = {
        path = path, from = from, sampled_at = now, cache_seconds = CACHE_SECONDS,
        available = data ~= nil, scanned = scanned, bytes = data and #data or 0,
        truncated = truncated or false, oldest = oldest, totals = totals,
        top_ips = top(ips, "ip"), top_rules = top(rules, "rule"), top_urls = top(urls, "url"),
    }
    cache[name] = data and entry or nil
    return entry, false
end


return _M
