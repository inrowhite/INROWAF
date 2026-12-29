-- lib/blacklist.lua
-- 黑名单：本地文件 + 共享字典 + Redis 三层。
--
-- 与旧实现的关键差别：
--   * 请求路径上零文件 I/O、零 Redis 访问、零 get_keys()。
--     旧版 rdbblackip() 每个请求都调用 rdbipbl:get_keys()，它会遍历整个共享内存哈希表
--     （需要扫描共享字典的全部槽位），是实测中最主要的性能杀手；
--     现在全部改成 O(1) 的 get(key)。
--   * 过期清理、文件回写、Redis 同步都挪到 worker 0 的定时器里；
--     管理 API 与值守脚本的文件修改使用同一把 flock，避免并发覆盖丢条目。
--   * 文件写用 临时文件 + rename 原子替换，读者永远看不到半截文件。
--   * Redis 精确地址按页续期，网段在扫描完成后发布。失败不清空上一轮数据，仍受 TTL 约束。

local util = require "lib.util"
local ipmod = require "lib.ip"

local _M = {}

local META = "#"                -- 共享字典中所有非 IP 的元数据 key 前缀，避免与真实 IP 冲突
local MAX_QUEUE = 20000         -- 待落盘队列上限，超出则丢弃持久化（封禁本身仍然生效）

local cfg
local local_dict
local pending_dict
local rdb_dict
local logger
local maintain_interval = 10

local worker_local_matcher
local worker_rdb_matcher
local worker_version_local
local worker_version_rdb
local worker_local_seen = {}
local worker_local_count = 0
local next_expire
local known_file = false
local SAMPLE_LIMIT = 8192     -- 每个字典后台最多核对的键数，超出时标记为下界
local SAMPLE_INTERVAL = 5
local next_sample = 0

local last_sig               -- ipblacklist 文件签名，用于判断是否需要重建
local synced = {}            -- 文件来源的精确 IP 当前写进 local_dict 的集合


-- ---------------------------------------------------------------- 基础设施

--- 定时器包装：ngx.timer 不可用时静默降级，不影响请求检测。
local function spawn_timer(delay, handler)
    if not ngx.timer or not ngx.timer.at then
        return false
    end

    local ok, err = ngx.timer.at(delay, handler)
    if not ok then
        ngx.log(ngx.ERR, "ngx-lua-waf: failed to create timer: ", tostring(err))
    end
    return ok
end


function _M.attach_logger(l)
    logger = l
end


function _M.log_error(msg)
    if logger then
        logger.error("[blacklist] " .. msg)
    end
    ngx.log(ngx.ERR, "ngx-lua-waf: ", msg)
end


--- incr 带初始值和 TTL 的四参数形式需要 ngx_http_lua >= 0.10.6。
--- 低版本退回两参数 incr + expire，代价是首次计数有一个很小的竞态窗口。
local function dict_incr(dict, key, ttl)
    local n = dict:incr(key, 1, 0, ttl)
    if n ~= nil then
        return n
    end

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


local function dict_set(dict, key, value, ttl)
    local ok, err, forcible = dict:set(key, value, ttl)
    if not ok and err then
        _M.log_error("shared dict set failed for " .. key .. ": " .. tostring(err))
    end
    return ok
end


-- ---------------------------------------------------------------- 匹配器版本同步

--- 修改文件并原子替换成功后通知各 worker。同毫秒内多次修改也能分辨。
function _M.mark_updated()
    local n, err = local_dict:incr(META .. "version", 1, 0)
    if not n then
        _M.log_error("cannot publish local blacklist version: " .. tostring(err))
    end
    return n
end

local function install_local(lines, version)
    local now = ngx.now()
    local active, seen, earliest = {}, {}, nil
    for i = 1, #lines do
        local line = lines[i]
        local body = line:match("^(.-)_") or line
        local expire = tonumber(line:match("_(%d+)$"))
        if not seen[body] and (not expire or expire > now) then
            active[#active + 1] = body
            seen[body] = true
            if expire and (not earliest or expire < earliest) then earliest = expire end
        end
    end
    -- 构建完毕再替换，读取 / 解析异常时继续使用旧匹配器。
    worker_local_matcher = ipmod.build(active)
    worker_local_seen, worker_local_count, next_expire = seen, #active, earliest
    worker_version_local = version
end

local function refresh_local_matcher()
    local version = local_dict:get(META .. "version")
    if version == worker_version_local and (not next_expire or ngx.now() < next_expire) then
        return false
    end
    local lines, err = util.read_lines(cfg.rulepath .. "ipblacklist")
    if err then
        return nil, err
    end
    install_local(lines, version)
    return true
end


local function refresh_rdb_matcher()
    local version = rdb_dict:get(META .. "version")
    -- 旧版的数字版本号永不过期，实际网段键仍有 TTL。
    if type(version) == "number" and not rdb_dict:ttl(META .. "ranges") then
        version = nil
    end
    if version == worker_version_rdb and worker_rdb_matcher then
        return false
    end

    -- 新版本指向一份完整快照。兼容 reload 前遗留的数字版本。
    local key = type(version) == "string" and version or META .. "ranges"
    local blob = version and rdb_dict:get(key)
    if type(version) == "string" and not blob then
        return false  -- 读取期间版本已切换，下次定时器重试
    end
    if blob and blob ~= "" then
        worker_rdb_matcher = ipmod.build(util.split(blob, "\n"))
    else
        worker_rdb_matcher = ipmod.new_matcher()
    end

    worker_version_rdb = version
    return true
end


-- 只在 worker 0 的定时器内执行。精确地址可能已在文件里，不能简单相加。
local function count_memory(dict, seen)
    -- get_keys 返回未过期的键。无需再逐个 get，以免改变字典的 LRU 顺序。
    local keys = dict:get_keys(SAMPLE_LIMIT + 1)
    local count = 0
    for i = 1, math.min(SAMPLE_LIMIT, #keys) do
        local k = keys[i]
        if k:sub(1, 1) ~= META and not (seen and seen[k]) then
            count = count + 1
        end
    end
    return count, #keys > SAMPLE_LIMIT
end

local function sample_counts(now)
    local memory, partial = count_memory(local_dict, worker_local_seen)
    local exact, rdb_partial = count_memory(rdb_dict)
    local sample = table.concat({ math.floor(now), worker_local_count + memory,
        exact + worker_rdb_matcher.count, partial and 1 or 0, rdb_partial and 1 or 0 }, ":")
    -- 单键写入，读取方不会拿到上一轮的计数和本轮的时间戳。
    local ok, err = pending_dict:safe_set(META .. "counts", sample)
    if not ok then _M.log_error("cannot publish blacklist counts: " .. tostring(err)) end
    next_sample = now + SAMPLE_INTERVAL
end

local function refresh_workers(premature)
    if premature then return end
    local rok, rchanged = pcall(refresh_rdb_matcher)
    local lok, changed, err = pcall(refresh_local_matcher)
    if not rok then _M.log_error("redis matcher refresh failed") end
    if not lok or err then
        _M.log_error("local matcher refresh failed: " .. tostring(err or changed))
    end
    -- 两套名单独立失效。一方保留旧匹配器时，仍须反映另一方的发布、到期。
    if ngx.worker.id() == 0 and ((lok and changed) or (rok and rchanged) or ngx.now() >= next_sample) then
        local ok, sample_err = pcall(sample_counts, ngx.now())
        if not ok then _M.log_error("blacklist counts failed: " .. tostring(sample_err)) end
    end
    spawn_timer(1, refresh_workers)
end


-- ---------------------------------------------------------------- 查询

--- 命中返回 true, 来源("local"|"redis"), 命中描述
function _M.lookup(ip, ip_int)
    if not ip or ip == "" or ip == "unknown" then
        return false, nil, nil
    end

    if local_dict:get(ip) then
        return true, "local", ip
    end

    -- 空匹配器不需要解析客户端地址。两个共享字典里的实时封禁仍逐请求查询。
    if worker_local_matcher and worker_local_matcher.count > 0 then
        ip_int = ip_int or ipmod.v4_to_int(ip)
        if ipmod.matcher_match(worker_local_matcher, ip, ip_int) then
            return true, "local", ip
        end
    end

    if rdb_dict:get(ip) then
        return true, "redis", ip
    end

    if worker_rdb_matcher and worker_rdb_matcher.count > 0
        and ipmod.matcher_match(worker_rdb_matcher, ip, ip_int or ipmod.v4_to_int(ip)) then
        return true, "redis", ip
    end

    return false, nil, nil
end


-- ---------------------------------------------------------------- 自动封禁

local function queue_persist(ip, ttl)
    local head = dict_incr(pending_dict, META .. "q:seq", 86400)
    local tail = pending_dict:get(META .. "q:tail") or 0

    if head - tail >= MAX_QUEUE then
        return false
    end

    -- 把实际封禁时长一起入队，避免落盘时统一按 base ttl 续期、丢失升级后的时长
    -- 写盘长期失败后，不把已经到期的封禁重新写回文件。
    return dict_set(pending_dict, META .. "q" .. head, ip .. "|" .. string.format("%.0f", ttl), ttl)
end


--- 重复攻击的封禁时长：base, 2*base, 4*base ... 上限 1 小时。
function _M.escalated_ttl(base, count)
    base = tonumber(base) or 20
    count = tonumber(count) or 1
    if count < 1 then
        count = 1
    end
    if count > 10 then
        count = 10
    end

    local ttl = base * (2 ^ (count - 1))
    if ttl > 3600 then
        ttl = 3600
    end
    return ttl
end


--- 立即在共享字典封禁一个 IP，并排队等待 worker 0 落盘持久化。
function _M.ban(ip, ttl)
    if not ip or ip == "" or ip == "unknown" then
        return false
    end

    ttl = ttl or cfg.ip_black_time

    -- 1 小时内再次被自动封禁：时长翻倍（20s -> 40s -> 80s ... 上限 1h）
    local n = dict_incr(pending_dict, META .. "bancount:" .. ip, 3600)
    ttl = _M.escalated_ttl(ttl, n)

    dict_set(local_dict, ip, 1, ttl)
    queue_persist(ip, ttl)

    return true
end


--- 记录一次攻击，窗口内超过阈值则自动封禁。返回本次是否触发了新封禁。
function _M.register_attack(ip)
    if not ip or ip == "" or ip == "unknown" then
        return false
    end

    if local_dict:get(ip) then
        return false
    end

    local count = dict_incr(pending_dict, META .. "c:" .. ip, cfg.black_window)
    if count <= cfg.black_count then
        return false
    end

    _M.ban(ip, cfg.ip_black_time)
    return true
end


function _M.cancel_pending(ip)
    if not pending_dict then
        return
    end
    local head = pending_dict:get(META .. "q:seq") or 0
    local tail = pending_dict:get(META .. "q:tail") or 0
    for i = tail + 1, head do
        local key = META .. "q" .. i
        local value = pending_dict:get(key)
        local queued_ip = value and value:match("^(.-)|") or value
        if queued_ip == ip then
            pending_dict:delete(key)
        end
    end
end


-- ---------------------------------------------------------------- worker 0 维护任务

local function peek_queue()
    local head = pending_dict:get(META .. "q:seq") or 0
    local tail = pending_dict:get(META .. "q:tail") or 0

    if tail > head then
        tail = 0
    end

    head = math.min(head, tail + MAX_QUEUE)
    local out = {}
    for i = tail + 1, head do
        local value = pending_dict:get(META .. "q" .. i)
        if value then
            table.insert(out, value)
        end
    end
    return out, tail, head
end

local function acknowledge_queue(tail, head)
    if head > tail then
        for i = tail + 1, head do
            pending_dict:delete(META .. "q" .. i)
        end
        pending_dict:set(META .. "q:tail", head, 86400)
    end
end


--- 过期清理 + 落盘 + 重建匹配器。只在 worker 0 执行。
-- 只有文件内容真正变化（或产生了新的自动封禁）才重写文件、同步字典、bump 版本；
-- 否则每 10 秒做一次全量 set + 每个 worker 重建 matcher 是纯粹的空转。
local function maintain(premature)
    if premature then
        return
    end

    local ok, err = util.with_file_lock(cfg.rulepath .. "ipblacklist.lock", function()
        local now = ngx.now()
        local keep = {}
        local seen = {}
        local dirty = false

        -- 用原始文本读取，保留 # 注释行（运维习惯在文件顶部写说明）
        local raw_text, read_err, errno = util.read_file(cfg.rulepath .. "ipblacklist")
        if raw_text then
            known_file = true
        elseif errno == 2 and not known_file and not local_dict:get(META .. "version") then
            raw_text = ""  -- 新部署还没有运行时文件，首批自动封禁将创建它
        else
            return false, read_err or "cannot read ipblacklist"
        end
        for raw in (raw_text .. "\n"):gmatch("([^\n]*)\n") do
            local line = raw:gsub("\r", ""):gsub("^%s+", ""):gsub("%s+$", "")

            if line == "" then
                -- 空行丢弃
            elseif line:sub(1, 1) == "#" then
                keep[#keep + 1] = line
            else
                local body = line:match("^(.-)_") or line
                local expire = tonumber(line:match("_(%d+)$"))

                if expire and expire <= now then
                    dirty = true                      -- 已过期
                elseif seen[body] then
                    dirty = true                      -- 重复
                else
                    seen[body] = true
                    keep[#keep + 1] = line            -- 无时间戳视为永久，原样保留
                end
            end
        end

        local pending, tail, head = peek_queue()

        for i = 1, #pending do
            local raw, ttl_s = pending[i]:match("^(.-)|(%d+)$")
            local body = raw or pending[i]
            local ttl = tonumber(ttl_s) or cfg.ip_black_time

            local entry = ipmod.parse_entry(body)
            if entry then
                body = entry.raw
            end

            if not seen[body] then
                seen[body] = true
                dirty = true
                keep[#keep + 1] = body .. "_" .. string.format("%.0f", now + ttl)
            end
        end

        local sig = #raw_text .. ":" .. ngx.crc32_long(raw_text)
        local changed = dirty or #pending > 0 or sig ~= last_sig
        if not changed or (not known_file and not dirty) then
            acknowledge_queue(tail, head)
            return
        end

        -- 写盘失败时既不推进队列，也不发布空的或部分完成的名单。
        if dirty then
            local content = #keep > 0 and table.concat(keep, "\n") .. "\n" or ""
            local wok, werr = util.write_file_atomic(cfg.rulepath .. "ipblacklist", content)
            if not wok then return false, werr end
            known_file = true
            sig = #content .. ":" .. ngx.crc32_long(content)
        end
        acknowledge_queue(tail, head)

        -- 文件来源的精确 IP 也放入共享字典，带期限条目与文件同一时间过期。
        local next_synced = {}
        for i = 1, #keep do
            local body = keep[i]:match("^(.-)_") or keep[i]
            local entry = ipmod.parse_entry(body)
            if entry and (entry.kind == "ip" or entry.kind == "ip6") then
                local key = entry.raw
                next_synced[key] = true
                local expire = tonumber(keep[i]:match("_(%d+)$"))
                local_dict:set(key, 1, expire and (expire - now) or 0)
            end
        end

        for k in pairs(synced) do
            if not next_synced[k] then
                local_dict:delete(k)
            end
        end
        synced = next_synced

        if _M.mark_updated() then last_sig = sig end
    end)

    if not ok then
        _M.log_error("ipblacklist maintenance failed: " .. tostring(err))
    end

    spawn_timer(maintain_interval, maintain)
end


local redis_scan
local publication = 0

local function redis_enabled()
    return cfg ~= nil and type(cfg.redis_host) == "string" and cfg.redis_host ~= ""
end

local function reset_scan()
    redis_scan = { cursor = "0", ranges = {}, seen = {}, size = 0 }
end

-- 只记录短错误类别，不输出连接参数、凭据、名单内容或 Redis 原始响应。
local function redis_failure(reason)
    reset_scan()
    pending_dict:incr(META .. "redis_errors", 1, 0)
    pending_dict:safe_set(META .. "redis_error", reason)
    _M.log_error("redis sync failed: " .. reason)
end

-- 双缓冲：先写独立的新快照，再以单次字典写入切换指针。空间不足时不挤掉旧名单。
local function publish_ranges(ttl)
    local previous = rdb_dict:get(META .. "version")
    local blob = table.concat(redis_scan.ranges, "\n")
    -- 内容未变时只续期，避免所有 worker 重复解析同一份网段。
    if type(previous) == "string" and rdb_dict:get(previous) == blob
        and rdb_dict:expire(previous, ttl) and rdb_dict:expire(META .. "version", ttl) then
        return true
    end
    publication = publication + 1
    -- 指针长度固定，使后续版本切换能原地更新，避免字典满时丢失旧指针。
    local key = string.format("%sranges:%010d:%010d:%010d", META, ngx.worker.pid(), ngx.time(), publication)
    if not rdb_dict:safe_set(key, blob, ttl) then return nil, "range_write" end
    if not rdb_dict:safe_set(META .. "version", key, ttl) then
        rdb_dict:delete(key)
        return nil, "version_write"
    end
    if type(previous) == "string" and previous ~= key then
        rdb_dict:delete(previous)
    end
    return true
end

-- lua-resty-redis 0.30 的 SSCAN 返回 {cursor, members}, err。
-- 游标保持十进制字符串，避免 64 位游标经 Lua number 转换丢失精度。
local function scan_page(red)
    local opts
    if cfg.redis_ssl then
        opts = { ssl = true, ssl_verify = cfg.redis_ssl_verify,
            server_name = cfg.redis_server_name ~= "" and cfg.redis_server_name or nil }
    end
    red:set_timeout(cfg.redis_timeout)
    if not red:connect(cfg.redis_host, cfg.redis_port, opts) then return nil, "connect" end
    if cfg.redis_password and cfg.redis_password ~= "" and not red:auth(cfg.redis_password) then
        return nil, "auth"
    end

    local reply, err = red:sscan(cfg.redis_key, redis_scan.cursor, "COUNT", 2000)
    if not reply or err then return nil, "sscan" end
    if type(reply) ~= "table" or #reply ~= 2 or type(reply[1]) ~= "string"
        or not reply[1]:match("^%d+$") or type(reply[2]) ~= "table" then
        return nil, "invalid_reply"
    end
    local cursor, members = reply[1], reply[2]
    local ttl = math.max(cfg.redis_ttl * 3, 10)
    local capacity = rdb_dict:capacity()
    for i = 1, #members do
        if type(members[i]) ~= "string" then return nil, "invalid_reply" end
        local entry = ipmod.parse_entry(members[i])
        if entry then
            local raw = entry.raw
            if entry.kind == "ip" or entry.kind == "ip6" then
                -- 精确地址按页立即生效，未再出现的地址仍靠 TTL 淘汰。
                if not rdb_dict:safe_set(raw, 1, ttl) then return nil, "address_write" end
            elseif not redis_scan.seen[raw] then
                -- SSCAN 可能重复返回同一成员。避免长期积累不可能装入字典的超大快照。
                redis_scan.size = redis_scan.size + #raw + 1
                if redis_scan.size > capacity then return nil, "ranges_too_large" end
                redis_scan.seen[raw] = true
                redis_scan.ranges[#redis_scan.ranges + 1] = raw
            end
        end
    end
    redis_scan.cursor = cursor
    if cursor == "0" then return publish_ranges(ttl) end
    return true
end

local function sync_redis(premature)
    if premature then return end
    local delay = math.max(cfg.redis_ttl, 1)
    local red
    local ok, success, reason = pcall(function()
        red = require("redis"):new()
        if not red then return nil, "socket" end
        return scan_page(red)
    end)

    if not ok or not success then
        if red then pcall(red.close, red) end
        redis_failure(ok and reason or "internal")
    else
        local kept, pooled = pcall(red.set_keepalive, red, 1000, 50)
        if not kept or not pooled then pcall(red.close, red) end
        if redis_scan.cursor == "0" then
            next_sample = 0 -- 相同网段也可能有精确地址变化
            pending_dict:safe_set(META .. "redis_success", ngx.time())
            pending_dict:delete(META .. "redis_error")
            reset_scan()
        else
            delay = 0.05  -- 空页也可能带非零游标，只有 "0" 才表示本轮完成
        end
    end
    if not spawn_timer(delay, sync_redis) then redis_failure("timer") end
end


-- ---------------------------------------------------------------- 初始化

function _M.init(config)
    cfg = {
        rulepath = config.rulepath,
        black_count = config.black_count,
        black_window = config.black_window,
        ip_black_time = config.ip_black_time,
        redis_host = config.redis_host,
        redis_port = config.redis_port,
        redis_password = config.redis_password,
        redis_timeout = config.redis_timeout,
        redis_key = config.redis_key,
        redis_ttl = config.redis_ttl or 5,
        redis_ssl = (config.redis_ssl == true or config.redis_ssl == "on"),
        redis_ssl_verify = (config.redis_ssl_verify == true or config.redis_ssl_verify == "on"),
        redis_server_name = config.redis_server_name or "",
    }

    maintain_interval = math.max(config.check_black_time or 10, 1)

    local_dict = ngx.shared.localipblacklist
    pending_dict = ngx.shared.waf_pending
    rdb_dict = ngx.shared.rdbipblacklist

    if not local_dict or not pending_dict or not rdb_dict then
        return nil, "缺少 lua_shared_dict：需要 localipblacklist / waf_pending / rdbipblacklist"
    end

    reset_scan()
    last_sig, synced, next_sample = nil, {}, 0
    local version = local_dict:get(META .. "version")
    local lines, err = util.read_lines(cfg.rulepath .. "ipblacklist")
    known_file = err == nil
    if not err or not worker_local_matcher then
        install_local(lines, version)
    end
    worker_version_rdb, worker_rdb_matcher = nil, nil
    refresh_rdb_matcher()
    worker_rdb_matcher = worker_rdb_matcher or ipmod.new_matcher()

    local now = ngx.now()
    for i = 1, #lines do
        local entry = ipmod.parse_entry(lines[i])
        if entry and (entry.kind == "ip" or entry.kind == "ip6") then
            local expire = tonumber(lines[i]:match("_(%d+)$"))
            if not expire or expire > now then
                local_dict:set(entry.raw, 1, expire and (expire - now) or 0)
            end
            synced[entry.raw] = true
        end
    end

    return true
end


--- 所有 worker 后台更新各自的匹配器。只有 worker 0 执行文件维护、统计和远端同步。
function _M.start_timers()
    local ok = spawn_timer(1, refresh_workers)
    if ngx.worker.id() == 0 then
        spawn_timer(1, maintain)
        if redis_enabled() and not spawn_timer(1, sync_redis) then redis_failure("timer") end
    end
    return ok
end


--- 兼容旧版 core.lua。请求期间不再检查版本或执行文件 I/O。
function _M.tick() end


function _M.stats()
    local function meta(name)
        if pending_dict then return pending_dict:get(META .. name) end
    end
    local at, count, remote, partial, rpartial = (meta("counts") or ""):match(
        "^(%d+):(%d+):(%d+):(%d):(%d)$")
    return {
        local_entries = worker_local_matcher and worker_local_matcher.count or 0,
        banned_count = tonumber(count) or worker_local_count,
        banned_count_at = tonumber(at) or 0,
        banned_count_approximate = true,
        banned_count_partial = partial ~= "0",
        rdb_entries = tonumber(remote) or (worker_rdb_matcher and worker_rdb_matcher.count or 0),
        rdb_entries_partial = rpartial ~= "0",
        redis_enabled = redis_enabled(),
        redis_last_success = meta("redis_success") or 0,
        redis_sync_errors = meta("redis_errors") or 0,
        redis_last_error = meta("redis_error"),
    }
end


return _M
