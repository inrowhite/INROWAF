-- lib/log.lua
-- 攻击日志与错误日志。
--
-- 旧实现在 access 阶段对每条日志做 2 次 io.open + 1 次 os.execute("touch")，
-- 属于请求线程里的同步磁盘 I/O：CC 攻击时这部分会直接变成吞吐瓶颈。
-- 这里改成 worker 内的内存缓冲 + 定时器批量落盘，请求线程只做一次 table.insert。
--
-- 同时提供：
--   * 缓冲区上限与丢弃计数，避免攻击流量把 worker 内存打爆；
--   * 同 IP 短时间重复命中去重，减少无效 I/O；
--   * 攻击日志与运行错误日志分文件（设计文档里的待办）；
--   * 按大小轮转。

local _M = {}

local util = require "lib.util"

local table_insert = table.insert
local table_concat = table.concat
local os_time = os.time
local os_date = os.date
local os_rename = os.rename


local state = {
    ready = false,
    dir = nil,
    attack_fd = nil,
    error_fd = nil,
    max_size = 104857600,
    buf = {},
    buf_n = 0,
    buf_cap = 20000,
    flush_interval = 2,
    dropped = 0,
    recent = {},
    recent_n = 0,
    err_recent = {},
    err_recent_n = 0,
    dedupe_window = 60,
    dedupe_max = 20,
    disabled = false,
    started = false,
}


local function worker_pid()
    if ngx.worker and ngx.worker.pid then
        local ok, v = pcall(ngx.worker.pid)
        if ok and v then
            return v
        end
    end
    return 0
end


local function is_worker0()
    if ngx.worker and ngx.worker.id then
        local ok, v = pcall(ngx.worker.id)
        return ok and v == 0
    end
    return true
end


local function stats_dict()
    return ngx.shared and ngx.shared.waf_stats or nil
end


-- worker.id 从 0 起连续编号，读取时按 worker.count 定位，避免枚举整个统计字典。
local BUFFER_SLOT = "log:buffered:slot:"

local function publish_buffered()
    local dict = stats_dict()
    if not dict or not ngx.worker or not ngx.worker.id then
        return
    end
    -- reload 后旧 worker 的最终 flush 不应清掉新 worker 在同一槽位的计数。
    if ngx.worker.exiting and ngx.worker.exiting() then
        return
    end
    local slot = ngx.worker.id()
    if slot then
        dict:set(BUFFER_SLOT .. slot, state.buf_n, math.max(state.flush_interval * 4, 30))
    end
end


local function record_dropped(n)
    state.dropped = state.dropped + n
    local dict = stats_dict()
    if dict then
        dict:incr("log:dropped", n, 0, 0)
    end
end


local function rotate(path)
    local stamp = os_date("%Y%m%d%H%M%S")
    return os_rename(path, path .. "." .. stamp .. "." .. tostring(worker_pid()))
end


--- 打开（必要时轮转）日志文件并追加一段内容，写完立即关闭。
-- 不再长期持有 fd：轮转由 worker 0 统一判断，其他 worker 下一次 flush
-- 打开的就是新文件，不会继续往被 rename 的旧 inode 里写。
local function append_log(path, payload)
    if state.max_size > 0 and is_worker0() then
        local fd = io.open(path, "rb")
        if fd then
            local size = fd:seek("end") or 0
            fd:close()
            if size + #payload > state.max_size then
                rotate(path)
            end
        end
    end

    local fd, err = io.open(path, "ab")
    if not fd then
        return nil, err
    end

    local written, write_err = fd:write(payload)
    local flushed, flush_err = fd:flush()
    local closed, close_err = fd:close()
    if not written or not flushed or not closed then
        return nil, write_err or flush_err or close_err or "log write failed"
    end
    return true
end


--- 在 init_worker 阶段调用。目录不可写时只降级不报错。
function _M.init(cfg)
    state.dir = cfg.logdir
    state.max_size = tonumber(cfg.log_max_size) or 0
    state.flush_interval = math.max(tonumber(cfg.log_flush_interval) or 2, 1)
    state.dedupe_window = tonumber(cfg.log_dedupe_window) or 60
    state.dedupe_max = tonumber(cfg.log_dedupe_max) or 20
    state.dropped = 0
    publish_buffered()

    local probe = io.open(state.dir .. "/.waf_write_test", "wb")
    if not probe then
        state.disabled = true
        ngx.log(ngx.ERR, "ngx-lua-waf: logdir not writable: ", tostring(state.dir))
        return false
    end
    probe:close()
    os.remove(state.dir .. "/.waf_write_test")

    state.disabled = false
    state.ready = true
    return state.ready
end


local function write_out(path, lines)
    if #lines == 0 then
        return true
    end

    local payload = table_concat(lines)
    return append_log(path, payload)
end


--- 把缓冲区内容落盘，由定时器在请求线程之外调用。
function _M.flush()
    if state.disabled or not state.dir then
        return
    end

    if state.buf_n > 0 then
        local lines = state.buf
        state.buf = {}
        state.buf_n = 0
        publish_buffered()

        local ok, err = write_out(state.dir .. "/attack.log", lines)
        if not ok then
            record_dropped(#lines)
            ngx.log(ngx.ERR, "ngx-lua-waf: write attack.log failed: ", tostring(err))
        end
    end

    if state.recent_n > state.dedupe_max * 50 then
        state.recent = {}
        state.recent_n = 0
    end
    if state.err_recent_n > 500 then
        state.err_recent = {}
        state.err_recent_n = 0
    end
end


local function dedupe(map, key, window, max, counter_field)
    local now = os_time()
    local item = map[key]

    if not item then
        if max and max > 0 then
            map[key] = { first = now, count = 1 }
            state[counter_field] = state[counter_field] + 1
        end
        return true
    end

    if now - item.first >= window then
        item.first = now
        item.count = 1
        return true
    end

    if not max or max <= 0 then
        item.count = item.count + 1
        return true
    end

    if item.count >= max then
        return false
    end

    item.count = item.count + 1
    return true
end


--- 只处理写入和展示用的副本。保留原始路径编码，不改变检测或限速输入。
function _M.redact_target(target)
    if type(target) ~= "string" or target == "" then
        return "-"
    end
    local pos = target:find("?", 1, true)
    if not pos then
        return target
    end
    return pos == 1 and "-" or target:sub(1, pos - 1)
end


--- 记录一条攻击日志。字段顺序与旧版保持一致，方便沿用既有解析规则：
--- 源IP \t [时间] \t method+path \t ua \t ruletag
function _M.attack(ip, method, url, ruletag)
    if state.disabled or not state.dir then
        return
    end

    if state.dedupe_max > 0 and not dedupe(state.recent, ip .. "\1" .. ruletag,
                                           state.dedupe_window, state.dedupe_max,
                                           "recent_n") then
        return
    end

    if state.buf_n >= state.buf_cap then
        record_dropped(1)
        if state.dropped == 1 or state.dropped % 1000 == 0 then
            _M.error("attack log buffer full, dropped " .. state.dropped .. " lines")
        end
        return
    end

    local now = ngx.now()
    local frac = now % 1
    local stamp = os_date("%Y-%m-%d %H:%M:%S", math.floor(now))
    if frac > 0 then
        stamp = stamp .. "." .. string.format("%03d", math.floor(frac * 1000))
    end

    state.buf_n = state.buf_n + 1
    publish_buffered()
    state.buf[state.buf_n] =
        util.sanitize_log(ip, 64) .. "\t[" .. stamp .. "]\t"
        .. util.sanitize_log(method, 16) .. " " .. util.sanitize_log(_M.redact_target(url), 512) .. "\t"
        .. util.sanitize_log(ngx.var.http_user_agent or "-", 256) .. "\t"
        .. util.sanitize_log(ruletag, 160) .. "\n"
end


--- 记录一条运行错误日志，同一消息在一个窗口内只写一次。
function _M.error(msg)
    if state.disabled or not state.dir then
        return
    end

    local key = msg
    if not dedupe(state.err_recent, key, 60, 5, "err_recent_n") then
        return
    end

    local line = os_date("%Y-%m-%d %H:%M:%S") .. " "
        .. util.sanitize_log(msg, 500) .. "\n"

    local ok, err = append_log(state.dir .. "/error.log", line)
    if not ok then
        ngx.log(ngx.ERR, "ngx-lua-waf: write error.log failed: ", tostring(err))
    end
end


--- 每个 worker 起一个落盘定时器。落盘都在请求线程之外完成。
function _M.start()
    if state.disabled or state.started then
        return state.started
    end
    if not ngx.timer or not ngx.timer.at then
        return false
    end

    local interval = state.flush_interval

    local function tick(premature)
        if premature then
            _M.flush()
            return
        end
        local ok, err = pcall(_M.flush)
        if not ok then
            ngx.log(ngx.ERR, "ngx-lua-waf: log flush failed: ", tostring(err))
        end
        ngx.timer.at(interval, tick)
    end

    local ok, err = ngx.timer.at(interval, tick)
    if not ok then
        ngx.log(ngx.ERR, "ngx-lua-waf: cannot start log timer: ", tostring(err))
        return false
    end

    state.started = true
    return true
end


--- worker 退出时尽量把缓冲区写完。
function _M.close()
    _M.flush()
    state.ready = false
end


function _M.stats()
    local buffered = state.buf_n
    local dropped = state.dropped
    local dict = stats_dict()
    if dict then
        dropped = dict:get("log:dropped") or dropped
        local count = ngx.worker and ngx.worker.count and ngx.worker.count()
        if count and count > 0 then
            buffered = 0
            for slot = 0, count - 1 do
                buffered = buffered + (dict:get(BUFFER_SLOT .. slot) or 0)
            end
        end
    end

    return {
        disabled = state.disabled,
        buffered = buffered,
        dropped = dropped,
    }
end


return _M
