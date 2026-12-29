-- WAF 自身故障策略与计数。检测异常不计攻击、不触发自动封禁。

local util = require "lib.util"
local logmod = require "lib.log"

local _M = {}

local configured_mode = "open"
local local_counts = {}
local last_error = nil


local function counter_dict()
    if not ngx.shared then
        return nil
    end
    return ngx.shared.waf_stats or ngx.shared.waf_pending
end


local function bump(key)
    local_counts[key] = (local_counts[key] or 0) + 1
    local dict = counter_dict()
    if dict then
        dict:incr("failure:" .. key, 1, 0, 0)
    end
end


function _M.init(mode)
    configured_mode = mode == "closed" and "closed" or "open"
end


function _M.mode()
    local ok, value = pcall(function() return ngx.var.waf_failure_mode end)
    if ok and (value == "open" or value == "closed") then
        return value
    end
    return configured_mode
end


function _M.handle(stage, err)
    if stage ~= "exec" and stage ~= "entry" and stage ~= "not_ready" then
        stage = "exec"
    end

    bump("total")
    bump(stage)
    last_error = util.sanitize_log(tostring(err or "unknown"), 500)
    pcall(logmod.error, "waf " .. stage .. " failure: " .. last_error)

    if _M.mode() == "closed" then
        bump("closed")
        ngx.status = 500
        ngx.exit(500)
        return false
    end

    bump("open")
    return true
end


function _M.stats()
    local dict = counter_dict()
    local function get(key)
        if dict then
            return dict:get("failure:" .. key) or local_counts[key] or 0
        end
        return local_counts[key] or 0
    end

    return {
        total = get("total"),
        exec = get("exec"),
        entry = get("entry"),
        not_ready = get("not_ready"),
        fail_open = get("open"),
        fail_closed = get("closed"),
        last_error = last_error,
    }
end


return _M
