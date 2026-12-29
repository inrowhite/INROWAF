-- init.lua
-- 由 nginx.conf 的 init_by_lua_file 加载，运行在 master 进程：
-- 读取配置、编译全部规则、预解析白名单，并把编译结果交给 fork 出来的 worker 共享。
--
-- 同时保留旧版的几个全局函数入口（getClientIp / log / say_html / fileExtCheck），
-- 便于已有部署里的其它 Lua 片段继续引用。

local config = require "config"
local core = require "lib.core"

local ok, err = core.init(config)

if not ok then
    ngx.log(ngx.ERR, "ngx-lua-waf: init failed, requests follow FailureMode: ", tostring(err))
end

-- ---------------------------------------------------------------- 兼容入口

--- 取真实客户端 IP（可信代理还原后）
function getClientIp()
    return core.client_ip()
end

--- 记录一条攻击日志
function log(method, url, ruletag)
    core.modules().log.attack(core.client_ip(), method, url or "", ruletag or "")
end

--- 立即拦截当前请求
function say_html()
    core.block(nil, "DENY", ngx.var.request_uri or "", "blocked")
end

--- 检查单个文件后缀是否在拦截列表内
function fileExtCheck(ext)
    if type(ext) ~= "string" or ext == "" then
        return false
    end

    local blocked = core.modules().body.ext_blocked("x." .. ext)
    if blocked then
        core.block(nil, "POST", ngx.var.request_uri or "", "file attack with ext " .. ext)
        return true
    end

    return false
end

_G.__waf_core = core
