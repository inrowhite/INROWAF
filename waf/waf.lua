-- waf.lua
-- 由 nginx.conf 的 access_by_lua_file 在每个请求上调用。
--
-- 具体检测逻辑全部在 lib/core.lua 里，这里兜住 require 等入口异常。
-- 故障动作由 FailureMode / $waf_failure_mode 决定，默认 fail-open。

local core = package.loaded["lib.core"]
local ok, err
if type(core) == "table" then
    ok, err = pcall(core.exec)
else
    -- 未预加载时仍保护 require 和入口调用。
    ok, err = pcall(function()
        require("lib.core").exec()
    end)
end

if not ok then
    core = package.loaded["lib.core"]
    if type(core) == "table" and core.handle_failure then
        core.handle_failure("entry", err)
    else
        local failure = package.loaded["lib.failure"]
        if failure and failure.handle then
            failure.handle("entry", err)
        else
            ngx.log(ngx.ERR, "ngx-lua-waf entry error: ", tostring(err))
        end
    end
end
