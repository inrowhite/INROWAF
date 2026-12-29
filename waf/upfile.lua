-- upfile.lua
-- /uploadFile 的上传落盘处理（content_by_lua_file）。
--
-- 相对旧版修复的问题：
--   1. 旧版直接用 Content-Disposition 里的原始 filename 拼路径
--      io.open(saveRootPath .. filename, "w+")，没有任何清洗，
--      构造 filename="../../etc/cron.d/x" 就能往任意路径写文件。
--      现在只取 basename、白名单字符集、拒绝 .. 与隐藏文件，并加唯一前缀防覆盖。
--   2. 后缀拦截原来是在打开文件之后才做的，而且只取最后一个点后面的段；
--      现在打开文件前先做全后缀段校验（含 x.php.jpg 这类双重后缀）。
--   3. 落盘目录与 nginx 侧 /myfiles 的 alias 对不上，上传成功却访问不到；已统一。
--   4. 去掉对 cjson 的依赖（Tengine 默认不打包 lua-cjson），改为手工构造固定响应。
--   5. 任一 part 失败或处理异常时，回滚删除本次请求已保存的全部文件；
--      成功响应只返回 /myfiles/ 下载路径，不暴露服务器绝对路径。

local upload = require "upload"
local core = require "lib.core"
local config = require "config"

local bodymod = core.modules().body

local CHUNK_SIZE = 8192
local TIMEOUT_MS = 15000
local MAX_FILES = 32

local save_dir = config.upload_dir
local max_size = tonumber(config.upload_max_size) or 104857600

local counter = 0
local dir_checked = false


local function json_escape(s)
    if type(s) ~= "string" then
        return ""
    end
    s = s:gsub("\\", "\\\\")
    s = s:gsub('"', '\\"')
    s = s:gsub("[\r\n\t]", " ")
    s = s:gsub("%c", "")
    return s
end


local function reply(status, okflag, message, extra)
    ngx.status = status
    ngx.header.content_type = "application/json; charset=utf-8"
    local body = '{"ok":' .. (okflag and "true" or "false")
        .. ',"message":"' .. json_escape(message) .. '"'
    if extra then
        body = body .. ',"data":' .. extra
    end
    body = body .. "}"
    ngx.print(body)
    ngx.exit(status)
end


--- 只保留 basename，拒绝路径穿越与隐藏文件，限制字符集与长度。
local function sanitize_filename(name)
    if type(name) ~= "string" then
        return nil, "empty filename"
    end

    local base = name:match("([^/\\]+)$")
    if not base or base == "" then
        return nil, "empty filename"
    end

    base = base:gsub("[%z\1-\31\127]", "")
    base = base:gsub("[^%w%._%-]", "_")

    -- 去掉开头的点，避免 .htaccess、.user.ini 之类的隐藏文件
    base = base:gsub("^%.+", "")

    if base == "" or base:find("%.%.") then
        return nil, "invalid filename"
    end

    if #base > 120 then
        local ext = base:match("(%.[%w]+)$") or ""
        base = base:sub(1, 100) .. ext
    end

    return base, nil
end


local function unique_prefix()
    counter = counter + 1
    local pid = 0
    if ngx.worker and ngx.worker.pid then
        pid = ngx.worker.pid()
    end
    return string.format("%d_%d_%d", math.floor(ngx.now() * 1000), pid, counter)
end


--- 目录必须由部署脚本创建；这里只检查可写性，不再 os.execute 起 shell。
local function ensure_dir()
    if dir_checked then
        return true
    end

    local probe = io.open(save_dir .. "/.waf_probe", "wb")
    if probe then
        probe:close()
        os.remove(save_dir .. "/.waf_probe")
        dir_checked = true
        return true
    end

    return false
end


local function reject_extension(filename, ext)
    local tag = "file attack with ext " .. tostring(ext)
    local ip = core.client_ip()
    local modules = core.modules()
    modules.log.attack(ip, "POST", ngx.var.request_uri or "", tag)
    modules.stats.block(tag)
    modules.blacklist.register_attack(ip)
    pcall(function() ngx.var.waf_blocked = "1" end)
end


local function cleanup(tx)
    if tx.fh then
        pcall(tx.fh.close, tx.fh)
        tx.fh = nil
    end
    if tx.saved_path then
        os.remove(tx.saved_path)
        tx.saved_path = nil
    end
    for i = 1, #tx.saved do
        os.remove(tx.saved[i])
    end
    tx.saved = {}
end


local function handle()
    if not ensure_dir() then
        return 500, false, "upload dir not writable: " .. save_dir
    end

    local form, err = upload:new(CHUNK_SIZE)
    if not form then
        return 400, false, "invalid upload request: " .. tostring(err)
    end

    form:set_timeout(TIMEOUT_MS)

    local tx = { fh = nil, saved_path = nil, saved = {} }
    ngx.ctx.waf_upload = tx
    local part_size = 0
    local started = 0

    while true do
        local typ, res, rerr = form:read()

        if not typ then
            return 400, false, "read body failed: " .. tostring(rerr)
        end

        if typ == "header" then
            local key = res and res[1]
            local value = res and res[2]

            if type(key) == "string" and value and key:lower() == "content-disposition" then
                local raw_name = value:match('[%s;]%s*filename="([^"]*)"')
                                  or value:match('[%s;]%s*filename=([^;%s]+)')

                if raw_name and raw_name ~= "" then
                    started = started + 1
                    if started > MAX_FILES then
                        return 413, false, "too many files in one request"
                    end

                    local safe, serr = sanitize_filename(raw_name)
                    if not safe then
                        return 400, false, serr or "invalid filename"
                    end

                    local blocked = bodymod.ext_blocked(safe)
                    if blocked then
                        reject_extension(safe, blocked)
                        return 403, false, "file type not allowed"
                    end

                    local path = save_dir .. "/" .. unique_prefix() .. "_" .. safe
                    local fh = io.open(path, "wb")
                    if not fh then
                        return 500, false, "cannot open file for write"
                    end

                    tx.fh = fh
                    tx.saved_path = path
                    part_size = 0
                end
            end

        elseif typ == "body" then
            if tx.fh then
                part_size = part_size + #res
                if part_size > max_size then
                    return 413, false, "file too large"
                end
                local wok = tx.fh:write(res)
                if not wok then
                    return 500, false, "cannot write file"
                end
            end

        elseif typ == "part_end" then
            if tx.fh then
                tx.fh:close()
                tx.fh = nil
                tx.saved[#tx.saved + 1] = tx.saved_path
                tx.saved_path = nil
            end

        elseif typ == "eof" then
            break
        end
    end

    if tx.fh then
        return 400, false, "incomplete file part"
    end
    if #tx.saved == 0 then
        return 400, false, "no file part found"
    end

    local items = {}
    for i = 1, #tx.saved do
        local base = tx.saved[i]:match("([^/]+)$") or tx.saved[i]
        items[i] = '"' .. json_escape("/myfiles/" .. base) .. '"'
    end

    return 200, true, "save file ok", "[" .. table.concat(items, ",") .. "]"
end


local ok, status, okflag, message, extra = pcall(handle)
local tx = ngx.ctx.waf_upload

if not ok then
    if tx then
        cleanup(tx)
    end
    local msg = "upload handler error: " .. tostring(status)
    if core.modules().log.error then
        core.modules().log.error(msg)
    end
    reply(500, false, "internal error")
else
    if not okflag and tx then
        cleanup(tx)
    end
    reply(status, okflag, message, extra)
end
