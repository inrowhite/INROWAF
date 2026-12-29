-- lib/util.lua
-- 通用工具函数，不依赖 ngx，可被 init 阶段与各模块复用。

local _M = {}

local string_sub = string.sub
local string_find = string.find
local string_len = string.len
local table_insert = table.insert

local ffi_ok, ffi = pcall(require, "ffi")
local win = ffi_ok and ffi.os == "Windows"
if win then
    ffi.cdef[[
        void * __stdcall CreateFileA(const char *, unsigned long, unsigned long,
            void *, unsigned long, unsigned long, void *);
        int __stdcall CloseHandle(void *);
        int __stdcall MoveFileExA(const char *, const char *, unsigned long);
        unsigned long __stdcall GetLastError(void);
    ]]
elseif ffi_ok then
    ffi.cdef[[
        int open(const char *pathname, int flags, ...);
        int flock(int fd, int operation);
        int close(int fd);
    ]]
end


--- 对跨进程 read-modify-write 使用同一个锁文件，调用方仍需原子替换目标文件。
function _M.with_file_lock(path, fn)
    if not ffi_ok then
        local ok, result, err = pcall(fn)
        if not ok then
            return nil, result
        end
        if result == nil and err == nil then
            result = true
        end
        return result, err
    end

    local fd
    if win then
        -- OPEN_ALWAYS、不允许共享。其他进程持锁时拒绝本次写入，不在无锁状态下继续。
        fd = ffi.C.CreateFileA(path, 0xC0000000, 0, nil, 4, 0x80, nil)
        if fd == ffi.cast("void *", -1) then
            return nil, "cannot lock file: " .. tostring(ffi.C.GetLastError())
        end
    else
        fd = ffi.C.open(path, 66, ffi.new("int", 432))  -- O_RDWR | O_CREAT, 0660
        if fd < 0 then
            return nil, "cannot open lock file: " .. tostring(path)
        end
        if ffi.C.flock(fd, 2) ~= 0 then       -- LOCK_EX
            ffi.C.close(fd)
            return nil, "cannot lock file: " .. tostring(path)
        end
    end

    local ok, result, err = pcall(fn)
    if win then
        ffi.C.CloseHandle(fd)
    else
        ffi.C.flock(fd, 8)                    -- LOCK_UN
        ffi.C.close(fd)
    end

    if not ok then
        return nil, result
    end
    if result == nil and err == nil then
        result = true
    end
    return result, err
end


--- 按分隔符切分字符串。分隔符按字面量处理，支持多字符，连续分隔符会产生空串。
function _M.split(str, delim)
    if type(str) ~= "string" then
        return {}
    end
    delim = delim or ","
    if delim == "" then
        return { str }
    end

    local out = {}
    local start = 1
    while true do
        local pos = string_find(str, delim, start, true)
        if not pos then
            table_insert(out, string_sub(str, start))
            break
        end
        table_insert(out, string_sub(str, start, pos - 1))
        start = pos + #delim
    end

    return out
end


function _M.trim(s)
    if type(s) ~= "string" then
        return nil
    end
    return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end


--- 列表转集合，用于 O(1) 成员判断。
function _M.set(list)
    local out = {}
    if type(list) ~= "table" then
        return out
    end
    for i = 1, #list do
        out[list[i]] = true
    end
    return out
end


--- 读取文本文件的全部行，跳过空行与 # 注释行。
-- 返回 lines, err。文件不存在时返回 {} 而不是 nil，调用方不必到处判空。
function _M.read_lines(path, keep_comments)
    if type(path) ~= "string" or path == "" then
        return {}, "empty path"
    end

    local fd, err = io.open(path, "r")
    if not fd then
        return {}, err
    end

    local lines = {}
    for line in fd:lines() do
        line = line:gsub("^%c+$", "")
        line = _M.trim(line)
        if line and line ~= "" then
            if keep_comments or line:sub(1, 1) ~= "#" then
                table_insert(lines, line)
            end
        end
    end
    fd:close()

    return lines, nil
end


--- 读取整个文件内容。失败时保留 errno，供调用方区分新部署缺文件和读取故障。
function _M.read_file(path)
    if type(path) ~= "string" or path == "" then
        return nil, "empty path"
    end

    local fd, err, errno = io.open(path, "rb")
    if not fd then
        return nil, err, errno
    end
    local data, read_err, read_errno = fd:read("*a")
    fd:close()
    if not data then
        return nil, read_err, read_errno
    end

    return data, nil
end


--- IIS / ASP.NET 风格 %uXXXX 解码。
-- 只认 4 位十六进制，按码点编码成 UTF-8；%u 后面不是 4 位十六进制的原样保留，
-- 避免误改普通字符串。攻击者常用 %u0075nion 这类写法绕过只解 %XX 的 WAF。
local function decode_percent_u(s)
    if not string_find(s, "%u", 1, true) and not string_find(s, "%U", 1, true) then
        return s
    end

    return (s:gsub("%%[uU](%x%x%x%x)", function(hex)
        local cp = tonumber(hex, 16)
        if not cp then
            return nil
        end
        if cp < 0x80 then
            return string.char(cp)
        elseif cp < 0x800 then
            return string.char(0xC0 + math.floor(cp / 0x40), 0x80 + cp % 0x40)
        elseif cp < 0x10000 then
            return string.char(
                0xE0 + math.floor(cp / 0x1000),
                0x80 + math.floor(cp / 0x40) % 0x40,
                0x80 + cp % 0x40)
        end
        return string.char(
            0xF0 + math.floor(cp / 0x40000),
            0x80 + math.floor(cp / 0x1000) % 0x40,
            0x80 + math.floor(cp / 0x40) % 0x40,
            0x80 + cp % 0x40)
    end))
end


--- 反复 URL 解码，返回依次解码后的结果数组（不含原始串）。
-- WAF 只解码一次时，%252e%252e%252f 这类二次编码可以绕过；
-- 这里最多解 max 轮，供调用方对每个变体都跑一遍规则。
-- 每轮同时处理标准 %XX 与 IIS 风格 %uXXXX。
function _M.decode_chain(s, max)
    local out = {}
    if type(s) ~= "string" or s == "" then
        return out
    end
    if not (ngx and ngx.unescape_uri) then
        return out
    end

    max = max or 8
    local cur = s
    for _ = 1, max do
        if not string_find(cur, "%", 1, true) then
            break
        end
        local nxt = decode_percent_u(ngx.unescape_uri(cur))
        if nxt == cur then
            break
        end
        out[#out + 1] = nxt
        cur = nxt
    end

    return out
end


--- 查询串和 application/x-www-form-urlencoded 的解码变体。
-- 表单语义先把 '+' 解释为空格，再做百分号解码；'%2B' 仍是字面量 '+'。
function _M.form_decode_chain(s, max)
    local out = {}
    if type(s) ~= "string" or s == "" then
        return out
    end

    if not string_find(s, "+", 1, true) then
        return _M.decode_chain(s, max)
    end
    local normalized = s:gsub("+", " ")
    out[1] = normalized

    local chain = _M.decode_chain(normalized, max)
    for i = 1, #chain do
        out[#out + 1] = chain[i]
    end
    return out
end


--- 日志字段清洗：控制字符转义 + 限长。
-- 攻击日志用 Tab 分列，UA / URL 里带 Tab 会把列结构打乱（日志注入），
-- 控制字符还会污染终端。这里统一转成 \xNN。
function _M.sanitize_log(s, maxlen)
    if type(s) ~= "string" then
        return "-"
    end

    if string_find(s, "[%z\1-\31\127]") then
        s = s:gsub("[%z\1-\31\127]", function(c)
            return string.format("\\x%02x", c:byte())
        end)
    end

    if maxlen and maxlen > 0 and #s > maxlen then
        s = s:sub(1, maxlen) .. "..."
    end

    return s
end


--- 文件大小（字节），文件不存在返回 0。
function _M.file_size(path)
    local fd = io.open(path, "rb")
    if not fd then
        return 0
    end
    local size = fd:seek("end") or 0
    fd:close()
    return size
end


--- 追加一行到文件，失败返回 nil, err。管理端审计日志等低频写入使用。
function _M.append_file(path, line)
    local fd, err = io.open(path, "ab")
    if not fd then
        return nil, err
    end
    fd:write(line)
    fd:flush()
    fd:close()
    return true
end


--- 原子写文件：先写同目录临时文件再 rename，避免多进程读到半截内容。
-- 临时文件名带 pid + 序号，防止多个 worker/admin 请求互相覆盖。
local tmp_seq = 0

function _M.write_file_atomic(path, content)
    tmp_seq = tmp_seq + 1
    local pid = 0
    if ngx and ngx.worker and ngx.worker.pid then
        local ok, v = pcall(ngx.worker.pid)
        if ok and v then
            pid = v
        end
    end
    local tmp = path .. ".tmp." .. tostring(pid) .. "." .. tostring(tmp_seq)

    local fd, err = io.open(tmp, "wb")
    if not fd then
        return nil, err
    end

    local written, write_err = fd:write(content or "")
    local flushed, flush_err = fd:flush()
    local closed, close_err = fd:close()
    if not written or not flushed or not closed then
        os.remove(tmp)
        return nil, write_err or flush_err or close_err or "write failed"
    end

    local ok, rerr
    if win then
        -- Windows CRT 的 rename 不能覆盖已存在的目标，禁止先删除旧文件。
        ok = ffi.C.MoveFileExA(tmp, path, 1) ~= 0  -- MOVEFILE_REPLACE_EXISTING
        if not ok then rerr = "replace failed: " .. tostring(ffi.C.GetLastError()) end
    else
        ok, rerr = os.rename(tmp, path)
    end
    if not ok then
        os.remove(tmp)
        return nil, rerr
    end

    return true
end


--- 从 "次数/秒数" 形式的字符串解析阈值，解析失败返回默认值。
function _M.parse_rate(rate, default_count, default_seconds)
    if type(rate) ~= "string" then
        return default_count, default_seconds
    end

    local count, seconds = rate:match("^%s*(%d+)%s*/%s*(%d+)%s*$")
    if not count then
        return default_count, default_seconds
    end

    return tonumber(count), tonumber(seconds)
end


-- 与 decode_chain 和 form_decode_chain 的首轮条件保持一致。
-- 调用者已检查原文，没有变体时无需分配空数组。
function _M.has_variants(s, form)
    return type(s) == "string" and (string_find(s, "%", 1, true) ~= nil
        or (form == true and string_find(s, "+", 1, true) ~= nil))
end


--- 是否可能出现"解码后才不同"的变体：URL/form 解码只在出现 % 或 + 时
--- 才改变原文（%XX 还原、+ 变空格）。没有这两个字符时，解码链的每一环
--- 都和原文一致，原文匹配过就不必再匹配解码链。
function _M.needs_decode(s)
    return _M.has_variants(s, true)
end


--- 稳定的 8 位十六进制哈希（djb2），用作规则 ID / 日志关联 ID。
--- 只用乘加取模，兼容 LuaJIT(5.1) 与 fengari(5.3)，不依赖位运算库。
function _M.hash8(s)
    local h = 5381
    for i = 1, #s do
        h = (h * 33 + s:byte(i)) % 2147483647
    end
    return string.format("%08x", h)
end


return _M
